//! Bidirectional File Transfer manager & safe remote filesystem helpers.
//!
//! Features:
//! - Remote directory listing (including Windows drive roots on empty path), `mkdir`.
//! - Streaming upload & download in 64 KB chunks with incremental SHA-256 verification.
//! - Atomic `.nyanpart` staging file renamed into place only after digest verification.
//! - Bulk-queue backpressure pausing (`bulk_queued_bytes() > 128 KB`) so large file transfers
//!   never starve interactive video/audio/input frames.

use crate::connection::SecureWriter;
use nyan_wire::{
    deserialize_file_list_request, deserialize_file_mkdir_request, deserialize_file_transfer_accept,
    deserialize_file_transfer_cancel, deserialize_file_transfer_chunk,
    deserialize_file_transfer_complete, deserialize_file_transfer_offer,
    serialize_file_list_response, serialize_file_mkdir_response, serialize_file_transfer_accept,
    serialize_file_transfer_cancel, serialize_file_transfer_chunk,
    serialize_file_transfer_complete, serialize_file_transfer_offer, FileListResponseMsg,
    FileTransferAcceptMsg, FileTransferCancelMsg, FileTransferChunkMsg, FileTransferCompleteMsg,
    FileTransferOfferMsg, MsgType, RemoteFileEntry, FILE_CHUNK_SIZE,
};
use ring::digest::{Context, SHA256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub const BULK_BACKPRESSURE_THRESHOLD_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferDirection {
    Upload,
    Download,
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub transfer_id: u32,
    pub direction: TransferDirection,
    pub file_name: String,
    pub local_path: String,
    pub remote_path: String,
    pub bytes_done: i64,
    pub total_bytes: i64,
    pub finished: bool,
    pub ok: bool,
    pub error: String,
}

struct OutgoingTransfer {
    transfer_id: u32,
    direction: TransferDirection,
    file_name: String,
    local_path: PathBuf,
    remote_path: String,
    file: Option<File>,
    file_size: i64,
    offset: i64,
    accepted: bool,
    awaiting_ack: bool,
    hasher: Context,
}

struct IncomingTransfer {
    transfer_id: u32,
    direction: TransferDirection,
    file_name: String,
    final_path: PathBuf,
    temp_path: PathBuf,
    remote_path: String,
    file: File,
    expected_size: i64,
    bytes_received: i64,
    hasher: Context,
}

pub struct FileTransferManager {
    next_transfer_id: u32,
    outgoing: HashMap<u32, OutgoingTransfer>,
    incoming: HashMap<u32, IncomingTransfer>,
    progress_updates: Vec<TransferProgress>,
}

impl Default for FileTransferManager {
    fn default() -> Self {
        Self::new()
    }
}

impl FileTransferManager {
    pub fn new() -> Self {
        Self {
            next_transfer_id: 1,
            outgoing: HashMap::new(),
            incoming: HashMap::new(),
            progress_updates: Vec::new(),
        }
    }

    pub fn take_progress_updates(&mut self) -> Vec<TransferProgress> {
        std::mem::take(&mut self.progress_updates)
    }

    pub fn has_active_transfers(&self) -> bool {
        !self.outgoing.is_empty() || !self.incoming.is_empty()
    }

    /// Lists a local directory (or Windows drive roots when `path` is empty).
    pub fn list_local_directory(request_id: u32, raw_path: &str) -> FileListResponseMsg {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Self::list_roots(request_id);
        }

        let path = PathBuf::from(trimmed);
        let read_dir = match fs::read_dir(&path) {
            Ok(rd) => rd,
            Err(e) => {
                return FileListResponseMsg {
                    request_id,
                    current_path: trimmed.to_string(),
                    parent_path: path
                        .parent()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    ok: false,
                    error: e.to_string(),
                    entries: Vec::new(),
                };
            }
        };

        let mut entries = Vec::new();
        for item in read_dir.flatten() {
            let meta = match item.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let name = item.file_name().to_string_lossy().into_owned();
            let full_path = item.path().to_string_lossy().into_owned();
            let modified_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            entries.push(RemoteFileEntry {
                name,
                full_path,
                is_dir: meta.is_dir(),
                size: if meta.is_dir() { 0 } else { meta.len() as i64 },
                modified_secs,
            });
        }

        // Directories first, then alphabetical case-insensitive.
        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });

        let parent_path = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();

        FileListResponseMsg {
            request_id,
            current_path: path.to_string_lossy().into_owned(),
            parent_path,
            ok: true,
            error: String::new(),
            entries,
        }
    }

    fn list_roots(request_id: u32) -> FileListResponseMsg {
        let mut entries = Vec::new();
        #[cfg(windows)]
        {
            for letter in b'A'..=b'Z' {
                let root = format!("{}:\\", letter as char);
                if Path::new(&root).exists() {
                    entries.push(RemoteFileEntry {
                        name: format!("{}:", letter as char),
                        full_path: root,
                        is_dir: true,
                        size: 0,
                        modified_secs: 0,
                    });
                }
            }
        }
        #[cfg(not(windows))]
        {
            return Self::list_local_directory(request_id, "/");
        }
        FileListResponseMsg {
            request_id,
            current_path: String::new(),
            parent_path: String::new(),
            ok: true,
            error: String::new(),
            entries,
        }
    }

    pub fn handle_file_list_request(&self, payload: &[u8], writer: &SecureWriter) {
        if let Ok((request_id, path)) = deserialize_file_list_request(payload) {
            let resp = Self::list_local_directory(request_id, &path);
            let _ = writer.send_frame(
                MsgType::FileListResponse,
                serialize_file_list_response(&resp),
            );
        }
    }

    pub fn handle_file_mkdir_request(&self, payload: &[u8], writer: &SecureWriter) {
        if let Ok((request_id, parent, name)) = deserialize_file_mkdir_request(payload) {
            if parent.trim().is_empty() {
                let _ = writer.send_frame(
                    MsgType::FileMkdirResponse,
                    serialize_file_mkdir_response(request_id, false, "请先进入具体磁盘目录"),
                );
                return;
            }
            let clean_name = Path::new(&name)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if clean_name.is_empty() || clean_name == "." || clean_name == ".." {
                let _ = writer.send_frame(
                    MsgType::FileMkdirResponse,
                    serialize_file_mkdir_response(request_id, false, "无效的文件夹名称"),
                );
                return;
            }
            let target = PathBuf::from(&parent).join(clean_name);
            let (ok, err) = match fs::create_dir_all(&target) {
                Ok(()) => (true, String::new()),
                Err(e) => (false, e.to_string()),
            };
            let _ = writer.send_frame(
                MsgType::FileMkdirResponse,
                serialize_file_mkdir_response(request_id, ok, &err),
            );
        }
    }

    /// Initiates uploading a local file to `remote_dir` (or full remote path).
    pub fn start_upload(
        &mut self,
        local_path: &Path,
        remote_dir: &str,
        writer: &SecureWriter,
    ) -> Result<u32, String> {
        let meta = fs::metadata(local_path).map_err(|e| format!("无法读取文件: {e}"))?;
        if !meta.is_file() {
            return Err("仅支持传输普通文件".to_string());
        }
        let file_name = local_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| "无效文件名".to_string())?;
        let file = File::open(local_path).map_err(|e| format!("打开文件失败: {e}"))?;
        let file_size = meta.len() as i64;

        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);

        // Leave remote_path empty when uploading to virtual drive root so the host stores
        // the file in default_receive_dir (Desktop) instead of host CWD (matches Android).
        let remote_path = if remote_dir.trim().is_empty() {
            String::new()
        } else {
            PathBuf::from(remote_dir)
                .join(&file_name)
                .to_string_lossy()
                .into_owned()
        };

        let offer = FileTransferOfferMsg {
            transfer_id: id,
            is_download_request: false,
            remote_path: remote_path.clone(),
            file_name: file_name.clone(),
            file_size,
        };
        writer
            .send_frame(MsgType::FileTransferOffer, serialize_file_transfer_offer(&offer))
            .map_err(|e| e.to_string())?;

        self.outgoing.insert(
            id,
            OutgoingTransfer {
                transfer_id: id,
                direction: TransferDirection::Upload,
                file_name: file_name.clone(),
                local_path: local_path.to_path_buf(),
                remote_path: remote_path.clone(),
                file: Some(file),
                file_size,
                offset: 0,
                accepted: false,
                awaiting_ack: false,
                hasher: Context::new(&SHA256),
            },
        );
        self.progress_updates.push(TransferProgress {
            transfer_id: id,
            direction: TransferDirection::Upload,
            file_name,
            local_path: local_path.to_string_lossy().into_owned(),
            remote_path,
            bytes_done: 0,
            total_bytes: file_size,
            finished: false,
            ok: true,
            error: String::new(),
        });
        Ok(id)
    }

    /// Initiates downloading a remote file to `local_save_path`.
    pub fn start_download(
        &mut self,
        remote_path: &str,
        local_save_path: &Path,
        writer: &SecureWriter,
    ) -> Result<u32, String> {
        let file_name = Path::new(remote_path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "download.bin".to_string());
        if let Some(parent) = local_save_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let id = self.next_transfer_id;
        self.next_transfer_id = self.next_transfer_id.wrapping_add(1).max(1);

        let temp_path = PathBuf::from(format!("{}.{id}.nyanpart", local_save_path.display()));
        let file = File::create(&temp_path).map_err(|e| format!("创建临时文件失败: {e}"))?;

        let offer = FileTransferOfferMsg {
            transfer_id: id,
            is_download_request: true,
            remote_path: remote_path.to_string(),
            file_name: file_name.clone(),
            file_size: 0,
        };
        writer
            .send_frame(MsgType::FileTransferOffer, serialize_file_transfer_offer(&offer))
            .map_err(|e| e.to_string())?;

        self.incoming.insert(
            id,
            IncomingTransfer {
                transfer_id: id,
                direction: TransferDirection::Download,
                file_name: file_name.clone(),
                final_path: local_save_path.to_path_buf(),
                temp_path,
                remote_path: remote_path.to_string(),
                file,
                expected_size: 0,
                bytes_received: 0,
                hasher: Context::new(&SHA256),
            },
        );
        self.progress_updates.push(TransferProgress {
            transfer_id: id,
            direction: TransferDirection::Download,
            file_name,
            local_path: local_save_path.to_string_lossy().into_owned(),
            remote_path: remote_path.to_string(),
            bytes_done: 0,
            total_bytes: 0,
            finished: false,
            ok: true,
            error: String::new(),
        });
        Ok(id)
    }

    pub fn cancel_transfer(&mut self, transfer_id: u32, reason: &str, writer: &SecureWriter) {
        if let Some(out) = self.outgoing.remove(&transfer_id) {
            self.progress_updates.push(TransferProgress {
                transfer_id,
                direction: out.direction,
                file_name: out.file_name,
                local_path: out.local_path.to_string_lossy().into_owned(),
                remote_path: out.remote_path,
                bytes_done: out.offset,
                total_bytes: out.file_size,
                finished: true,
                ok: false,
                error: reason.to_string(),
            });
        }
        if let Some(inc) = self.incoming.remove(&transfer_id) {
            drop(inc.file);
            let _ = fs::remove_file(&inc.temp_path);
            self.progress_updates.push(TransferProgress {
                transfer_id,
                direction: inc.direction,
                file_name: inc.file_name,
                local_path: inc.final_path.to_string_lossy().into_owned(),
                remote_path: inc.remote_path,
                bytes_done: inc.bytes_received,
                total_bytes: inc.expected_size,
                finished: true,
                ok: false,
                error: reason.to_string(),
            });
        }
        let msg = FileTransferCancelMsg {
            transfer_id,
            reason: reason.to_string(),
        };
        let _ = writer.send_frame(
            MsgType::FileTransferCancel,
            serialize_file_transfer_cancel(&msg),
        );
    }

    /// Handles incoming `FileTransferOffer` (either remote wants to download from us or upload to us).
    pub fn handle_offer(&mut self, payload: &[u8], default_receive_dir: &Path, writer: &SecureWriter) {
        let Ok(offer) = deserialize_file_transfer_offer(payload) else {
            return;
        };

        if offer.is_download_request {
            // Peer wants to download a file from us.
            let target = PathBuf::from(&offer.remote_path);
            match fs::metadata(&target).and_then(|m| File::open(&target).map(|f| (m, f))) {
                Ok((meta, file)) if meta.is_file() => {
                    let size = meta.len() as i64;
                    let accept = FileTransferAcceptMsg {
                        transfer_id: offer.transfer_id,
                        accepted: true,
                        resolved_path: target.to_string_lossy().into_owned(),
                        file_size: size,
                        error: String::new(),
                    };
                    let _ = writer.send_frame(
                        MsgType::FileTransferAccept,
                        serialize_file_transfer_accept(&accept),
                    );
                    self.outgoing.insert(
                        offer.transfer_id,
                        OutgoingTransfer {
                            transfer_id: offer.transfer_id,
                            direction: TransferDirection::Upload,
                            file_name: offer.file_name,
                            local_path: target,
                            remote_path: offer.remote_path,
                            file: Some(file),
                            file_size: size,
                            offset: 0,
                            accepted: true,
                            awaiting_ack: false,
                            hasher: Context::new(&SHA256),
                        },
                    );
                }
                Ok(_) => {
                    let reject = FileTransferAcceptMsg {
                        transfer_id: offer.transfer_id,
                        accepted: false,
                        resolved_path: String::new(),
                        file_size: 0,
                        error: "目标不是普通文件".to_string(),
                    };
                    let _ = writer.send_frame(
                        MsgType::FileTransferAccept,
                        serialize_file_transfer_accept(&reject),
                    );
                }
                Err(e) => {
                    let reject = FileTransferAcceptMsg {
                        transfer_id: offer.transfer_id,
                        accepted: false,
                        resolved_path: String::new(),
                        file_size: 0,
                        error: e.to_string(),
                    };
                    let _ = writer.send_frame(
                        MsgType::FileTransferAccept,
                        serialize_file_transfer_accept(&reject),
                    );
                }
            }
        } else {
            // Peer wants to upload a file to us.
            let target = if offer.remote_path.trim().is_empty() {
                let clean = Path::new(&offer.file_name)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "received.bin".to_string());
                default_receive_dir.join(clean)
            } else {
                let p = PathBuf::from(&offer.remote_path);
                if p.is_dir() {
                    let clean = Path::new(&offer.file_name)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "received.bin".to_string());
                    p.join(clean)
                } else {
                    p
                }
            };

            if let Some(parent) = target.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let temp_path = PathBuf::from(format!("{}.{}.nyanpart", target.display(), offer.transfer_id));
            match File::create(&temp_path) {
                Ok(file) => {
                    let accept = FileTransferAcceptMsg {
                        transfer_id: offer.transfer_id,
                        accepted: true,
                        resolved_path: target.to_string_lossy().into_owned(),
                        file_size: offer.file_size,
                        error: String::new(),
                    };
                    let _ = writer.send_frame(
                        MsgType::FileTransferAccept,
                        serialize_file_transfer_accept(&accept),
                    );
                    self.incoming.insert(
                        offer.transfer_id,
                        IncomingTransfer {
                            transfer_id: offer.transfer_id,
                            direction: TransferDirection::Download,
                            file_name: offer.file_name,
                            final_path: target,
                            temp_path,
                            remote_path: offer.remote_path,
                            file,
                            expected_size: offer.file_size,
                            bytes_received: 0,
                            hasher: Context::new(&SHA256),
                        },
                    );
                }
                Err(e) => {
                    let reject = FileTransferAcceptMsg {
                        transfer_id: offer.transfer_id,
                        accepted: false,
                        resolved_path: String::new(),
                        file_size: 0,
                        error: e.to_string(),
                    };
                    let _ = writer.send_frame(
                        MsgType::FileTransferAccept,
                        serialize_file_transfer_accept(&reject),
                    );
                }
            }
        }
    }

    pub fn handle_accept(&mut self, payload: &[u8]) {
        let Ok(acc) = deserialize_file_transfer_accept(payload) else {
            return;
        };
        if let Some(out) = self.outgoing.get_mut(&acc.transfer_id) {
            if acc.accepted {
                out.accepted = true;
                if !acc.resolved_path.is_empty() {
                    out.remote_path = acc.resolved_path;
                }
            } else if let Some(removed) = self.outgoing.remove(&acc.transfer_id) {
                self.progress_updates.push(TransferProgress {
                    transfer_id: removed.transfer_id,
                    direction: removed.direction,
                    file_name: removed.file_name,
                    local_path: removed.local_path.to_string_lossy().into_owned(),
                    remote_path: removed.remote_path,
                    bytes_done: 0,
                    total_bytes: removed.file_size,
                    finished: true,
                    ok: false,
                    error: acc.error,
                });
            }
            return;
        }
        if let Some(inc) = self.incoming.get_mut(&acc.transfer_id) {
            if acc.accepted {
                inc.expected_size = acc.file_size;
            } else if let Some(removed) = self.incoming.remove(&acc.transfer_id) {
                drop(removed.file);
                let _ = fs::remove_file(&removed.temp_path);
                self.progress_updates.push(TransferProgress {
                    transfer_id: removed.transfer_id,
                    direction: removed.direction,
                    file_name: removed.file_name,
                    local_path: removed.final_path.to_string_lossy().into_owned(),
                    remote_path: removed.remote_path,
                    bytes_done: 0,
                    total_bytes: 0,
                    finished: true,
                    ok: false,
                    error: acc.error,
                });
            }
        }
    }

    pub fn handle_chunk(&mut self, payload: &[u8], writer: &SecureWriter) {
        let Ok(chunk) = deserialize_file_transfer_chunk(payload) else {
            return;
        };
        let Some(inc) = self.incoming.get_mut(&chunk.transfer_id) else {
            return;
        };
        if chunk.offset != inc.bytes_received {
            let _ = inc.file.seek(SeekFrom::Start(chunk.offset.max(0) as u64));
        }
        if let Err(e) = inc.file.write_all(&chunk.data) {
            let err_str = e.to_string();
            self.cancel_transfer(chunk.transfer_id, &err_str, writer);
            return;
        }
        inc.hasher.update(&chunk.data);
        inc.bytes_received += chunk.data.len() as i64;
        self.progress_updates.push(TransferProgress {
            transfer_id: inc.transfer_id,
            direction: inc.direction.clone(),
            file_name: inc.file_name.clone(),
            local_path: inc.final_path.to_string_lossy().into_owned(),
            remote_path: inc.remote_path.clone(),
            bytes_done: inc.bytes_received,
            total_bytes: inc.expected_size,
            finished: false,
            ok: true,
            error: String::new(),
        });
    }

    pub fn reject_list_request(&self, payload: &[u8], reason: &str, writer: &SecureWriter) {
        let Ok((req_id, path)) = deserialize_file_list_request(payload) else {
            return;
        };
        let resp = FileListResponseMsg {
            request_id: req_id,
            ok: false,
            current_path: path,
            parent_path: String::new(),
            error: reason.to_string(),
            entries: Vec::new(),
        };
        let _ = writer.send_frame(MsgType::FileListResponse, serialize_file_list_response(&resp));
    }

    pub fn reject_mkdir_request(&self, payload: &[u8], reason: &str, writer: &SecureWriter) {
        let Ok((req_id, _, _)) = deserialize_file_mkdir_request(payload) else {
            return;
        };
        let _ = writer.send_frame(
            MsgType::FileMkdirResponse,
            serialize_file_mkdir_response(req_id, false, reason),
        );
    }

    pub fn reject_offer(&self, payload: &[u8], reason: &str, writer: &SecureWriter) {
        let Ok(offer) = deserialize_file_transfer_offer(payload) else {
            return;
        };
        let reject = FileTransferAcceptMsg {
            transfer_id: offer.transfer_id,
            accepted: false,
            resolved_path: String::new(),
            file_size: 0,
            error: reason.to_string(),
        };
        let _ = writer.send_frame(
            MsgType::FileTransferAccept,
            serialize_file_transfer_accept(&reject),
        );
    }

    pub fn handle_complete(&mut self, payload: &[u8], writer: &SecureWriter) {
        let Ok(msg) = deserialize_file_transfer_complete(payload) else {
            return;
        };
        if let Some(mut inc) = self.incoming.remove(&msg.transfer_id) {
            let _ = inc.file.flush();
            drop(inc.file);

            let digest = inc.hasher.finish();
            let digest_ok =
                msg.ok && (msg.sha256.is_empty() || digest.as_ref() == msg.sha256.as_slice());

            let (ok, error) = if !digest_ok {
                let _ = fs::remove_file(&inc.temp_path);
                let err = if !msg.error.is_empty() {
                    msg.error
                } else {
                    "SHA-256 校验不匹配".to_string()
                };
                (false, err)
            } else {
                if inc.final_path.exists() {
                    let _ = fs::remove_file(&inc.final_path);
                }
                match fs::rename(&inc.temp_path, &inc.final_path) {
                    Ok(()) => (true, String::new()),
                    Err(e) => {
                        let _ = fs::remove_file(&inc.temp_path);
                        (false, format!("保存文件失败: {e}"))
                    }
                }
            };

            // Acknowledge verification & disk commit back to sender.
            let ack = FileTransferCompleteMsg {
                transfer_id: inc.transfer_id,
                ok,
                sha256: Vec::new(),
                error: error.clone(),
            };
            let _ = writer.send_frame(
                MsgType::FileTransferComplete,
                serialize_file_transfer_complete(&ack),
            );

            self.progress_updates.push(TransferProgress {
                transfer_id: inc.transfer_id,
                direction: inc.direction,
                file_name: inc.file_name,
                local_path: inc.final_path.to_string_lossy().into_owned(),
                remote_path: inc.remote_path,
                bytes_done: inc.bytes_received,
                total_bytes: inc.expected_size,
                finished: true,
                ok,
                error,
            });
            return;
        }

        // Confirmation ACK from receiver for an outgoing upload that finished streaming EOF.
        if let Some(out) = self.outgoing.remove(&msg.transfer_id) {
            self.progress_updates.push(TransferProgress {
                transfer_id: out.transfer_id,
                direction: out.direction,
                file_name: out.file_name,
                local_path: out.local_path.to_string_lossy().into_owned(),
                remote_path: out.remote_path,
                bytes_done: out.offset,
                total_bytes: out.file_size,
                finished: true,
                ok: msg.ok,
                error: msg.error,
            });
        }
    }

    pub fn handle_cancel(&mut self, payload: &[u8]) {
        let Ok(msg) = deserialize_file_transfer_cancel(payload) else {
            return;
        };
        if let Some(out) = self.outgoing.remove(&msg.transfer_id) {
            self.progress_updates.push(TransferProgress {
                transfer_id: out.transfer_id,
                direction: out.direction,
                file_name: out.file_name,
                local_path: out.local_path.to_string_lossy().into_owned(),
                remote_path: out.remote_path,
                bytes_done: out.offset,
                total_bytes: out.file_size,
                finished: true,
                ok: false,
                error: msg.reason.clone(),
            });
        }
        if let Some(inc) = self.incoming.remove(&msg.transfer_id) {
            drop(inc.file);
            let _ = fs::remove_file(&inc.temp_path);
            self.progress_updates.push(TransferProgress {
                transfer_id: inc.transfer_id,
                direction: inc.direction,
                file_name: inc.file_name,
                local_path: inc.final_path.to_string_lossy().into_owned(),
                remote_path: inc.remote_path,
                bytes_done: inc.bytes_received,
                total_bytes: inc.expected_size,
                finished: true,
                ok: false,
                error: msg.reason,
            });
        }
    }

    /// Pumps outgoing file chunks while strictly respecting bulk queue backpressure so video & input
    /// stay responsive even during full-speed file transfers. Returns `true` if more chunks remain.
    pub fn pump_outgoing(&mut self, writer: &SecureWriter) -> bool {
        if self.outgoing.is_empty() {
            return false;
        }
        if writer.bulk_queued_bytes() >= BULK_BACKPRESSURE_THRESHOLD_BYTES {
            return true;
        }

        let ids: Vec<u32> = self.outgoing.keys().copied().collect();
        let mut completed = Vec::new();
        let mut buf = vec![0u8; FILE_CHUNK_SIZE];

        for id in ids {
            if writer.bulk_queued_bytes() >= BULK_BACKPRESSURE_THRESHOLD_BYTES {
                break;
            }
            let Some(out) = self.outgoing.get_mut(&id) else {
                continue;
            };
            if !out.accepted || out.awaiting_ack {
                continue;
            }
            let Some(file) = out.file.as_mut() else {
                continue;
            };
            match file.read(&mut buf) {
                Ok(0) => {
                    completed.push((id, true, String::new()));
                }
                Ok(n) => {
                    let slice = &buf[..n];
                    out.hasher.update(slice);
                    let chunk_msg = FileTransferChunkMsg {
                        transfer_id: id,
                        offset: out.offset,
                        data: slice.to_vec(),
                    };
                    if writer
                        .send_frame(
                            MsgType::FileTransferChunk,
                            serialize_file_transfer_chunk(&chunk_msg),
                        )
                        .is_err()
                    {
                        completed.push((id, false, "连接已断开".to_string()));
                        continue;
                    }
                    out.offset += n as i64;
                    self.progress_updates.push(TransferProgress {
                        transfer_id: id,
                        direction: out.direction.clone(),
                        file_name: out.file_name.clone(),
                        local_path: out.local_path.to_string_lossy().into_owned(),
                        remote_path: out.remote_path.clone(),
                        bytes_done: out.offset,
                        total_bytes: out.file_size,
                        finished: false,
                        ok: true,
                        error: String::new(),
                    });
                }
                Err(e) => {
                    completed.push((id, false, e.to_string()));
                }
            }
        }

        for (id, ok, err) in completed {
            if ok {
                if let Some(out) = self.outgoing.get_mut(&id) {
                    out.file = None;
                    out.awaiting_ack = true;
                    let hasher = std::mem::replace(&mut out.hasher, Context::new(&SHA256));
                    let sha = hasher.finish().as_ref().to_vec();
                    let complete = FileTransferCompleteMsg {
                        transfer_id: id,
                        ok: true,
                        sha256: sha,
                        error: String::new(),
                    };
                    let _ = writer.send_frame(
                        MsgType::FileTransferComplete,
                        serialize_file_transfer_complete(&complete),
                    );
                    // Wait for receiver's FileTransferComplete confirmation ACK before marking
                    // finished=true so disk rename / SHA-256 failures are reported accurately!
                    self.progress_updates.push(TransferProgress {
                        transfer_id: id,
                        direction: out.direction.clone(),
                        file_name: out.file_name.clone(),
                        local_path: out.local_path.to_string_lossy().into_owned(),
                        remote_path: out.remote_path.clone(),
                        bytes_done: out.offset,
                        total_bytes: out.file_size,
                        finished: false,
                        ok: true,
                        error: String::new(),
                    });
                }
            } else if let Some(out) = self.outgoing.remove(&id) {
                let complete = FileTransferCompleteMsg {
                    transfer_id: id,
                    ok: false,
                    sha256: Vec::new(),
                    error: err.clone(),
                };
                let _ = writer.send_frame(
                    MsgType::FileTransferComplete,
                    serialize_file_transfer_complete(&complete),
                );
                self.progress_updates.push(TransferProgress {
                    transfer_id: id,
                    direction: out.direction,
                    file_name: out.file_name,
                    local_path: out.local_path.to_string_lossy().into_owned(),
                    remote_path: out.remote_path,
                    bytes_done: out.offset,
                    total_bytes: out.file_size,
                    finished: true,
                    ok: false,
                    error: err,
                });
            }
        }

        self.outgoing.values().any(|o| !o.awaiting_ack)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connection::SecureConnection;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn file_upload_roundtrip_verifies_sha256() {
        let tmp = std::env::temp_dir().join(format!(
            "nyan_ft_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let src_file = tmp.join("sample.bin");
        let dst_dir = tmp.join("recv");
        fs::create_dir_all(&dst_dir).unwrap();

        let content: Vec<u8> = (0..(150 * 1024)).map(|i| ((i * 31) % 256) as u8).collect();
        fs::write(&src_file, &content).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c_res, s_res) =
            tokio::join!(TcpStream::connect(addr), listener.accept());
        let (s_stream, _) = s_res.unwrap();
        let (mut c_rx, c_tx) = SecureConnection::from_tcp(c_res.unwrap()).unwrap();
        let (mut s_rx, s_tx) = SecureConnection::from_tcp(s_stream).unwrap();

        let mut client_ft = FileTransferManager::new();
        let mut server_ft = FileTransferManager::new();

        client_ft
            .start_upload(&src_file, dst_dir.to_str().unwrap(), &c_tx)
            .unwrap();

        // Pump messages between client and server until upload finishes AND client receives completion ACK
        let mut server_done = false;
        let mut client_got_complete_ack = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while (!server_done || !client_got_complete_ack) && tokio::time::Instant::now() < deadline {
            client_ft.pump_outgoing(&c_tx);
            tokio::select! {
                Ok(f) = s_rx.recv_frame() => {
                    match f.msg_type {
                        MsgType::FileTransferOffer => server_ft.handle_offer(&f.payload, &dst_dir, &s_tx),
                        MsgType::FileTransferChunk => server_ft.handle_chunk(&f.payload, &s_tx),
                        MsgType::FileTransferComplete => {
                            server_ft.handle_complete(&f.payload, &s_tx);
                            server_done = true;
                        }
                        _ => {}
                    }
                }
                Ok(f) = c_rx.recv_frame() => {
                    match f.msg_type {
                        MsgType::FileTransferAccept => client_ft.handle_accept(&f.payload),
                        MsgType::FileTransferComplete => {
                            let ack = deserialize_file_transfer_complete(&f.payload).unwrap();
                            assert!(ack.ok, "Receiver completion ACK should report ok=true");
                            assert!(ack.error.is_empty());
                            // Passing ACK into client handle_complete must be a safe no-op (no echo loop)
                            client_ft.handle_complete(&f.payload, &c_tx);
                            client_got_complete_ack = true;
                        }
                        _ => {}
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(5)) => {}
            }
        }

        assert!(server_done);
        assert!(client_got_complete_ack, "Sender must receive receiver FileTransferComplete confirmation ACK");
        let client_updates = client_ft.take_progress_updates();
        assert!(
            client_updates.iter().any(|p| p.finished && p.ok),
            "Client must emit finished=true ok=true after receiving receiver ACK"
        );
        let received_bytes = fs::read(dst_dir.join("sample.bin")).unwrap();
        assert_eq!(received_bytes, content);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn upload_to_empty_remote_dir_saves_to_default_receive_dir() {
        let tmp = std::env::temp_dir().join(format!("nyan_ft_root_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let src_file = tmp.join("root_upload.txt");
        let default_dir = tmp.join("desktop");
        fs::create_dir_all(&default_dir).unwrap();
        fs::write(&src_file, b"hello desktop").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c_res, s_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (s_stream, _) = s_res.unwrap();
        let (mut c_rx, c_tx) = SecureConnection::from_tcp(c_res.unwrap()).unwrap();
        let (mut s_rx, s_tx) = SecureConnection::from_tcp(s_stream).unwrap();

        let mut client_ft = FileTransferManager::new();
        let mut server_ft = FileTransferManager::new();
        client_ft.start_upload(&src_file, "", &c_tx).unwrap();

        let mut done = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !done && tokio::time::Instant::now() < deadline {
            client_ft.pump_outgoing(&c_tx);
            tokio::select! {
                Ok(f) = s_rx.recv_frame() => match f.msg_type {
                    MsgType::FileTransferOffer => server_ft.handle_offer(&f.payload, &default_dir, &s_tx),
                    MsgType::FileTransferChunk => server_ft.handle_chunk(&f.payload, &s_tx),
                    MsgType::FileTransferComplete => server_ft.handle_complete(&f.payload, &s_tx),
                    _ => {}
                },
                Ok(f) = c_rx.recv_frame() => match f.msg_type {
                    MsgType::FileTransferAccept => client_ft.handle_accept(&f.payload),
                    MsgType::FileTransferComplete => {
                        client_ft.handle_complete(&f.payload, &c_tx);
                        done = true;
                    }
                    _ => {}
                },
                _ = tokio::time::sleep(std::time::Duration::from_millis(5)) => {}
            }
        }
        assert!(done);
        assert_eq!(fs::read(default_dir.join("root_upload.txt")).unwrap(), b"hello desktop");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn mkdir_at_empty_root_returns_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c_res, s_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (s_stream, _) = s_res.unwrap();
        let (mut c_rx, _c_tx) = SecureConnection::from_tcp(c_res.unwrap()).unwrap();
        let (_s_rx, s_tx) = SecureConnection::from_tcp(s_stream).unwrap();

        let server_ft = FileTransferManager::new();
        let req = nyan_wire::serialize_file_mkdir_request(42, "", "NewFolder");
        server_ft.handle_file_mkdir_request(&req, &s_tx);

        let resp_frame = tokio::time::timeout(std::time::Duration::from_secs(2), c_rx.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp_frame.msg_type, MsgType::FileMkdirResponse);
        let (req_id, ok, err) = nyan_wire::deserialize_file_mkdir_response(&resp_frame.payload).unwrap();
        assert_eq!(req_id, 42);
        assert!(!ok);
        assert!(!err.is_empty());
    }
}
