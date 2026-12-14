use serde::{Deserialize, Serialize};

pub const LAN_BEACON_MAGIC: &str = "NyanDesk-LAN-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanBeacon {
    pub magic: String,
    pub device_id: String,
    pub host_name: String,
    pub listen_port: u16,
    pub host_enabled: bool,
    #[serde(default = "default_monitor_count")]
    pub monitor_count: u32,
}

fn default_monitor_count() -> u32 {
    1
}

impl LanBeacon {
    pub fn new(
        device_id: impl Into<String>,
        host_name: impl Into<String>,
        listen_port: u16,
        host_enabled: bool,
        monitor_count: u32,
    ) -> Self {
        Self {
            magic: LAN_BEACON_MAGIC.to_string(),
            device_id: device_id.into(),
            host_name: host_name.into(),
            listen_port,
            host_enabled,
            monitor_count: monitor_count.max(1),
        }
    }

    pub fn is_valid(&self) -> bool {
        self.magic == LAN_BEACON_MAGIC && !self.device_id.is_empty()
    }
}
