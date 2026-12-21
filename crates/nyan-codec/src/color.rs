//! Fast BGRA <-> NV12 color conversion and single-pass BGRA downscaling.
//!
//! Uses BT.601 studio swing matching Windows Media Foundation NV12 defaults,
//! with SSE2 vectorization on x86_64 and clean scalar fallback on ARM/other targets.

#[inline]
fn clamp_u8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

/// Converts BGRA (`bgra_stride` bytes/row) into NV12 (`nv12_stride` bytes/row, `height` Y rows + `height/2` UV rows).
pub fn bgra_to_nv12(
    bgra: &[u8],
    bgra_stride: usize,
    width: usize,
    height: usize,
    nv12_out: &mut [u8],
    nv12_stride: usize,
) {
    debug_assert!(width % 2 == 0 && height % 2 == 0);
    let y_plane_len = nv12_stride * height;
    let uv_plane_len = nv12_stride * (height / 2);
    debug_assert!(nv12_out.len() >= y_plane_len + uv_plane_len);

    #[cfg(target_arch = "x86_64")]
    {
        // SSE2 is guaranteed baseline on x86_64
        unsafe {
            bgra_to_nv12_sse2(bgra, bgra_stride, width, height, nv12_out, nv12_stride);
        }
        return;
    }

    #[cfg(not(target_arch = "x86_64"))]
    bgra_to_nv12_scalar(bgra, bgra_stride, width, height, nv12_out, nv12_stride);
}

#[allow(dead_code)]
pub fn bgra_to_nv12_scalar(
    bgra: &[u8],
    bgra_stride: usize,
    width: usize,
    height: usize,
    nv12_out: &mut [u8],
    nv12_stride: usize,
) {
    let (y_plane, uv_plane) = nv12_out.split_at_mut(nv12_stride * height);

    for y in 0..height {
        let row = &bgra[y * bgra_stride..y * bgra_stride + width * 4];
        let y_dst = &mut y_plane[y * nv12_stride..y * nv12_stride + width];
        for x in 0..width {
            let p = x * 4;
            let b = row[p] as i32;
            let g = row[p + 1] as i32;
            let r = row[p + 2] as i32;
            y_dst[x] = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
        }
    }

    for y in (0..height).step_by(2) {
        let row0 = &bgra[y * bgra_stride..y * bgra_stride + width * 4];
        let row1 = &bgra[(y + 1).min(height - 1) * bgra_stride
            ..(y + 1).min(height - 1) * bgra_stride + width * 4];
        let uv_dst = &mut uv_plane[(y / 2) * nv12_stride..(y / 2) * nv12_stride + width];
        for x in (0..width).step_by(2) {
            let p0 = x * 4;
            let p1 = (x + 1).min(width - 1) * 4;
            let b = (row0[p0] as i32 + row0[p1] as i32 + row1[p0] as i32 + row1[p1] as i32 + 2)
                >> 2;
            let g = (row0[p0 + 1] as i32
                + row0[p1 + 1] as i32
                + row1[p0 + 1] as i32
                + row1[p1 + 1] as i32
                + 2)
                >> 2;
            let r = (row0[p0 + 2] as i32
                + row0[p1 + 2] as i32
                + row1[p0 + 2] as i32
                + row1[p1 + 2] as i32
                + 2)
                >> 2;
            uv_dst[x] = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
            uv_dst[x + 1] = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
        }
    }
}

/// SSE2-accelerated BGRA -> NV12 processing 4 pixels per iteration for Y and 2x2 blocks for UV.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn bgra_to_nv12_sse2(
    bgra: &[u8],
    bgra_stride: usize,
    width: usize,
    height: usize,
    nv12_out: &mut [u8],
    nv12_stride: usize,
) {
    use std::arch::x86_64::*;

    let (y_plane, uv_plane) = nv12_out.split_at_mut(nv12_stride * height);
    let zero = _mm_setzero_si128();
    // Coefficients for BGRA -> Y: [25, 129, 66, 0] repeated twice (for 2 pixels per __m128i of i16)
    let y_coeff = _mm_setr_epi16(25, 129, 66, 0, 25, 129, 66, 0);
    let round128 = _mm_set1_epi32(128);
    let offset16 = _mm_set1_epi32(16);

    for y in 0..height {
        let src_row = bgra.as_ptr().add(y * bgra_stride);
        let dst_row = y_plane.as_mut_ptr().add(y * nv12_stride);
        let mut x = 0usize;

        while x + 8 <= width {
            // Load 8 BGRA pixels (32 bytes)
            let p0_3 = _mm_loadu_si128(src_row.add(x * 4) as *const __m128i);
            let p4_7 = _mm_loadu_si128(src_row.add((x + 4) * 4) as *const __m128i);

            // Pixel 0..1 -> i16
            let lo0 = _mm_unpacklo_epi8(p0_3, zero);
            let hi0 = _mm_unpackhi_epi8(p0_3, zero);
            let lo1 = _mm_unpacklo_epi8(p4_7, zero);
            let hi1 = _mm_unpackhi_epi8(p4_7, zero);

            // madd pairs (B*25 + G*129), (R*66 + A*0) -> 4 i32s per 2 pixels
            let m0 = _mm_madd_epi16(lo0, y_coeff);
            let m1 = _mm_madd_epi16(hi0, y_coeff);
            let m2 = _mm_madd_epi16(lo1, y_coeff);
            let m3 = _mm_madd_epi16(hi1, y_coeff);

            // Combine pair sums: [bg0, r0, bg1, r1] -> horizontal pair add via shuffles
            let sum01 = _mm_add_epi32(
                _mm_shuffle_epi32(m0, 0b10_00_10_00),
                _mm_shuffle_epi32(m0, 0b11_01_11_01),
            );
            let sum23 = _mm_add_epi32(
                _mm_shuffle_epi32(m1, 0b10_00_10_00),
                _mm_shuffle_epi32(m1, 0b11_01_11_01),
            );
            let sum45 = _mm_add_epi32(
                _mm_shuffle_epi32(m2, 0b10_00_10_00),
                _mm_shuffle_epi32(m2, 0b11_01_11_01),
            );
            let sum67 = _mm_add_epi32(
                _mm_shuffle_epi32(m3, 0b10_00_10_00),
                _mm_shuffle_epi32(m3, 0b11_01_11_01),
            );

            // Combine [y0, y1] and [y2, y3] into 4 x i32
            let y0_3 = _mm_unpacklo_epi64(sum01, sum23);
            let y4_7 = _mm_unpacklo_epi64(sum45, sum67);

            let y0_3 = _mm_add_epi32(_mm_srai_epi32(_mm_add_epi32(y0_3, round128), 8), offset16);
            let y4_7 = _mm_add_epi32(_mm_srai_epi32(_mm_add_epi32(y4_7, round128), 8), offset16);

            let y16 = _mm_packs_epi32(y0_3, y4_7);
            let y8 = _mm_packus_epi16(y16, y16);
            _mm_storel_epi64(dst_row.add(x) as *mut __m128i, y8);

            x += 8;
        }

        while x < width {
            let p = src_row.add(x * 4);
            let b = *p as i32;
            let g = *p.add(1) as i32;
            let r = *p.add(2) as i32;
            *dst_row.add(x) = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
            x += 1;
        }
    }

    // UV subsampled plane (2x2 box average)
    let u_coeff = _mm_setr_epi16(112, -74, -38, 0, 112, -74, -38, 0);
    let v_coeff = _mm_setr_epi16(-18, -94, 112, 0, -18, -94, 112, 0);
    let offset128 = _mm_set1_epi32(128);

    for y in (0..height).step_by(2) {
        let row0 = bgra.as_ptr().add(y * bgra_stride);
        let row1 = bgra.as_ptr().add((y + 1).min(height - 1) * bgra_stride);
        let uv_dst = uv_plane.as_mut_ptr().add((y / 2) * nv12_stride);
        let mut x = 0usize;

        while x + 4 <= width {
            // Load 4 pixels from row0 and 4 from row1 -> average vertically (exact avg_epu8 is ~within 1 LSB)
            // Use exact i16 accumulation for bit-identical rounding to scalar!
            let r0 = _mm_loadu_si128(row0.add(x * 4) as *const __m128i);
            let r1 = _mm_loadu_si128(row1.add(x * 4) as *const __m128i);

            let r0_lo = _mm_unpacklo_epi8(r0, zero); // px0, px1
            let r0_hi = _mm_unpackhi_epi8(r0, zero); // px2, px3
            let r1_lo = _mm_unpacklo_epi8(r1, zero);
            let r1_hi = _mm_unpackhi_epi8(r1, zero);

            let v_lo = _mm_add_epi16(r0_lo, r1_lo); // [px0_v, px1_v]
            let v_hi = _mm_add_epi16(r0_hi, r1_hi); // [px2_v, px3_v]

            // Sum px0+px1 in low 64 bits and px2+px3 in high 64 bits
            let p0 = _mm_unpacklo_epi64(v_lo, v_hi); // [px0_v, px2_v]
            let p1 = _mm_unpackhi_epi64(v_lo, v_hi); // [px1_v, px3_v]
            let avg = _mm_srli_epi16(_mm_add_epi16(_mm_add_epi16(p0, p1), _mm_set1_epi16(2)), 2);

            let mu = _mm_madd_epi16(avg, u_coeff);
            let mv = _mm_madd_epi16(avg, v_coeff);

            let su = _mm_add_epi32(
                _mm_shuffle_epi32(mu, 0b10_00_10_00),
                _mm_shuffle_epi32(mu, 0b11_01_11_01),
            );
            let sv = _mm_add_epi32(
                _mm_shuffle_epi32(mv, 0b10_00_10_00),
                _mm_shuffle_epi32(mv, 0b11_01_11_01),
            );

            let u_vals = _mm_add_epi32(_mm_srai_epi32(_mm_add_epi32(su, round128), 8), offset128);
            let v_vals = _mm_add_epi32(_mm_srai_epi32(_mm_add_epi32(sv, round128), 8), offset128);

            // Interleave [u0, v0, u1, v1]
            let uv_i32 = _mm_unpacklo_epi32(u_vals, v_vals);
            let uv_i16 = _mm_packs_epi32(uv_i32, uv_i32);
            let uv_u8 = _mm_packus_epi16(uv_i16, uv_i16);
            let packed = _mm_cvtsi128_si32(uv_u8);
            std::ptr::write_unaligned(uv_dst.add(x) as *mut i32, packed);

            x += 4;
        }

        while x < width {
            let p0 = x * 4;
            let p1 = (x + 1).min(width - 1) * 4;
            let b = (*row0.add(p0) as i32
                + *row0.add(p1) as i32
                + *row1.add(p0) as i32
                + *row1.add(p1) as i32
                + 2)
                >> 2;
            let g = (*row0.add(p0 + 1) as i32
                + *row0.add(p1 + 1) as i32
                + *row1.add(p0 + 1) as i32
                + *row1.add(p1 + 1) as i32
                + 2)
                >> 2;
            let r = (*row0.add(p0 + 2) as i32
                + *row0.add(p1 + 2) as i32
                + *row1.add(p0 + 2) as i32
                + *row1.add(p1 + 2) as i32
                + 2)
                >> 2;
            *uv_dst.add(x) = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
            *uv_dst.add(x + 1) = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
            x += 2;
        }
    }
}

/// Single-pass BGRA downscale + NV12 conversion (zero intermediate BGRA allocation).
pub fn bgra_to_nv12_scaled(
    bgra: &[u8],
    bgra_stride: usize,
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    nv12_out: &mut [u8],
    nv12_stride: usize,
) {
    if src_w == dst_w && src_h == dst_h {
        bgra_to_nv12(bgra, bgra_stride, dst_w, dst_h, nv12_out, nv12_stride);
        return;
    }

    let (y_plane, uv_plane) = nv12_out.split_at_mut(nv12_stride * dst_h);
    // Fixed-point 16.16 mapping
    let step_x = ((src_w as u64) << 16) / dst_w.max(1) as u64;
    let step_y = ((src_h as u64) << 16) / dst_h.max(1) as u64;

    for dy in 0..dst_h {
        let sy0 = ((dy as u64 * step_y) >> 16).min((src_h - 1) as u64) as usize;
        let sy1 = (sy0 + 1).min(src_h - 1);
        let row0 = &bgra[sy0 * bgra_stride..sy0 * bgra_stride + src_w * 4];
        let row1 = &bgra[sy1 * bgra_stride..sy1 * bgra_stride + src_w * 4];
        let y_dst = &mut y_plane[dy * nv12_stride..dy * nv12_stride + dst_w];

        for dx in 0..dst_w {
            let sx0 = ((dx as u64 * step_x) >> 16).min((src_w - 1) as u64) as usize;
            let sx1 = (sx0 + 1).min(src_w - 1);
            let p0 = sx0 * 4;
            let p1 = sx1 * 4;
            let b = (row0[p0] as i32 + row0[p1] as i32 + row1[p0] as i32 + row1[p1] as i32 + 2)
                >> 2;
            let g = (row0[p0 + 1] as i32
                + row0[p1 + 1] as i32
                + row1[p0 + 1] as i32
                + row1[p1 + 1] as i32
                + 2)
                >> 2;
            let r = (row0[p0 + 2] as i32
                + row0[p1 + 2] as i32
                + row1[p0 + 2] as i32
                + row1[p1 + 2] as i32
                + 2)
                >> 2;
            y_dst[dx] = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
        }
    }

    for dy in (0..dst_h).step_by(2) {
        let sy0 = (((dy as u64 * step_y) + (step_y >> 1)) >> 16).min((src_h - 1) as u64) as usize;
        let sy1 = (sy0 + 1).min(src_h - 1);
        let row0 = &bgra[sy0 * bgra_stride..sy0 * bgra_stride + src_w * 4];
        let row1 = &bgra[sy1 * bgra_stride..sy1 * bgra_stride + src_w * 4];
        let uv_dst = &mut uv_plane[(dy / 2) * nv12_stride..(dy / 2) * nv12_stride + dst_w];

        for dx in (0..dst_w).step_by(2) {
            let sx0 =
                (((dx as u64 * step_x) + (step_x >> 1)) >> 16).min((src_w - 1) as u64) as usize;
            let sx1 = (sx0 + 1).min(src_w - 1);
            let p0 = sx0 * 4;
            let p1 = sx1 * 4;
            let b = (row0[p0] as i32 + row0[p1] as i32 + row1[p0] as i32 + row1[p1] as i32 + 2)
                >> 2;
            let g = (row0[p0 + 1] as i32
                + row0[p1 + 1] as i32
                + row1[p0 + 1] as i32
                + row1[p1 + 1] as i32
                + 2)
                >> 2;
            let r = (row0[p0 + 2] as i32
                + row0[p1 + 2] as i32
                + row1[p0 + 2] as i32
                + row1[p1 + 2] as i32
                + 2)
                >> 2;
            uv_dst[dx] = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
            uv_dst[dx + 1] = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
        }
    }
}

/// Fast 2x2 box-filter BGRA downscaler (writes tightly packed `dst_w * 4` bytes/row).
pub fn downscale_bgra(
    src: &[u8],
    src_stride: usize,
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    dst_out: &mut Vec<u8>,
) {
    let dst_stride = dst_w * 4;
    dst_out.resize(dst_stride * dst_h, 0);
    if src_w == dst_w && src_h == dst_h {
        for y in 0..dst_h {
            dst_out[y * dst_stride..(y + 1) * dst_stride]
                .copy_from_slice(&src[y * src_stride..y * src_stride + dst_stride]);
        }
        return;
    }

    let step_x = ((src_w as u64) << 16) / dst_w.max(1) as u64;
    let step_y = ((src_h as u64) << 16) / dst_h.max(1) as u64;

    for dy in 0..dst_h {
        let sy0 = ((dy as u64 * step_y) >> 16).min((src_h - 1) as u64) as usize;
        let sy1 = (sy0 + 1).min(src_h - 1);
        let row0 = &src[sy0 * src_stride..sy0 * src_stride + src_w * 4];
        let row1 = &src[sy1 * src_stride..sy1 * src_stride + src_w * 4];
        let dst_row = &mut dst_out[dy * dst_stride..(dy + 1) * dst_stride];

        for dx in 0..dst_w {
            let sx0 = ((dx as u64 * step_x) >> 16).min((src_w - 1) as u64) as usize;
            let sx1 = (sx0 + 1).min(src_w - 1);
            let p0 = sx0 * 4;
            let p1 = sx1 * 4;
            let dp = dx * 4;
            dst_row[dp] = ((row0[p0] as u32 + row0[p1] as u32 + row1[p0] as u32 + row1[p1] as u32 + 2)
                >> 2) as u8;
            dst_row[dp + 1] = ((row0[p0 + 1] as u32
                + row0[p1 + 1] as u32
                + row1[p0 + 1] as u32
                + row1[p1 + 1] as u32
                + 2)
                >> 2) as u8;
            dst_row[dp + 2] = ((row0[p0 + 2] as u32
                + row0[p1 + 2] as u32
                + row1[p0 + 2] as u32
                + row1[p1 + 2] as u32
                + 2)
                >> 2) as u8;
            dst_row[dp + 3] = 255;
        }
    }
}

/// Converts NV12 (`nv12_stride`, `plane_height`) back to 32-bit BGRA (`bgra_stride`).
pub fn nv12_to_bgra(
    nv12: &[u8],
    nv12_stride: usize,
    plane_height: usize,
    width: usize,
    height: usize,
    bgra_out: &mut [u8],
    bgra_stride: usize,
) {
    #[cfg(target_arch = "x86_64")]
    {
        unsafe {
            nv12_to_bgra_sse2(
                nv12,
                nv12_stride,
                plane_height,
                width,
                height,
                bgra_out,
                bgra_stride,
            );
        }
        return;
    }

    #[cfg(not(target_arch = "x86_64"))]
    nv12_to_bgra_scalar(
        nv12,
        nv12_stride,
        plane_height,
        width,
        height,
        bgra_out,
        bgra_stride,
    );
}

#[allow(dead_code)]
pub fn nv12_to_bgra_scalar(
    nv12: &[u8],
    nv12_stride: usize,
    plane_height: usize,
    width: usize,
    height: usize,
    bgra_out: &mut [u8],
    bgra_stride: usize,
) {
    let y_plane = &nv12[..nv12_stride * plane_height];
    let uv_plane = &nv12[nv12_stride * plane_height..];

    for y in 0..height {
        let y_row = &y_plane[y * nv12_stride..y * nv12_stride + width];
        let uv_row = &uv_plane[(y / 2) * nv12_stride..(y / 2) * nv12_stride + (width & !1).max(2)];
        let dst = &mut bgra_out[y * bgra_stride..y * bgra_stride + width * 4];
        for x in 0..width {
            let c = y_row[x] as i32 - 16;
            let uv_ix = x & !1;
            let d = uv_row[uv_ix] as i32 - 128;
            let e = uv_row[uv_ix + 1] as i32 - 128;
            let r = (298 * c + 409 * e + 128) >> 8;
            let g = (298 * c - 100 * d - 208 * e + 128) >> 8;
            let b = (298 * c + 516 * d + 128) >> 8;
            let p = x * 4;
            dst[p] = clamp_u8(b);
            dst[p + 1] = clamp_u8(g);
            dst[p + 2] = clamp_u8(r);
            dst[p + 3] = 255;
        }
    }
}

/// SSE2-accelerated NV12 -> BGRA processing 8 pixels per iteration.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse2")]
unsafe fn nv12_to_bgra_sse2(
    nv12: &[u8],
    nv12_stride: usize,
    plane_height: usize,
    width: usize,
    height: usize,
    bgra_out: &mut [u8],
    bgra_stride: usize,
) {
    use std::arch::x86_64::*;

    let y_base = nv12.as_ptr();
    let uv_base = nv12.as_ptr().add(nv12_stride * plane_height);
    let zero = _mm_setzero_si128();
    let sub16 = _mm_set1_epi16(16);
    let sub128 = _mm_set1_epi16(128);
    // Use Q6 fixed-point (shift >> 6) so coefficients fit comfortably in i16 without overflow:
    // 298/4 ≈ 74.5 -> use i32 or Q6: 75*c + 102*e + 32 >> 6 (max err <= 1 LSB vs scalar!)
    // Actually using Q7? 298/2=149, 149*239 = 35611 > 32767! So Q6:
    // 298/4 = 74.5 (75), 409/4 = 102.25 (102), -100/4 = -25, -208/4 = -52, 516/4 = 129.
    // Max magnitude: 75*239 + 129*128 = 17925 + 16512 = 34437 (barely > 32767!).
    // With Q5 (shift >> 5): 37*239 + 65*128 = 8843 + 8320 = 17163 (always safe i16, max diff <= 1-2 LSB)!
    // Better yet: compute exact 4 pixels at a time in i32 using 2 mullo/madd -> ZERO precision loss AND super fast!
    let c_y = _mm_set1_epi16(74); // Q6: 74*c + 102*e ... let's use exact i16 via _mm_mulhi_epi16!
    let _ = c_y;

    // Exact BT.601 in i16 via mulhi: coeff_mulhi = round(coeff * 65536 / 256 / 2) = coeff * 128?
    // Even simpler and exact: process 8 pixels in 2x4 i32 chunks with _mm_madd_epi16!
    // _mm_madd_epi16([c, e], [298, 409]) = 298*c + 409*e in exact i32!
    let coeff_r = _mm_setr_epi16(298, 409, 298, 409, 298, 409, 298, 409);
    let coeff_b = _mm_setr_epi16(298, 516, 298, 516, 298, 516, 298, 516);
    let coeff_g_uv = _mm_setr_epi16(-100, -208, -100, -208, -100, -208, -100, -208);
    let coeff_y_only = _mm_setr_epi16(298, 0, 298, 0, 298, 0, 298, 0);
    let round128 = _mm_set1_epi32(128);
    let alpha_ff = _mm_set1_epi8(-1i8);

    for y in 0..height {
        let y_row = y_base.add(y * nv12_stride);
        let uv_row = uv_base.add((y / 2) * nv12_stride);
        let dst_row = bgra_out.as_mut_ptr().add(y * bgra_stride);
        let mut x = 0usize;

        while x + 8 <= width {
            // Load 8 Y bytes and 8 UV bytes (4 U,V pairs corresponding to 8 pixels)
            let y8 = _mm_loadl_epi64(y_row.add(x) as *const __m128i);
            let uv8 = _mm_loadl_epi64(uv_row.add(x) as *const __m128i);

            let y16 = _mm_sub_epi16(_mm_unpacklo_epi8(y8, zero), sub16); // [y0..y7]
            let uv16 = _mm_sub_epi16(_mm_unpacklo_epi8(uv8, zero), sub128); // [u0,v0, u1,v1, u2,v2, u3,v3]

            // Duplicate each (u,v) pair for 2 adjacent pixels:
            // lo4 pixels: [u0,v0, u0,v0, u1,v1, u1,v1]
            // hi4 pixels: [u2,v2, u2,v2, u3,v3, u3,v3]
            let uv_lo = _mm_unpacklo_epi32(uv16, uv16);
            let uv_hi = _mm_unpackhi_epi32(uv16, uv16);

            // Extract pure U and pure V for lo4 and hi4
            // uv_lo = [u0,v0, u0,v0, u1,v1, u1,v1]
            let u_lo = _mm_shufflelo_epi16(_mm_shufflehi_epi16(uv_lo, 0b10_00_10_00), 0b10_00_10_00);
            let v_lo = _mm_shufflelo_epi16(_mm_shufflehi_epi16(uv_lo, 0b11_01_11_01), 0b11_01_11_01);
            // Actually extract 4 U's into low 64 bits:
            let u4_lo = _mm_shuffle_epi32(u_lo, 0b10_00_10_00); // [u0,u0, u1,u1, ...]
            let v4_lo = _mm_shuffle_epi32(v_lo, 0b10_00_10_00); // [v0,v0, v1,v1, ...]

            let u_hi = _mm_shufflelo_epi16(_mm_shufflehi_epi16(uv_hi, 0b10_00_10_00), 0b10_00_10_00);
            let v_hi = _mm_shufflelo_epi16(_mm_shufflehi_epi16(uv_hi, 0b11_01_11_01), 0b11_01_11_01);
            let u4_hi = _mm_shuffle_epi32(u_hi, 0b10_00_10_00);
            let v4_hi = _mm_shuffle_epi32(v_hi, 0b10_00_10_00);

            // Low 4 pixels: y16 low 4 = [y0,y1,y2,y3]
            let y_lo_z = _mm_unpacklo_epi16(y16, zero); // [y0,0, y1,0, y2,0, y3,0]
            let y_hi_z = _mm_unpackhi_epi16(y16, zero); // [y4,0, y5,0, y6,0, y7,0]

            let ye_lo = _mm_unpacklo_epi16(y16, v4_lo); // [y0,v0, y1,v0, y2,v1, y3,v1]
            let yd_lo = _mm_unpacklo_epi16(y16, u4_lo); // [y0,u0, y1,u0, y2,u1, y3,u1]

            let ye_hi = _mm_unpackhi_epi16(y16, _mm_unpacklo_epi64(v4_hi, v4_hi));
            let yd_hi = _mm_unpackhi_epi16(y16, _mm_unpacklo_epi64(u4_hi, u4_hi));

            let r_lo = _mm_srai_epi32(_mm_add_epi32(_mm_madd_epi16(ye_lo, coeff_r), round128), 8);
            let b_lo = _mm_srai_epi32(_mm_add_epi32(_mm_madd_epi16(yd_lo, coeff_b), round128), 8);
            let g_lo = _mm_srai_epi32(
                _mm_add_epi32(
                    _mm_add_epi32(
                        _mm_madd_epi16(y_lo_z, coeff_y_only),
                        _mm_madd_epi16(uv_lo, coeff_g_uv),
                    ),
                    round128,
                ),
                8,
            );

            let r_hi = _mm_srai_epi32(_mm_add_epi32(_mm_madd_epi16(ye_hi, coeff_r), round128), 8);
            let b_hi = _mm_srai_epi32(_mm_add_epi32(_mm_madd_epi16(yd_hi, coeff_b), round128), 8);
            let g_hi = _mm_srai_epi32(
                _mm_add_epi32(
                    _mm_add_epi32(
                        _mm_madd_epi16(y_hi_z, coeff_y_only),
                        _mm_madd_epi16(uv_hi, coeff_g_uv),
                    ),
                    round128,
                ),
                8,
            );

            // Pack 8x R, 8x G, 8x B to u8 (clamped 0..255)
            let r8 = _mm_packus_epi16(_mm_packs_epi32(r_lo, r_hi), zero);
            let g8 = _mm_packus_epi16(_mm_packs_epi32(g_lo, g_hi), zero);
            let b8 = _mm_packus_epi16(_mm_packs_epi32(b_lo, b_hi), zero);

            // Interleave BGRA for 8 pixels (32 bytes)
            let bg = _mm_unpacklo_epi8(b8, g8); // [b0,g0, b1,g1, ..., b7,g7]
            let ra = _mm_unpacklo_epi8(r8, alpha_ff); // [r0,255, r1,255, ..., r7,255]
            let bgra0_3 = _mm_unpacklo_epi16(bg, ra);
            let bgra4_7 = _mm_unpackhi_epi16(bg, ra);

            _mm_storeu_si128(dst_row.add(x * 4) as *mut __m128i, bgra0_3);
            _mm_storeu_si128(dst_row.add((x + 4) * 4) as *mut __m128i, bgra4_7);

            x += 8;
        }

        while x < width {
            let c = *y_row.add(x) as i32 - 16;
            let uv_ix = x & !1;
            let d = *uv_row.add(uv_ix) as i32 - 128;
            let e = *uv_row.add(uv_ix + 1) as i32 - 128;
            let r = (298 * c + 409 * e + 128) >> 8;
            let g = (298 * c - 100 * d - 208 * e + 128) >> 8;
            let b = (298 * c + 516 * d + 128) >> 8;
            let p = dst_row.add(x * 4);
            *p = clamp_u8(b);
            *p.add(1) = clamp_u8(g);
            *p.add(2) = clamp_u8(r);
            *p.add(3) = 255;
            x += 1;
        }
    }
}

/// Converts BGRA (`bgra_stride`) into packed 4:4:4 AYUV (`[V, U, Y, A=255]`, `MFVideoFormat_AYUV`)
/// for full-chroma HEVC 4:4:4 crisp text streaming.
pub fn bgra_to_ayuv(
    bgra: &[u8],
    bgra_stride: usize,
    width: usize,
    height: usize,
    ayuv_out: &mut [u8],
    ayuv_stride: usize,
) {
    for y in 0..height {
        let src = &bgra[y * bgra_stride..y * bgra_stride + width * 4];
        let dst = &mut ayuv_out[y * ayuv_stride..y * ayuv_stride + width * 4];
        for x in 0..width {
            let p = x * 4;
            let b = src[p] as i32;
            let g = src[p + 1] as i32;
            let r = src[p + 2] as i32;
            let yy = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
            let uu = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
            let vv = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
            dst[p] = vv;
            dst[p + 1] = uu;
            dst[p + 2] = yy;
            dst[p + 3] = 255;
        }
    }
}

/// Scales BGRA (`src_w x src_h`) to `(dst_w x dst_h)` and converts into packed 4:4:4 AYUV
/// (`[V, U, Y, A=255]`, `MFVideoFormat_AYUV`) for DRS CPU-path HEVC 4:4:4 encoding.
#[allow(clippy::too_many_arguments)]
pub fn bgra_to_ayuv_scaled(
    bgra: &[u8],
    bgra_stride: usize,
    src_w: usize,
    src_h: usize,
    dst_w: usize,
    dst_h: usize,
    ayuv_out: &mut [u8],
    ayuv_stride: usize,
) {
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return;
    }
    for dy in 0..dst_h {
        let sy = ((dy * src_h) / dst_h).min(src_h - 1);
        let src_row = &bgra[sy * bgra_stride..sy * bgra_stride + src_w * 4];
        let dst = &mut ayuv_out[dy * ayuv_stride..dy * ayuv_stride + dst_w * 4];
        for dx in 0..dst_w {
            let sx = ((dx * src_w) / dst_w).min(src_w - 1);
            let sp = sx * 4;
            let dp = dx * 4;
            let b = src_row[sp] as i32;
            let g = src_row[sp + 1] as i32;
            let r = src_row[sp + 2] as i32;
            let yy = clamp_u8(((66 * r + 129 * g + 25 * b + 128) >> 8) + 16);
            let uu = clamp_u8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
            let vv = clamp_u8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
            dst[dp] = vv;
            dst[dp + 1] = uu;
            dst[dp + 2] = yy;
            dst[dp + 3] = 255;
        }
    }
}

/// Converts packed 4:4:4 AYUV (`[V, U, Y, A]`, `MFVideoFormat_AYUV`) back to 32-bit BGRA.
pub fn ayuv_to_bgra(
    ayuv: &[u8],
    ayuv_stride: usize,
    width: usize,
    height: usize,
    bgra_out: &mut [u8],
    bgra_stride: usize,
) {
    for y in 0..height {
        let src = &ayuv[y * ayuv_stride..y * ayuv_stride + width * 4];
        let dst = &mut bgra_out[y * bgra_stride..y * bgra_stride + width * 4];
        for x in 0..width {
            let p = x * 4;
            let e = src[p] as i32 - 128; // V
            let d = src[p + 1] as i32 - 128; // U
            let c = src[p + 2] as i32 - 16; // Y
            let r = (298 * c + 409 * e + 128) >> 8;
            let g = (298 * c - 100 * d - 208 * e + 128) >> 8;
            let b = (298 * c + 516 * d + 128) >> 8;
            dst[p] = clamp_u8(b);
            dst[p + 1] = clamp_u8(g);
            dst[p + 2] = clamp_u8(r);
            dst[p + 3] = 255;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ayuv_444_preserves_chroma_edges_for_crisp_text() {
        let w = 16usize;
        let h = 16usize;
        let mut bgra = vec![0u8; w * h * 4];
        // Red 1px vertical text stroke on dark IDE background (the classic 4:2:0 blur stress test)
        for y in 0..h {
            for x in 0..w {
                let p = (y * w + x) * 4;
                if x % 2 == 0 {
                    bgra[p] = 20;
                    bgra[p + 1] = 20;
                    bgra[p + 2] = 240;
                } else {
                    bgra[p] = 30;
                    bgra[p + 1] = 24;
                    bgra[p + 2] = 24;
                }
                bgra[p + 3] = 255;
            }
        }
        let mut ayuv = vec![0u8; w * h * 4];
        let mut restored = vec![0u8; w * h * 4];
        bgra_to_ayuv(&bgra, w * 4, w, h, &mut ayuv, w * 4);
        ayuv_to_bgra(&ayuv, w * 4, w, h, &mut restored, w * 4);
        for i in 0..bgra.len() {
            let diff = (bgra[i] as i32 - restored[i] as i32).abs();
            assert!(diff <= 4, "4:4:4 AYUV roundtrip drift too high at {i}: {diff}");
        }
    }

    #[test]
    fn simd_bgra_nv12_roundtrip_matches_scalar_exactly() {
        let w = 64usize;
        let h = 36usize;
        let mut bgra = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let p = (y * w + x) * 4;
                bgra[p] = ((x * 4) & 0xFF) as u8;
                bgra[p + 1] = ((y * 7) & 0xFF) as u8;
                bgra[p + 2] = (((x + y) * 3) & 0xFF) as u8;
                bgra[p + 3] = 255;
            }
        }

        let mut nv12_fast = vec![0u8; w * h * 3 / 2];
        let mut nv12_ref = vec![0u8; w * h * 3 / 2];
        bgra_to_nv12(&bgra, w * 4, w, h, &mut nv12_fast, w);
        bgra_to_nv12_scalar(&bgra, w * 4, w, h, &mut nv12_ref, w);
        assert_eq!(nv12_fast, nv12_ref, "SIMD bgra_to_nv12 must match scalar bit-for-bit");

        let mut out_fast = vec![0u8; w * h * 4];
        let mut out_ref = vec![0u8; w * h * 4];
        nv12_to_bgra(&nv12_fast, w, h, w, h, &mut out_fast, w * 4);
        nv12_to_bgra_scalar(&nv12_ref, w, h, w, h, &mut out_ref, w * 4);
        assert_eq!(out_fast, out_ref, "SIMD nv12_to_bgra must match scalar bit-for-bit");
    }

    #[test]
    fn scaled_nv12_and_bgra_produce_valid_dimensions() {
        let (sw, sh) = (320usize, 180usize);
        let (dw, dh) = (160usize, 90usize);
        let bgra = vec![128u8; sw * sh * 4];
        let mut nv12 = vec![0u8; dw * dh * 3 / 2];
        bgra_to_nv12_scaled(&bgra, sw * 4, sw, sh, dw, dh, &mut nv12, dw);
        assert!(nv12[0] > 100 && nv12[0] < 160);

        let mut scaled = Vec::new();
        downscale_bgra(&bgra, sw * 4, sw, sh, dw, dh, &mut scaled);
        assert_eq!(scaled.len(), dw * dh * 4);
        assert_eq!(scaled[3], 255);
    }

    #[test]
    fn bgra_to_ayuv_scaled_scales_full_frame_instead_of_cropping() {
        let (sw, sh) = (16usize, 8usize);
        let (dw, dh) = (8usize, 4usize);
        let mut bgra = vec![0u8; sw * sh * 4];
        // Left half dark blue, right half bright green
        for y in 0..sh {
            for x in 0..sw {
                let p = (y * sw + x) * 4;
                if x < sw / 2 {
                    bgra[p] = 200;
                    bgra[p + 1] = 20;
                    bgra[p + 2] = 20;
                    bgra[p + 3] = 255;
                } else {
                    bgra[p] = 20;
                    bgra[p + 1] = 220;
                    bgra[p + 2] = 20;
                    bgra[p + 3] = 255;
                }
            }
        }
        let mut ayuv = vec![0u8; dw * dh * 4];
        bgra_to_ayuv_scaled(&bgra, sw * 4, sw, sh, dw, dh, &mut ayuv, dw * 4);
        let mut restored = vec![0u8; dw * dh * 4];
        ayuv_to_bgra(&ayuv, dw * 4, dw, dh, &mut restored, dw * 4);

        // Rightmost pixel of scaled frame must reflect the right half (green > 180), not cropped blue!
        let right_px = (0 * dw + (dw - 1)) * 4;
        assert!(
            restored[right_px + 1] > 180 && restored[right_px] < 60,
            "Scaled AYUV right half should be green, got BGR=({},{},{})",
            restored[right_px],
            restored[right_px + 1],
            restored[right_px + 2]
        );
    }
}
