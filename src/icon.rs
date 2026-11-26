// Placeholder app icon, drawn in code so the exe, window and tray always agree.
// std-only on purpose: `build.rs` `include!`s this file to write the exe's .ico.
// Replace `assets/app.ico` to change the exe icon; the window/tray use `rgba()`.

/// Shield with a diagonal "split" cut. `active` = teal, otherwise gray.
pub fn rgba(size: u32, active: bool) -> Vec<u8> {
    let (r, g, b) = if active { (20u8, 184u8, 166u8) } else { (128u8, 134u8, 143u8) };
    let n = size as f32;
    let ss = 4; // 4x4 supersampling for smooth edges
    let mut out = vec![0u8; (size * size * 4) as usize];
    for y in 0..size {
        for x in 0..size {
            let (mut fill, mut white) = (0u32, 0u32);
            for sy in 0..ss {
                for sx in 0..ss {
                    let u = (x as f32 + (sx as f32 + 0.5) / ss as f32) / n;
                    let v = (y as f32 + (sy as f32 + 0.5) / ss as f32) / n;
                    if in_shield(u, v) {
                        fill += 1;
                        // white slash with a gap in the middle (the "split")
                        let d = (u - 0.5) + (v - 0.52) * 0.85;
                        let along = (u - 0.5) * 0.85 - (v - 0.52);
                        if d.abs() < 0.075 && along.abs() > 0.06 && along.abs() < 0.30 {
                            white += 1;
                        }
                    }
                }
            }
            let total = (ss * ss) as u32;
            let i = ((y * size + x) * 4) as usize;
            if fill > 0 {
                let w = white as f32 / fill as f32;
                let mix = |c: u8| (c as f32 * (1.0 - w) + 255.0 * w).round() as u8;
                out[i] = mix(r);
                out[i + 1] = mix(g);
                out[i + 2] = mix(b);
                out[i + 3] = (fill * 255 / total) as u8;
            }
        }
    }
    out
}

fn in_shield(u: f32, v: f32) -> bool {
    if !(0.08..=0.94).contains(&v) {
        return false;
    }
    let half = if v < 0.16 {
        // rounded top corners
        0.40 - (0.16 - v) * 0.9
    } else if v < 0.55 {
        0.40
    } else {
        let t = (v - 0.55) / 0.39;
        0.40 * (1.0 - t.powf(1.6))
    };
    (u - 0.5).abs() <= half
}

/// ICO file with uncompressed 32-bit BMP entries (works for every size, no zlib needed).
pub fn ico(sizes: &[u32], active: bool) -> Vec<u8> {
    let mut images = Vec::new();
    for &s in sizes {
        let px = rgba(s, active);
        let mut bmp = Vec::new();
        // BITMAPINFOHEADER: height is doubled (XOR + AND masks)
        bmp.extend_from_slice(&40u32.to_le_bytes());
        bmp.extend_from_slice(&(s as i32).to_le_bytes());
        bmp.extend_from_slice(&((s * 2) as i32).to_le_bytes());
        bmp.extend_from_slice(&1u16.to_le_bytes());
        bmp.extend_from_slice(&32u16.to_le_bytes());
        bmp.extend_from_slice(&[0u8; 24]);
        for y in (0..s).rev() {
            for x in 0..s {
                let i = ((y * s + x) * 4) as usize;
                bmp.extend_from_slice(&[px[i + 2], px[i + 1], px[i], px[i + 3]]); // BGRA
            }
        }
        let mask_row = s.div_ceil(32) * 4; // 1-bit AND mask, rows padded to 4 bytes; all 0 (alpha used)
        bmp.resize(bmp.len() + (mask_row * s) as usize, 0);
        images.push((s, bmp));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&[0, 0, 1, 0]);
    out.extend_from_slice(&(images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len() as u32;
    for (s, bmp) in &images {
        let dim = if *s >= 256 { 0 } else { *s as u8 };
        out.extend_from_slice(&[dim, dim, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(bmp.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += bmp.len() as u32;
    }
    for (_, bmp) in images {
        out.extend_from_slice(&bmp);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_has_opaque_center_and_clear_corner() {
        let px = rgba(32, true);
        let at = |x: usize, y: usize| px[(y * 32 + x) * 4 + 3];
        assert_eq!(at(0, 0), 0);
        assert!(at(8, 12) > 200);
    }

    #[test]
    fn ico_header_lists_every_size() {
        let f = ico(&[16, 32, 256], true);
        assert_eq!(&f[..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes([f[4], f[5]]), 3);
        assert_eq!(f[6 + 32], 0); // 256 is stored as 0
    }
}
