//! Website icons, decoded here so downloaded images never reach a Windows image decoder: PNG,
//! or an ICO that holds a PNG, into a 32×32 premultiplied BGRA bitmap (what WinUI's
//! `WriteableBitmap` takes). Anything else, or anything too large, is no icon.

use std::io::Cursor;

/// Edge length of the bitmaps returned.
pub const SIZE: usize = 32;
const MAX_SOURCE: u32 = 512;

fn png_rgba(data: &[u8]) -> Option<(usize, usize, Vec<u8>)> {
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(data),
        png::Limits {
            bytes: 4 * 1024 * 1024,
        },
    );
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let mut reader = decoder.read_info().ok()?;
    let info = reader.info();
    if info.width == 0 || info.height == 0 || info.width > MAX_SOURCE || info.height > MAX_SOURCE {
        return None;
    }
    let mut buf = vec![0u8; reader.output_buffer_size()?];
    let frame = reader.next_frame(&mut buf).ok()?;
    let (w, h) = (frame.width as usize, frame.height as usize);
    let channels = match frame.color_type {
        png::ColorType::Rgba => 4,
        png::ColorType::Rgb => 3,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Grayscale => 1,
        png::ColorType::Indexed => return None,
    };
    let mut rgba = Vec::with_capacity(w * h * 4);
    for y in 0..h {
        let row = &buf[y * frame.line_size..];
        for x in 0..w {
            let p = &row[x * channels..x * channels + channels];
            let (r, g, b, a) = match channels {
                4 => (p[0], p[1], p[2], p[3]),
                3 => (p[0], p[1], p[2], 255),
                2 => (p[0], p[0], p[0], p[1]),
                _ => (p[0], p[0], p[0], 255),
            };
            rgba.extend_from_slice(&[r, g, b, a]);
        }
    }
    Some((w, h, rgba))
}

/// The largest PNG image of an ICO file.
fn ico_png(data: &[u8]) -> Option<&[u8]> {
    if data.len() < 6 || data[..4] != [0, 0, 1, 0] {
        return None;
    }
    let count = usize::from(u16::from_le_bytes([data[4], data[5]]));
    let mut best: Option<(u32, &[u8])> = None;
    for i in 0..count.min(64) {
        let e = data.get(6 + i * 16..6 + i * 16 + 16)?;
        let size = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let offset = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        let image = data.get(offset..offset.checked_add(size)?)?;
        if !image.starts_with(b"\x89PNG") {
            continue;
        }
        let edge = if e[0] == 0 { 256 } else { u32::from(e[0]) };
        if best.is_none_or(|(b, _)| edge > b) {
            best = Some((edge, image));
        }
    }
    best.map(|(_, img)| img)
}

/// A 32×32 premultiplied BGRA bitmap of an icon file, or `None`.
#[must_use]
pub fn decode(data: &[u8]) -> Option<Vec<u8>> {
    let png_data = if data.starts_with(b"\x89PNG") {
        data
    } else {
        ico_png(data)?
    };
    let (w, h, rgba) = png_rgba(png_data)?;
    let mut out = vec![0u8; SIZE * SIZE * 4];
    for ty in 0..SIZE {
        for tx in 0..SIZE {
            // The source box this pixel covers (at least one source pixel).
            let (x0, x1) = (
                tx * w / SIZE,
                ((tx + 1) * w).div_ceil(SIZE).max(tx * w / SIZE + 1),
            );
            let (y0, y1) = (
                ty * h / SIZE,
                ((ty + 1) * h).div_ceil(SIZE).max(ty * h / SIZE + 1),
            );
            let (mut r, mut g, mut b, mut a, mut n) = (0u32, 0u32, 0u32, 0u32, 0u32);
            for y in y0..y1.min(h) {
                for x in x0..x1.min(w) {
                    let p = &rgba[(y * w + x) * 4..(y * w + x) * 4 + 4];
                    let alpha = u32::from(p[3]);
                    r += u32::from(p[0]) * alpha / 255;
                    g += u32::from(p[1]) * alpha / 255;
                    b += u32::from(p[2]) * alpha / 255;
                    a += alpha;
                    n += 1;
                }
            }
            let n = n.max(1);
            let o = (ty * SIZE + tx) * 4;
            out[o] = (b / n) as u8;
            out[o + 1] = (g / n) as u8;
            out[o + 2] = (r / n) as u8;
            out[o + 3] = (a / n) as u8;
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn png_of(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut e = png::Encoder::new(&mut out, w, h);
        e.set_color(png::ColorType::Rgba);
        e.set_depth(png::BitDepth::Eight);
        let mut writer = e.write_header().unwrap();
        writer.write_image_data(rgba).unwrap();
        drop(writer);
        out
    }

    #[test]
    fn scales_to_32_and_premultiplies() {
        // 64×64 opaque red.
        let red: Vec<u8> = std::iter::repeat_n([255u8, 0, 0, 255], 64 * 64)
            .flatten()
            .collect();
        let bgra = decode(&png_of(64, 64, &red)).unwrap();
        assert_eq!(bgra.len(), 32 * 32 * 4);
        assert_eq!(&bgra[..4], &[0, 0, 255, 255]);
        // 16×16 half-transparent white is premultiplied and upscaled.
        let half: Vec<u8> = std::iter::repeat_n([255u8, 255, 255, 128], 16 * 16)
            .flatten()
            .collect();
        let bgra = decode(&png_of(16, 16, &half)).unwrap();
        assert_eq!(&bgra[..4], &[128, 128, 128, 128]);
    }

    #[test]
    fn ico_with_png_and_garbage() {
        let png = png_of(16, 16, &[0u8; 16 * 16 * 4]);
        let mut ico = vec![0, 0, 1, 0, 1, 0];
        ico.extend_from_slice(&[16, 16, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&(png.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&png);
        assert!(decode(&ico).is_some());
        assert!(decode(b"<html>not an icon</html>").is_none());
        assert!(decode(&[0x89, b'P', b'N', b'G', 0, 0]).is_none());
    }
}
