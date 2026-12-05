//! QR codes (issue #85): a server or subscription shown as a QR code, and QR codes
//! read from a picture.
use qrcode::EcLevel;
use qrcode::render::svg::Color;

/// The largest picture read for QR codes.
pub const MAX_IMAGE_BYTES: usize = 8 * 1024 * 1024;

/// `text` as an SVG QR code (black on white, with the quiet zone).
pub fn to_svg(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("пустой текст".to_owned());
    }
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M)
        .or_else(|_| qrcode::QrCode::with_error_correction_level(text.as_bytes(), EcLevel::L))
        .map_err(|_| "слишком длинно для QR-кода".to_owned())?;
    Ok(code.render::<Color>().min_dimensions(256, 256).quiet_zone(true).dark_color(Color("#000000")).light_color(Color("#ffffff")).build())
}

/// Every QR code text found in a PNG, JPEG or WebP picture.
pub fn decode(bytes: &[u8]) -> Result<Vec<String>, String> {
    if bytes.len() > MAX_IMAGE_BYTES {
        return Err("картинка больше 8 МБ".to_owned());
    }
    let mut img = image::load_from_memory(bytes).map_err(|e| format!("не удалось открыть картинку: {e}"))?;
    if img.width() > 2000 || img.height() > 2000 {
        img = img.resize(2000, 2000, image::imageops::FilterType::Triangle);
    }
    let mut prepared = rqrr::PreparedImage::prepare(img.to_luma8());
    let mut result: Vec<String> = Vec::new();
    for grid in prepared.detect_grids() {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed_content = content.trim();
            if !trimmed_content.is_empty() && !result.iter().any(|r| r == trimmed_content) {
                result.push(trimmed_content.to_owned());
            }
        }
    }
    if result.is_empty() {
        Err("на картинке не найден QR-код".to_owned())
    } else {
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageFormat, Luma};
    use std::io::Cursor;

    // Helper function to create a PNG of a QR code for testing
    fn png_of(text: &str) -> Vec<u8> {
        // Use the default settings for QR code generation to get a predictable image
        let code = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let w = code.width();
        let colors = code.to_colors();
        let scale: u32 = 8;
        let quiet: u32 = 4;
        let size = (w as u32 + 2 * quiet) * scale;

        let mut buf = Vec::new();
        let img = image::GrayImage::from_fn(size, size, |x, y| {
            let n = w as i64;
            let mx = (x / scale) as i64 - quiet as i64;
            let my = (y / scale) as i64 - quiet as i64;
            let dark = mx >= 0 && mx < n && my >= 0 && my < n && colors[my as usize * w + mx as usize] == qrcode::Color::Dark;
            Luma([if dark { 0 } else { 255 }])
        });

        img.write_to(&mut Cursor::new(&mut buf), ImageFormat::Png).unwrap();
        buf
    }

    #[test]
    fn test_to_svg_success() {
        let result = to_svg("vless://id@example.com:443#name");
        assert!(result.is_ok());
        let svg = result.unwrap();
        assert!(svg.contains("<svg"));
    }

    #[test]
    fn test_to_svg_empty() {
        let result = to_svg("   ");
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "пустой текст");
    }

    #[test]
    fn test_decode_success() {
        let text = "vless://id@example.com:443#name";
        let png_bytes = png_of(text);

        let result = decode(&png_bytes);
        assert!(result.is_ok());
        let decoded = result.unwrap();
        assert!(decoded.contains(&text.to_owned()));
    }

    #[test]
    fn test_decode_image_failure() {
        let bytes = b"not an image";
        let result = decode(bytes);
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("не удалось открыть картинку"));
    }

    #[test]
    fn test_decode_no_qr_found() {
        // Create a white 100x100 GrayImage written as PNG
        // A white image should contain no QR code data.
        let size = 100;
        let mut buf = Vec::new();
        let img = image::GrayImage::from_fn(size, size, |_, _| image::Luma([255u8]));
        img.write_to(&mut Cursor::new(&mut buf), ImageFormat::Png).unwrap();

        let result = decode(&buf);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "на картинке не найден QR-код");
    }
}
