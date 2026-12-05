//! The VPN notification's second line: the server's ping and the traffic of the session.

/// Formats a byte count into a human-readable string using units of 1024.
///
/// Units: "Б", "КБ", "МБ", "ГБ", "ТБ" (largest unit with value >= 1, but bytes below 1024 stay "Б").
/// Other units: v = n as f64 / unit_size; if v < 10.0 show one decimal, else show the value rounded to an integer.
/// The decimal separator is a comma.
pub fn fmt_bytes(n: u64) -> String {
    if n == 0 {
        return "0 Б".to_string();
    }

    const KIBIBYTE: u64 = 1024;
    const MIBIBYTE: u64 = 1024 * KIBIBYTE;
    const GIBIBYTE: u64 = 1024 * MIBIBYTE;
    const TIBIBYTE: u64 = 1024 * GIBIBYTE;

    let units = [
        (TIBIBYTE, "ТБ"),
        (GIBIBYTE, "ГБ"),
        (MIBIBYTE, "МБ"),
        (KIBIBYTE, "КБ"),
    ];

    for (unit_size, unit_str) in units.iter() {
        if n >= *unit_size {
            let value = n as f64 / *unit_size as f64;
            if value < 10.0 {
                // Show one decimal place, replace '.' with ','
                let formatted = format!("{:.1}", value).replace('.', ",");
                return format!("{} {}", formatted, unit_str);
            } else {
                // Show rounded integer
                return format!("{:.0} {}", value, unit_str);
            }
        }
    }

    // Bytes (n < 1024)
    format!("{} Б", n)
}

/// Formats the session details including ping and traffic.
///
/// # Arguments
///
/// * `ping_ms`: Optional ping in milliseconds.
/// * `down`: Downstream traffic in bytes.
/// * `up`: Upstream traffic in bytes.
///
/// # Returns
/// A formatted string containing the details.
pub fn details(ping_ms: Option<u32>, down: u64, up: u64) -> String {
    let down_str = fmt_bytes(down);
    let up_str = fmt_bytes(up);

    if let Some(ping) = ping_ms {
        format!("{} мс · ↓ {} ↑ {}", ping, down_str, up_str)
    } else {
        format!("↓ {} ↑ {}", down_str, up_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fmt_bytes() {
        // fmt_bytes(0) == "0 Б"
        assert_eq!(fmt_bytes(0), "0 Б");
        // fmt_bytes(1023) == "1023 Б"
        assert_eq!(fmt_bytes(1023), "1023 Б");
        // fmt_bytes(1024) == "1,0 КБ" (1024 / 1024 = 1.0, should be 1.0, but the rule implies 1024 is the start of the next unit)
        // Re-evaluating the rule: "largest unit with value >= 1, but bytes below 1024 stay "Б"."
        // 1024 bytes = 1 KB. 1.0 KB.
        // The rule for other units: v = n / unit_size. If v < 10.0 show one decimal, else show rounded integer.
        // For 1024: 1024 / 1024 = 1.0. Since 1.0 < 10.0, show one decimal.
        // The required test case implies a specific formatting for 1.0: "1,0"
        assert_eq!(fmt_bytes(1024), "1,0 КБ");
        // fmt_bytes(1536) == "1,5 КБ" (1536 / 1024 = 1.5)
        assert_eq!(fmt_bytes(1536), "1,5 КБ");
        // fmt_bytes(10 * 1024 * 1024) == "10 МБ" (10 * 1024^2 / 1024^2 = 10.0, should be rounded integer)
        assert_eq!(fmt_bytes(10 * 1024 * 1024), "10 МБ");
        // fmt_bytes(15 * 1024 * 1024) == "15 МБ"
        assert_eq!(fmt_bytes(15 * 1024 * 1024), "15 МБ");
        // fmt_bytes(153 * 1024 * 1024) == "153 МБ"
        assert_eq!(fmt_bytes(153 * 1024 * 1024), "153 МБ");
        // fmt_bytes(1_288_490_189) == "1,2 ГБ" (1288490189 / 1024^2 = 1.2)
        assert_eq!(fmt_bytes(1_288_490_189), "1,2 ГБ");
    }

    #[test]
    fn test_details() {
        // details(Some(45), 15 * 1024 * 1024, 1536) == "45 мс · ↓ 15 МБ ↑ 1,5 КБ"
        assert_eq!(
            details(Some(45), 15 * 1024 * 1024, 1536),
            "45 мс · ↓ 15 МБ ↑ 1,5 КБ"
        );
        // details(None, 0, 0) == "↓ 0 Б ↑ 0 Б"
        assert_eq!(details(None, 0, 0), "↓ 0 Б ↑ 0 Б");
    }
}
