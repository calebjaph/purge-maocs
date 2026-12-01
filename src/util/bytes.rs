use crate::error::{PurgeError, Result};

const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];

/// Formats bytes using binary multiples but conventional GB/MB labels.
/// Purge documents that labels such as "GB" mean 1024^3 bytes.
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".to_string();
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Parses human sizes. Binary multiples are used for both KB and KiB spellings.
pub fn parse_bytes(input: &str) -> Result<u64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(PurgeError::InvalidInput("size cannot be empty".into()));
    }
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != ' ')
        .unwrap_or(trimmed.len());
    let (number_part, suffix) = trimmed.split_at(split);
    let number_text = number_part.trim();
    if number_text.is_empty() {
        return Err(PurgeError::InvalidInput(format!("invalid size: {input}")));
    }
    let number: f64 = number_text
        .parse()
        .map_err(|_| PurgeError::InvalidInput(format!("invalid size: {input}")))?;
    if !number.is_finite() || number < 0.0 {
        return Err(PurgeError::InvalidInput(format!("invalid size: {input}")));
    }
    let suffix = suffix.trim().to_ascii_uppercase();
    let multiplier: f64 = match suffix.as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0_f64.powi(2),
        "G" | "GB" | "GIB" => 1024.0_f64.powi(3),
        "T" | "TB" | "TIB" => 1024.0_f64.powi(4),
        "P" | "PB" | "PIB" => 1024.0_f64.powi(5),
        _ => {
            return Err(PurgeError::InvalidInput(format!(
                "unknown size suffix in {input}; use B, KB, MB, GB or TB"
            )));
        }
    };
    let result = number * multiplier;
    if result > u64::MAX as f64 {
        return Err(PurgeError::InvalidInput(format!("size too large: {input}")));
    }
    Ok(result as u64)
}

#[must_use]
pub fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 / total as f64 * 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_bytes("1GB").unwrap(), 1024 * 1024 * 1024);
        assert_eq!(parse_bytes("1.5 GiB").unwrap(), 3 * 512 * 1024 * 1024);
        assert_eq!(parse_bytes("512 MB").unwrap(), 512 * 1024 * 1024);
        assert!(parse_bytes("12 lightyears").is_err());
        assert!(parse_bytes("-1GB").is_err());
    }
}
