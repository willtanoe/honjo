//! RFC3339 UTC parsing and current-time helpers for TTL enforcement.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::collector::os_info::format_unix_seconds_rfc3339;

pub fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn now_rfc3339() -> String {
    format_unix_seconds_rfc3339(now_unix_seconds())
}

#[cfg(test)]
pub fn format_unix_for_test(unix_secs: u64) -> String {
    format_unix_seconds_rfc3339(unix_secs)
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.frac]Z` or `+HH:MM` offsets into Unix seconds.
pub fn parse_rfc3339_to_unix(raw: &str) -> Result<u64, String> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 {
        return Err(format!("timestamp '{raw}' is too short"));
    }
    let year: i64 = parse_num(raw, 0, 4)?;
    let month = parse_num(raw, 5, 2)? as u32;
    let day = parse_num(raw, 8, 2)? as u32;
    let hour = parse_num(raw, 11, 2)? as u32;
    let minute = parse_num(raw, 14, 2)? as u32;
    let second = parse_num(raw, 17, 2)? as u32;

    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(format!("timestamp '{raw}' is not RFC3339"));
    }
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(format!("timestamp '{raw}' has out-of-range fields"));
    }

    let mut idx = 19;
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
    }
    if idx >= bytes.len() {
        return Err(format!("timestamp '{raw}' is missing timezone"));
    }
    let offset_secs: i64 = match bytes[idx] {
        b'Z' | b'z' => {
            if idx + 1 != bytes.len() {
                return Err(format!("timestamp '{raw}' has trailing characters"));
            }
            0
        }
        b'+' | b'-' => {
            if idx + 6 != bytes.len() || bytes[idx + 3] != b':' {
                return Err(format!("timestamp '{raw}' has invalid offset"));
            }
            let sign = if bytes[idx] == b'+' { 1 } else { -1 };
            let oh: i64 = parse_num(raw, idx + 1, 2)?;
            let om: i64 = parse_num(raw, idx + 4, 2)?;
            sign * (oh * 3600 + om * 60)
        }
        _ => return Err(format!("timestamp '{raw}' has invalid timezone")),
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
        - offset_secs;
    if secs < 0 {
        return Err(format!("timestamp '{raw}' precedes Unix epoch"));
    }
    Ok(secs as u64)
}

fn parse_num(raw: &str, start: usize, len: usize) -> Result<i64, String> {
    raw.get(start..start + len)
        .ok_or_else(|| format!("timestamp '{raw}' truncated"))?
        .parse::<i64>()
        .map_err(|_| format!("timestamp '{raw}' has non-numeric field"))
}

// Howard Hinnant days-from-civil (proleptic Gregorian).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe as i64 * 365 + yoe as i64 / 4 - yoe as i64 / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc3339_utc_and_offsets() {
        assert_eq!(
            parse_rfc3339_to_unix("1970-01-01T00:00:00Z").expect("epoch"),
            0
        );
        assert_eq!(
            parse_rfc3339_to_unix("2026-12-18T11:00:00Z").expect("ts"),
            1_797_591_600
        );
        assert_eq!(
            parse_rfc3339_to_unix("2026-12-18T13:00:00+02:00").expect("offset"),
            1_797_591_600
        );
        assert_eq!(
            parse_rfc3339_to_unix("2026-12-18T11:00:00.500Z").expect("frac"),
            1_797_591_600
        );
    }

    #[test]
    fn rejects_malformed_timestamps() {
        assert!(parse_rfc3339_to_unix("not-a-time").is_err());
        assert!(parse_rfc3339_to_unix("2026-13-18T11:00:00Z").is_err());
    }
}
