//! Zero-dependency UTC calendar and timestamp helpers (replaces unmaintained `chrono`).
//!
//! Uses Howard Hinnant's civil-calendar conversion algorithms with strict
//! leap-year and month-length validation for `YYYY-MM-DD` dates.

use std::time::{SystemTime, UNIX_EPOCH};

const SECONDS_PER_DAY: i64 = 86_400;

/// Return the current Unix timestamp in whole seconds (clamped at 0 if clock is before 1970).
fn now_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// Convert days since 1970-01-01 to `(year, month, day)`.
pub fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// Convert `(year, month, day)` to days since 1970-01-01.
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (day as u64) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe as i64 - 719_468
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Strictly parse `YYYY-MM-DD` (4-digit year `0001..=9999`, valid month & day) to days since Unix epoch.
pub fn parse_ymd_to_days(value: &str) -> Result<i64, &'static str> {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err("date must use YYYY-MM-DD");
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return Err("date must use YYYY-MM-DD");
    }
    let year: i64 = value[0..4].parse().map_err(|_| "invalid year")?;
    let month: u32 = value[5..7].parse().map_err(|_| "invalid month")?;
    let day: u32 = value[8..10].parse().map_err(|_| "invalid day")?;
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err("date is outside valid range");
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err("day is outside valid month range");
    }
    Ok(days_from_civil(year, month, day))
}

/// Format days since Unix epoch as `YYYY-MM-DD`.
pub fn format_days_ymd(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

/// Return the next calendar day as `YYYY-MM-DD` for an exclusive upper date bound.
pub fn next_ymd(value: &str) -> Result<String, &'static str> {
    let days = parse_ymd_to_days(value)?;
    let next_days = days
        .checked_add(1)
        .ok_or("date is outside the supported range")?;
    let (year, month, day) = civil_from_days(next_days);
    if year > 9999 {
        return Err("date is outside the supported range");
    }
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}

/// Return today's UTC date as days since 1970-01-01.
pub fn today_utc_days() -> i64 {
    now_unix_seconds().div_euclid(SECONDS_PER_DAY)
}

/// Return current UTC timestamp formatted as `YYYY-MM-DD HH:MM:SS UTC` (matching Python `AuditDB`).
pub fn now_utc_sql() -> String {
    let secs = now_unix_seconds();
    let days = secs.div_euclid(SECONDS_PER_DAY);
    let rem = secs.rem_euclid(SECONDS_PER_DAY) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Return current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_utc_rfc3339() -> String {
    let secs = now_unix_seconds();
    let days = secs.div_euclid(SECONDS_PER_DAY);
    let rem = secs.rem_euclid(SECONDS_PER_DAY) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_epoch_leap_years_and_boundaries() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(
            format_days_ymd(parse_ymd_to_days("2024-02-29").unwrap()),
            "2024-02-29"
        );
        assert_eq!(next_ymd("2024-02-28").unwrap(), "2024-02-29");
        assert_eq!(next_ymd("2024-02-29").unwrap(), "2024-03-01");
        assert_eq!(next_ymd("2026-12-31").unwrap(), "2027-01-01");
        assert!(parse_ymd_to_days("2026-02-29").is_err());
        assert!(parse_ymd_to_days("2026-02-30").is_err());
        assert!(parse_ymd_to_days("2026-13-01").is_err());
        assert!(parse_ymd_to_days("2026-1-01").is_err());
        assert!(next_ymd("9999-12-31").is_err());
    }
}
