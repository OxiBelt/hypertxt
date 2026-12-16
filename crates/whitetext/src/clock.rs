//! The system clock for [`HttpDate`]s.
//!
//! `whitetext-core` has no clock: its [`HttpDate`] is a number of seconds
//! that callers supply. This module converts between it and
//! [`SystemTime`], for the `Date` field the server sends and for the
//! caller's own date fields.
//!
//! ```
//! use std::time::{Duration, UNIX_EPOCH};
//!
//! let date = whitetext::clock::from_system_time(UNIX_EPOCH + Duration::from_secs(784_111_777));
//! assert_eq!(date.to_string(), "Sun, 06 Nov 1994 08:49:37 GMT");
//! let time = whitetext::clock::to_system_time(date);
//! assert_eq!(time, Some(UNIX_EPOCH + Duration::from_secs(784_111_777)));
//! ```

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use whitetext_core::date::HttpDate;

/// The current time, to the second.
pub fn now() -> HttpDate {
    from_system_time(SystemTime::now())
}

/// `time` to the second, rounded down; times outside the years 0 to 9999
/// are clamped to them.
pub fn from_system_time(time: SystemTime) -> HttpDate {
    let secs = match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
        // Round down: 0.5 s before the epoch is second -1.
        Err(before) => {
            let before = before.duration();
            let whole = i64::try_from(before.as_secs()).unwrap_or(i64::MAX);
            if before.subsec_nanos() > 0 {
                whole.saturating_add(1).saturating_neg()
            } else {
                whole.saturating_neg()
            }
        }
    };
    HttpDate::from_unix_secs(secs).unwrap_or(if secs < 0 { MIN } else { MAX })
}

/// `date` as a [`SystemTime`], or `None` if the platform cannot represent
/// it (some platforms have no times before the Unix epoch).
pub fn to_system_time(date: HttpDate) -> Option<SystemTime> {
    let secs = date.unix_secs();
    let magnitude = Duration::from_secs(secs.unsigned_abs());
    if secs >= 0 {
        UNIX_EPOCH.checked_add(magnitude)
    } else {
        UNIX_EPOCH.checked_sub(magnitude)
    }
}

/// 0000-01-01T00:00:00Z and 9999-12-31T23:59:59Z.
const MIN: HttpDate = match HttpDate::from_unix_secs(-62_167_219_200) {
    Some(date) => date,
    None => HttpDate::UNIX_EPOCH,
};
const MAX: HttpDate = match HttpDate::from_unix_secs(253_402_300_799) {
    Some(date) => date,
    None => HttpDate::UNIX_EPOCH,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts() {
        let at = |secs| from_system_time(UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(at(0).to_string(), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(at(784_111_777).to_string(), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(
            at(1_796_947_199).to_string(),
            "Thu, 10 Dec 2026 23:59:59 GMT"
        );
        let half_before = UNIX_EPOCH - Duration::from_millis(500);
        assert_eq!(from_system_time(half_before).unix_secs(), -1);
        assert_eq!(
            from_system_time(UNIX_EPOCH + Duration::from_millis(1500)).unix_secs(),
            1
        );
        assert_eq!(MIN.to_string(), "Sat, 01 Jan 0000 00:00:00 GMT");
        assert_eq!(MAX.to_string(), "Fri, 31 Dec 9999 23:59:59 GMT");
        // After 9999 but within every platform's `SystemTime` (Windows
        // stops in the year 30828).
        assert_eq!(at(300_000_000_000), MAX);
        for secs in [-86_400, 0, 1_796_947_199] {
            let date = HttpDate::from_unix_secs(secs).unwrap();
            assert_eq!(from_system_time(to_system_time(date).unwrap()), date);
        }
        // Any machine running this has a clock after 2020.
        assert!(now() > at(1_600_000_000));
    }
}
