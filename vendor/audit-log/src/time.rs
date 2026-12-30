//! RFC 3339 in UTC, from the system clock.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Returns the moment after this time. Times above about 100 years are shortened to
/// that, which an `Instant` can represent. If it can't, returns the current moment.
pub(crate) fn after(time: Duration) -> Instant {
    const CENTURY: Duration = Duration::from_secs(100 * 366 * 86_400);
    let now = Instant::now();
    now.checked_add(time.min(CENTURY)).unwrap_or(now)
}

/// Returns the time since 1970, or 0 if the clock is set to an earlier time.
pub(crate) fn since_epoch(time: SystemTime) -> Duration {
    time.duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Converts a count of days since 1970-01-01 to the year, month, and day in the
/// proleptic Gregorian calendar.
fn civil(days: u64) -> (u64, u64, u64) {
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_from_march = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_from_march + 2) / 5 + 1;
    let month = if month_from_march < 10 {
        month_from_march + 3
    } else {
        month_from_march - 9
    };
    (era * 400 + year_of_era + u64::from(month <= 2), month, day)
}

struct Parts {
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
    nanos: u32,
}

/// The last second of the year 9999. RFC 3339 has only four digits for the year.
const LAST_SECOND: u64 = 253_402_300_799;

fn parts(time: SystemTime) -> Parts {
    let since = since_epoch(time);
    let seconds = since.as_secs().min(LAST_SECOND);
    let (year, month, day) = civil(seconds / 86_400);
    let rest = seconds % 86_400;
    Parts {
        year,
        month,
        day,
        hour: rest / 3600,
        minute: rest / 60 % 60,
        second: rest % 60,
        nanos: since.subsec_nanos(),
    }
}

/// `2026-12-24T15:30:45.123456Z`
pub(crate) fn rfc3339(time: SystemTime) -> String {
    let p = parts(time);
    let micros = p.nanos / 1000;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        p.year, p.month, p.day, p.hour, p.minute, p.second
    )
}

/// `20261224T153045Z`, for a file name.
pub(crate) fn compact(time: SystemTime) -> String {
    let p = parts(time);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        p.year, p.month, p.day, p.hour, p.minute, p.second
    )
}

/// `Dec 24 2026 15:30:45.123 GMT`, Java's `MMM dd yyyy HH:mm:ss.SSS z`.
#[cfg(feature = "leef")]
pub(crate) fn java(time: SystemTime) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let p = parts(time);
    let month = MONTHS.get(p.month as usize - 1).unwrap_or(&"Jan");
    let millis = p.nanos / 1_000_000;
    format!(
        "{month} {:02} {:04} {:02}:{:02}:{:02}.{millis:03} GMT",
        p.day, p.year, p.hour, p.minute, p.second
    )
}

/// Parses the format that [`rfc3339`] writes. Returns `None` for any other text, and for a date or
/// time that doesn't exist, such as February 31.
pub(crate) fn parse(text: &str) -> Option<SystemTime> {
    let bytes = text.as_bytes();
    let shape = b"0000-00-00T00:00:00.000000Z";
    if bytes.len() != shape.len() {
        return None;
    }
    let fits = |(byte, model): (&u8, &u8)| {
        if *model == b'0' {
            byte.is_ascii_digit()
        } else {
            byte == model
        }
    };
    if !bytes.iter().zip(shape).all(fits) {
        return None;
    }
    let number = |from: usize, to: usize| text.get(from..to)?.parse::<u64>().ok();
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let (shifted_year, month_from_march) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let (era, year_of_era) = (shifted_year / 400, shifted_year % 400);
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    let days = (era * 146_097 + day_of_era).checked_sub(719_468)?;
    let seconds = days * 86_400 + number(11, 13)? * 3600 + number(14, 16)? * 60 + number(17, 19)?;
    let since = Duration::from_secs(seconds) + Duration::from_micros(number(20, 26)?);
    // A day or hour that doesn't exist gives a later time, which is written differently.
    let time = UNIX_EPOCH.checked_add(since)?;
    (rfc3339(time) == text).then_some(time)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(seconds: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(seconds)
    }

    #[test]
    fn known_times() {
        // From `date -u -d @<seconds>`.
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00.000000Z"),
            (951_782_400, "2000-02-29T00:00:00.000000Z"),
            (1_709_251_199, "2024-02-29T23:59:59.000000Z"),
            (4_107_542_400, "2100-03-01T00:00:00.000000Z"),
            (LAST_SECOND, "9999-12-31T23:59:59.000000Z"),
        ] {
            assert_eq!(rfc3339(at(seconds)), text);
            assert_eq!(parse(text), Some(at(seconds)), "{text}");
        }
        assert_eq!(compact(at(951_782_400)), "20000229T000000Z");
    }

    #[test]
    fn every_day_reads_back() {
        for day in 0..60_000 {
            let time = at(day * 86_400 + 12_345) + Duration::from_micros(678_901);
            assert_eq!(parse(&rfc3339(time)), Some(time));
        }
    }

    #[test]
    fn a_clock_outside_the_range() {
        assert_eq!(
            rfc3339(UNIX_EPOCH - Duration::from_secs(5)),
            "1970-01-01T00:00:00.000000Z"
        );
        assert!(rfc3339(at(LAST_SECOND + 99)).starts_with("9999-12-31T23:59:59"));
        for text in [
            "",
            "2026-13-01T00:00:00.000000Z",
            "2026-12-24 15:30:45.123456Z",
            "1969-01-01T00:00:00.000000Z",
            "2026-02-31T00:00:00.000000Z",
            "2026-02-29T00:00:00.000000Z",
            "2026-04-31T00:00:00.000000Z",
            "2026-12-24T24:00:00.000000Z",
            "2026-12-24T15:60:00.000000Z",
            "2026-12-24T15:30:60.000000Z",
            "2026-12-24T99:99:99.000000Z",
        ] {
            assert_eq!(parse(text), None, "{text}");
        }
    }
}
