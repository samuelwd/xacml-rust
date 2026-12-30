//! Dates, times, and durations of XML Schema, and the arithmetic of core spec
//! A.3.7 (XML Schema part 2, appendix E).
//!
//! Dates and times store their local time and their time zone separately.
//! Months are added in the local calendar, and values are compared in UTC. A
//! value without a time zone is compared as UTC, which is the implicit time
//! zone of core spec 6. The exception is ordering an `xs:time` with a zone and
//! one without, which is an error (A.3.8).

use std::fmt;

const DAY: i64 = 86_400;

/// Seconds and nanoseconds. `nanos` always counts forward from `seconds`, also
/// for negative values, so the derived ordering is correct.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Moment {
    seconds: i64,
    nanos: u32,
}

impl Moment {
    fn add_seconds(self, seconds: i64) -> Option<Self> {
        Some(Moment { seconds: self.seconds.checked_add(seconds)?, nanos: self.nanos })
    }

    fn add(self, other: Moment) -> Option<Self> {
        let nanos = self.nanos + other.nanos;
        let carry = i64::from(nanos / 1_000_000_000);
        let seconds = self.seconds.checked_add(other.seconds)?.checked_add(carry)?;
        Some(Moment { seconds, nanos: nanos % 1_000_000_000 })
    }

    fn negate(self) -> Option<Self> {
        if self.nanos == 0 {
            return Some(Moment { seconds: self.seconds.checked_neg()?, nanos: 0 });
        }
        let seconds = self.seconds.checked_neg()?.checked_sub(1)?;
        Some(Moment { seconds, nanos: 1_000_000_000 - self.nanos })
    }
}

/// Minutes east of UTC, or `None` if there is no time zone.
type Zone = Option<i16>;

fn to_utc(local: Moment, zone: Zone) -> Moment {
    // `Date::held` and `DateTime::held` limit the years, so this can't
    // overflow.
    let offset = i64::from(zone.unwrap_or(0)) * 60;
    Moment { seconds: local.seconds - offset, nanos: local.nanos }
}

/// An `xs:dateTime`, with an optional time zone.
///
/// Without a time zone, it compares as UTC. Years range from -999,999 to 999,999,
/// and seconds have up to nine decimal digits.
#[derive(Debug, Clone, Copy)]
pub struct DateTime {
    local: Moment,
    zone: Zone,
}

/// An `xs:date`, with an optional time zone. Without one, it compares as UTC.
#[derive(Debug, Clone, Copy)]
pub struct Date {
    /// Days since 1 January 1970.
    day: i64,
    zone: Zone,
}

/// An `xs:time`, with an optional time zone.
#[derive(Debug, Clone, Copy)]
pub struct Time {
    /// The time since midnight, which is always less than one day.
    local: Moment,
    zone: Zone,
}

/// An `xs:dayTimeDuration`: days, hours, minutes, and seconds, with up to nine
/// decimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DayTimeDuration(Moment);

/// An `xs:yearMonthDuration`: years and months.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct YearMonthDuration {
    months: i64,
}

// ---- the calendar -------------------------------------------------------

/// Returns the days from 1970-01-01 to a day in the proleptic Gregorian
/// calendar, with Howard Hinnant's `days_from_civil` algorithm.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// Returns the year, month, and day for a number of days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 31,
    }
}

/// The largest supported year, before and after year 1.
const MAX_YEAR: i64 = 999_999;

/// Returns whether the year of a day is supported. The first year is `1 -
/// MAX_YEAR`, because the year -1 is stored as 0.
fn is_held(day: i64) -> bool {
    (days_from_civil(1 - MAX_YEAR, 1, 1)..days_from_civil(MAX_YEAR + 1, 1, 1)).contains(&day)
}

/// Adds months to a day. If the resulting month is too short for the day, the
/// result is the last day of that month (XML Schema part 2, appendix E).
fn add_months(days: i64, months: i64) -> Option<i64> {
    let (year, month, day) = civil_from_days(days);
    let total = year.checked_mul(12)?.checked_add(month - 1)?.checked_add(months)?;
    let (year, month) = (total.div_euclid(12), total.rem_euclid(12) + 1);
    if year.abs() > MAX_YEAR {
        return None;
    }
    Some(days_from_civil(year, month, day.min(days_in_month(year, month))))
}

// ---- reading ------------------------------------------------------------

/// Takes exactly `count` digits off the front.
fn digits(text: &mut &str, count: usize) -> Option<i64> {
    let head = text.get(..count)?;
    if !head.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    *text = &text[count..];
    head.parse().ok()
}

fn literal(text: &mut &str, expected: char) -> Option<()> {
    *text = text.strip_prefix(expected)?;
    Some(())
}

/// Parses the digits after the decimal point as nanoseconds. More than nine
/// digits, without the zeros at the end, are an error, because two different
/// values must never be read as the same one.
fn parse_fraction(text: &mut &str) -> Option<u32> {
    let Some(rest) = text.strip_prefix('.') else { return Some(0) };
    let length = rest.bytes().take_while(u8::is_ascii_digit).count();
    if length == 0 {
        return None;
    }
    let (fraction, tail) = rest.split_at(length);
    *text = tail;
    let fraction = fraction.trim_end_matches('0');
    if fraction.len() > 9 {
        return None;
    }
    format!("{fraction:0<9}").parse().ok()
}

fn parse_zone(text: &str) -> Option<Zone> {
    match text {
        "" => return Some(None),
        "Z" => return Some(Some(0)),
        _ => {}
    }
    let (sign, mut rest) = match text.split_at_checked(1)? {
        ("+", rest) => (1, rest),
        ("-", rest) => (-1, rest),
        _ => return None,
    };
    let hours = digits(&mut rest, 2)?;
    literal(&mut rest, ':')?;
    let minutes = digits(&mut rest, 2)?;
    if !rest.is_empty() || minutes > 59 || hours * 60 + minutes > 14 * 60 {
        return None;
    }
    i16::try_from(sign * (hours * 60 + minutes)).ok().map(Some)
}

/// Parses a year. It has at least four digits, and there is no year 0 (XML
/// Schema 1.0). The year before 1 is -1, which is 0 in the calendar arithmetic.
fn parse_year(text: &mut &str) -> Option<i64> {
    let negative = literal(text, '-').is_some();
    let length = text.bytes().take_while(u8::is_ascii_digit).count();
    if !(4..=6).contains(&length) || (length > 4 && text.starts_with('0')) {
        return None;
    }
    match digits(text, length)? {
        0 => None,
        year if negative => Some(1 - year),
        year => Some(year),
    }
}

fn parse_day(text: &mut &str) -> Option<i64> {
    let year = parse_year(text)?;
    literal(text, '-')?;
    let month = digits(text, 2)?;
    literal(text, '-')?;
    let day = digits(text, 2)?;
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

/// Parses the time since midnight. 24:00:00 is allowed and returns a whole day.
fn parse_clock(text: &mut &str) -> Option<Moment> {
    let hours = digits(text, 2)?;
    literal(text, ':')?;
    let minutes = digits(text, 2)?;
    literal(text, ':')?;
    let seconds = digits(text, 2)?;
    let nanos = parse_fraction(text)?;
    let end_of_day = hours == 24 && minutes == 0 && seconds == 0 && nanos == 0;
    if (hours > 23 && !end_of_day) || minutes > 59 || seconds > 59 {
        return None;
    }
    Some(Moment { seconds: hours * 3600 + minutes * 60 + seconds, nanos })
}

impl DateTime {
    /// Parses the XML Schema format, such as `2026-01-31T09:30:00Z`. Returns
    /// `None` if the text isn't valid or the value is out of range.
    pub fn parse(mut text: &str) -> Option<Self> {
        let day = parse_day(&mut text)?;
        literal(&mut text, 'T')?;
        let clock = parse_clock(&mut text)?;
        Self::held(clock.add_seconds(day * DAY)?, parse_zone(text)?)
    }

    /// Creates a UTC `DateTime` from the seconds and nanoseconds since January 1,
    /// 1970. Returns `None` if the value is out of range, or if `nanos` is
    /// 1,000,000,000 or more.
    pub fn from_unix(seconds: i64, nanos: u32) -> Option<Self> {
        if nanos > 999_999_999 { None } else { Self::held(Moment { seconds, nanos }, Some(0)) }
    }

    /// Returns `None` if the date, or the day in UTC that the text form uses,
    /// isn't supported.
    fn held(local: Moment, zone: Zone) -> Option<Self> {
        Date::held(local.seconds.div_euclid(DAY), zone)?;
        is_held(to_utc(local, zone).seconds.div_euclid(DAY)).then_some(DateTime { local, zone })
    }

    /// Returns the date, in the same time zone.
    pub fn date(self) -> Date {
        Date { day: self.local.seconds.div_euclid(DAY), zone: self.zone }
    }

    /// Returns the time of day, in the same time zone.
    pub fn time(self) -> Time {
        let seconds = self.local.seconds.rem_euclid(DAY);
        Time { local: Moment { seconds, nanos: self.local.nanos }, zone: self.zone }
    }

    pub(crate) fn utc(self) -> Moment {
        to_utc(self.local, self.zone)
    }

    pub(crate) fn add_months(self, duration: YearMonthDuration) -> Option<Self> {
        let day = add_months(self.local.seconds.div_euclid(DAY), duration.months)?;
        let seconds = day * DAY + self.local.seconds.rem_euclid(DAY);
        Self::held(Moment { seconds, nanos: self.local.nanos }, self.zone)
    }

    pub(crate) fn add_duration(self, duration: DayTimeDuration) -> Option<Self> {
        Self::held(self.local.add(duration.0)?, self.zone)
    }
}

impl Date {
    /// Parses the XML Schema format, such as `2026-01-31` or `2026-01-31Z`.
    /// Returns `None` if the text isn't valid or the value is out of range.
    pub fn parse(mut text: &str) -> Option<Self> {
        let day = parse_day(&mut text)?;
        Self::held(day, parse_zone(text)?)
    }

    fn held(day: i64, zone: Zone) -> Option<Self> {
        let date = Date { day, zone };
        (is_held(day) && is_held(date.canonical().0)).then_some(date)
    }

    /// Returns the day and time zone for the text form. The canonical time zone
    /// of a date is between -11:59 and +12:00 (XML Schema part 2, 3.2.9.2).
    fn canonical(self) -> (i64, Zone) {
        match self.zone {
            Some(zone @ 721..) => (self.day - 1, Some(zone - 1440)),
            Some(zone @ ..=-720) => (self.day + 1, Some(zone + 1440)),
            zone => (self.day, zone),
        }
    }

    /// Returns the moment at which the date starts.
    pub(crate) fn utc(self) -> Moment {
        to_utc(Moment { seconds: self.day * DAY, nanos: 0 }, self.zone)
    }

    pub(crate) fn add_months(self, duration: YearMonthDuration) -> Option<Self> {
        Self::held(add_months(self.day, duration.months)?, self.zone)
    }
}

impl Time {
    /// Parses the XML Schema format, such as `09:30:00` or `09:30:00+01:00`.
    /// Returns `None` if the text isn't valid.
    pub fn parse(mut text: &str) -> Option<Self> {
        let clock = parse_clock(&mut text)?;
        let local = Moment { seconds: clock.seconds % DAY, nanos: clock.nanos };
        Some(Time { local, zone: parse_zone(text)? })
    }

    /// Returns the time in UTC on a fixed day, so 01:00+02:00 is before 00:00Z
    /// (XPath functions, `op:time-equal`).
    pub(crate) fn utc(self) -> Moment {
        to_utc(self.local, self.zone)
    }

    pub(crate) fn has_zone(self) -> bool {
        self.zone.is_some()
    }

    /// Returns `true` if the time is between `start` and `end`, inclusive, like
    /// the `time-in-range` function (section A.3.8).
    ///
    /// If `end` is before `start`, the range continues past midnight.
    pub fn in_range(self, start: Time, end: Time) -> bool {
        let zone = self.zone.or(Some(0));
        let of_day = |time: Time| {
            let utc = to_utc(time.local, time.zone.or(zone));
            i128::from(utc.seconds.rem_euclid(DAY)) * 1_000_000_000 + i128::from(utc.nanos)
        };
        let day = i128::from(DAY) * 1_000_000_000;
        let start = of_day(start);
        (of_day(self) - start).rem_euclid(day) <= (of_day(end) - start).rem_euclid(day)
    }
}

/// Parses the number before `unit`. The inner `None` means that the text
/// doesn't continue with this unit.
fn component(text: &mut &str, unit: char) -> Option<Option<i64>> {
    let length = text.bytes().take_while(u8::is_ascii_digit).count();
    if length == 0 || !text[length..].starts_with(unit) {
        return Some(None);
    }
    let number = text[..length].parse().ok()?;
    *text = &text[length + 1..];
    Some(Some(number))
}

/// Returns whether the duration is negative, and the text after the `P`.
fn duration_body(text: &str) -> Option<(bool, &str)> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let body = rest.strip_prefix('P')?;
    (!body.is_empty()).then_some((negative, body))
}

impl DayTimeDuration {
    /// Parses the XML Schema format, such as `P1DT2H30M`. Returns `None` if the
    /// text isn't valid or the value is out of range.
    pub fn parse(text: &str) -> Option<Self> {
        let (negative, mut rest) = duration_body(text)?;
        let mut seconds = component(&mut rest, 'D')?.unwrap_or(0).checked_mul(DAY)?;
        let mut nanos = 0;
        if let Some(clock) = rest.strip_prefix('T') {
            rest = clock;
            if rest.is_empty() {
                return None;
            }
            let hours = component(&mut rest, 'H')?.unwrap_or(0).checked_mul(3600)?;
            let minutes = component(&mut rest, 'M')?.unwrap_or(0).checked_mul(60)?;
            seconds = seconds.checked_add(hours)?.checked_add(minutes)?;
            if !rest.is_empty() {
                let length = rest.bytes().take_while(u8::is_ascii_digit).count();
                seconds = seconds.checked_add(rest[..length].parse().ok()?)?;
                rest = &rest[length..];
                nanos = parse_fraction(&mut rest)?;
                literal(&mut rest, 'S')?;
            }
        }
        if !rest.is_empty() {
            return None;
        }
        let duration = DayTimeDuration(Moment { seconds, nanos });
        if negative { duration.negate() } else { Some(duration) }
    }

    pub(crate) fn negate(self) -> Option<Self> {
        self.0.negate().map(DayTimeDuration)
    }
}

impl YearMonthDuration {
    /// Parses the XML Schema format, such as `P1Y6M`. Returns `None` if the text
    /// isn't valid or the value is out of range.
    pub fn parse(text: &str) -> Option<Self> {
        let (negative, mut rest) = duration_body(text)?;
        let years = component(&mut rest, 'Y')?.unwrap_or(0).checked_mul(12)?;
        let months = years.checked_add(component(&mut rest, 'M')?.unwrap_or(0))?;
        if !rest.is_empty() {
            return None;
        }
        Some(YearMonthDuration { months: if negative { -months } else { months } })
    }

    pub(crate) fn negate(self) -> Option<Self> {
        Some(YearMonthDuration { months: self.months.checked_neg()? })
    }
}

// ---- writing: the canonical forms ----------------------------------------

fn write_day(f: &mut fmt::Formatter<'_>, days: i64) -> fmt::Result {
    let (year, month, day) = civil_from_days(days);
    if year <= 0 {
        write!(f, "-{:04}-{month:02}-{day:02}", 1 - year)
    } else {
        write!(f, "{year:04}-{month:02}-{day:02}")
    }
}

fn write_fraction(f: &mut fmt::Formatter<'_>, nanos: u32) -> fmt::Result {
    if nanos == 0 {
        return Ok(());
    }
    write!(f, ".{}", format!("{nanos:09}").trim_end_matches('0'))
}

fn write_clock(f: &mut fmt::Formatter<'_>, clock: Moment) -> fmt::Result {
    let seconds = clock.seconds.rem_euclid(DAY);
    write!(f, "{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)?;
    write_fraction(f, clock.nanos)
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let utc = self.utc();
        write_day(f, utc.seconds.div_euclid(DAY))?;
        f.write_str("T")?;
        write_clock(f, utc)?;
        f.write_str(if self.zone.is_some() { "Z" } else { "" })
    }
}

impl fmt::Display for Time {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_clock(f, self.utc())?;
        f.write_str(if self.zone.is_some() { "Z" } else { "" })
    }
}

impl fmt::Display for Date {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (day, zone) = self.canonical();
        write_day(f, day)?;
        let Some(zone) = zone else { return Ok(()) };
        if zone == 0 {
            return f.write_str("Z");
        }
        let sign = if zone < 0 { '-' } else { '+' };
        write!(f, "{sign}{:02}:{:02}", zone.abs() / 60, zone.abs() % 60)
    }
}

impl fmt::Display for DayTimeDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut total = i128::from(self.0.seconds) * 1_000_000_000 + i128::from(self.0.nanos);
        if total == 0 {
            return f.write_str("PT0S");
        }
        if total < 0 {
            f.write_str("-")?;
            total = -total;
        }
        let nanos = (total % 1_000_000_000) as u32;
        let seconds = total / 1_000_000_000;
        let day = i128::from(DAY);
        f.write_str("P")?;
        if seconds >= day {
            write!(f, "{}D", seconds / day)?;
        }
        let (hours, minutes, rest) = (seconds % day / 3600, seconds / 60 % 60, seconds % 60);
        if hours + minutes + rest == 0 && nanos == 0 {
            return Ok(());
        }
        f.write_str("T")?;
        if hours > 0 {
            write!(f, "{hours}H")?;
        }
        if minutes > 0 {
            write!(f, "{minutes}M")?;
        }
        if rest > 0 || nanos > 0 {
            write!(f, "{rest}")?;
            write_fraction(f, nanos)?;
            f.write_str("S")?;
        }
        Ok(())
    }
}

impl fmt::Display for YearMonthDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.months < 0 { "-" } else { "" };
        let (years, months) = (self.months.unsigned_abs() / 12, self.months.unsigned_abs() % 12);
        match (years, months) {
            (0, months) => write!(f, "{sign}P{months}M"),
            (years, 0) => write!(f, "{sign}P{years}Y"),
            (years, months) => write!(f, "{sign}P{years}Y{months}M"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests that no date outside the range that can be parsed is created from
    /// a Unix time or by adding a duration.
    #[test]
    fn no_date_is_past_what_can_be_read() {
        let edges = [("999999-12-31T23:59:59Z", 1, "PT1S"), ("-999999-01-01T00:00:00Z", -1, "-PT1S")];
        for (edge, past, second) in edges {
            let edge = DateTime::parse(edge).unwrap();
            let seconds = edge.local.seconds;
            assert_eq!(DateTime::from_unix(seconds, 0).unwrap().to_string(), edge.to_string());
            assert!(DateTime::from_unix(seconds + past, 0).is_none());
            assert!(edge.add_duration(DayTimeDuration::parse(second).unwrap()).is_none());
            assert!(edge.add_months(YearMonthDuration { months: past }).is_none());
            assert!(edge.date().add_months(YearMonthDuration { months: past }).is_none());
        }
        assert_eq!(DateTime::from_unix(0, 999_999_999).unwrap().to_string(), "1970-01-01T00:00:00.999999999Z");
        assert!(DateTime::from_unix(0, 1_000_000_000).is_none());
        assert!(DateTime::from_unix(i64::MAX, 0).is_none() && DateTime::from_unix(i64::MIN, 0).is_none());
        assert!(DateTime::parse("999999-12-31T24:00:00Z").is_none(), "that is of the year after");
    }

    /// Tests the first and last supported days with time zones. The text form
    /// can have the day before or after.
    #[test]
    fn a_zone_leads_past_no_edge() {
        let last = "999999-12-31";
        let first = "-999999-01-01";
        for (day, wrong) in [(last, [-840, -720, -60, -1]), (first, [840, 721, 60, 1])] {
            for minutes in (-840..=840).step_by(20).chain(wrong) {
                let sign = if minutes < 0 { '-' } else { '+' };
                let zone = format!("{sign}{:02}:{:02}", i32::abs(minutes) / 60, i32::abs(minutes) % 60);
                if let Some(date) = Date::parse(&format!("{day}{zone}")) {
                    assert_eq!(Date::parse(&date.to_string()).unwrap().utc(), date.utc(), "{day}{zone}");
                }
                for clock in ["00:00:00", "11:59:59", "23:59:59"] {
                    let text = format!("{day}T{clock}{zone}");
                    let Some(moment) = DateTime::parse(&text) else { continue };
                    assert_eq!(DateTime::parse(&moment.to_string()).unwrap().utc(), moment.utc(), "{text}");
                    assert!(Date::parse(&moment.date().to_string()).is_some(), "{text}");
                }
            }
            for minutes in wrong {
                let sign = if minutes < 0 { '-' } else { '+' };
                let clock = if minutes < 0 { "23:59:59" } else { "00:00:00" };
                let zone = format!("{sign}{:02}:{:02}", i32::abs(minutes) / 60, i32::abs(minutes) % 60);
                assert!(DateTime::parse(&format!("{day}T{clock}{zone}")).is_none(), "{day}T{clock}{zone}");
            }
        }
        for (far, near) in
            [("999999-12-31-12:00", "999999-12-31-11:59"), ("-999999-01-01+12:01", "-999999-01-01+12:00")]
        {
            assert!(Date::parse(far).is_none() && Date::parse(near).is_some(), "{far}");
        }
        // The same limits apply to arithmetic.
        let near = moment("999999-11-30T23:59:59-14:00");
        assert!(near.add_months(months("P1M")).is_some());
        assert!(near.add_duration(DayTimeDuration::parse("P31D").unwrap()).is_none());
        let end = moment("999998-12-31T23:59:59-14:00");
        assert!(end.add_months(months("P12M")).is_none());
        assert!(end.date().add_months(months("P12M")).is_none());
    }

    fn moment(text: &str) -> DateTime {
        DateTime::parse(text).unwrap_or_else(|| panic!("{text} should be a dateTime"))
    }

    fn months(text: &str) -> YearMonthDuration {
        YearMonthDuration::parse(text).unwrap()
    }

    #[test]
    fn the_calendar_goes_there_and_back() {
        for day in (-800_000..800_000).step_by(37) {
            let (year, month, date) = civil_from_days(day);
            assert_eq!(days_from_civil(year, month, date), day);
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn a_zone_moves_the_moment() {
        assert_eq!(moment("2002-03-22T08:23:47-05:00").utc(), moment("2002-03-22T13:23:47Z").utc());
        assert_eq!(moment("1999-12-31T24:00:00").utc(), moment("2000-01-01T00:00:00Z").utc());
        assert_eq!(moment("2002-03-22T08:23:47-05:00").to_string(), "2002-03-22T13:23:47Z");
    }

    #[test]
    fn adding_a_month_keeps_to_the_months_end() {
        assert_eq!(
            moment("2000-01-31T10:00:00Z").add_months(months("P1M")).unwrap().to_string(),
            "2000-02-29T10:00:00Z"
        );
        assert_eq!(
            moment("2000-03-30T10:00:00Z").add_months(months("-P13M")).unwrap().to_string(),
            "1999-02-28T10:00:00Z"
        );
        assert_eq!(Date::parse("2002-03-22").unwrap().add_months(months("P1Y")).unwrap().to_string(), "2003-03-22");
    }

    #[test]
    fn durations_read_and_write() {
        for (text, canonical) in
            [("P5DT2H0M0S", "P5DT2H"), ("PT36H", "P1DT12H"), ("-PT1.500S", "-PT1.5S"), ("PT0S", "PT0S"), ("P1D", "P1D")]
        {
            assert_eq!(DayTimeDuration::parse(text).unwrap().to_string(), canonical);
        }
        assert_eq!(months("P14M").to_string(), "P1Y2M");
        for wrong in ["", "P", "PT", "P1", "1D", "P1DT", "PT1", "PT1.S", "P1H", "P1Y", "PT-1S"] {
            assert!(DayTimeDuration::parse(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn bad_dates_are_refused() {
        for wrong in
            ["2001-02-29", "0000-01-01", "2001-13-01", "2001-1-01", "2001-01-01+15:00", "2001-01-01 ", "2001-01-0é"]
        {
            assert!(Date::parse(wrong).is_none(), "{wrong}");
        }
        for wrong in ["24:00:01", "12:60:00", "12:00", "12:00:00.", "12:00:00.0000000001"] {
            assert!(Time::parse(wrong).is_none(), "{wrong}");
        }
    }

    #[test]
    fn a_range_may_pass_midnight() {
        let time = |text| Time::parse(text).unwrap();
        assert!(time("23:30:00Z").in_range(time("22:00:00Z"), time("02:00:00Z")));
        assert!(time("01:30:00Z").in_range(time("22:00:00Z"), time("02:00:00Z")));
        assert!(!time("12:00:00Z").in_range(time("22:00:00Z"), time("02:00:00Z")));
        assert!(time("08:00:00-05:00").in_range(time("08:00:00"), time("09:00:00")));
        assert!(time("08:00:00Z").in_range(time("08:00:00Z"), time("08:00:00Z")));
    }

    #[test]
    fn a_dates_zone_is_made_canonical() {
        assert_eq!(Date::parse("2000-01-01+13:00").unwrap().to_string(), "1999-12-31-11:00");
        assert_eq!(Date::parse("2000-01-01-05:00").unwrap().to_string(), "2000-01-01-05:00");
    }
}
