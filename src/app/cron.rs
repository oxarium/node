//! Five-field cron expressions (`minute hour day-of-month month
//! day-of-week`), evaluated in UTC.
//!
//! Supported per field: `*`, numbers, ranges `a-b`, lists `a,b,c` and steps
//! (`*/n`, `a-b/n`, `a/n`). Months and weekdays also accept their English
//! three-letter names; weekday `7` is Sunday like `0`. As in every cron,
//! when both day fields are restricted a day matches if either does.
//!
//! The expression is parsed into bit sets once; a spec whose schedule can
//! never fire (`0 0 31 2 *`) is rejected at validation time.

use time::{Date, Duration, OffsetDateTime, Time, UtcOffset};

/// How far [`Schedule::next_after`] looks ahead: a leap day on a given
/// weekday recurs within 28 years; anything beyond never fires.
const HORIZON_DAYS: u32 = 366 * 28;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Schedule {
    minutes: u64,
    hours: u32,
    days: u32,
    months: u16,
    weekdays: u8,
    days_any: bool,
    weekdays_any: bool,
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const WEEKDAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

struct Field {
    name: &'static str,
    min: u32,
    max: u32,
    names: &'static [&'static str],
}

fn number(field: &Field, text: &str) -> Result<u32, String> {
    if let Some(i) = field.names.iter().position(|n| n.eq_ignore_ascii_case(text)) {
        return Ok(field.min + i as u32);
    }
    if text.is_empty() || text.len() > 2 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("cron {}: {text:?} is not a value", field.name));
    }
    let value: u32 = text.parse().map_err(|_| format!("cron {}: {text:?} is not a value", field.name))?;
    if value < field.min || value > field.max {
        return Err(format!("cron {}: {value} is outside {}-{}", field.name, field.min, field.max));
    }
    Ok(value)
}

/// Parses one field into a bit set (bit `n` = value `n`) and whether it was
/// unrestricted (`*` with no step).
fn parse_field(field: &Field, text: &str) -> Result<(u64, bool), String> {
    let mut bits = 0u64;
    let mut any = false;
    for item in text.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((range, step)) => {
                let step: u32 = step
                    .parse()
                    .ok()
                    .filter(|s| *s >= 1 && *s <= field.max.max(1) && step.len() <= 2)
                    .ok_or_else(|| format!("cron {}: invalid step in {item:?}", field.name))?;
                (range, Some(step))
            }
            None => (item, None),
        };
        let (low, high) = if range == "*" {
            if step.is_none() {
                any = true;
            }
            (field.min, field.max)
        } else if let Some((a, b)) = range.split_once('-') {
            let (a, b) = (number(field, a)?, number(field, b)?);
            if a > b {
                return Err(format!("cron {}: range {range:?} is reversed", field.name));
            }
            (a, b)
        } else {
            let a = number(field, range)?;
            // `a/n` means "from a to the end, every n".
            (a, if step.is_some() { field.max } else { a })
        };
        let mut value = low;
        while value <= high {
            bits |= 1u64 << value;
            value += step.unwrap_or(1);
        }
    }
    Ok((bits, any))
}

impl Schedule {
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > 256 || !text.is_ascii() {
            return Err("cron expression must be at most 256 ASCII characters".to_owned());
        }
        let fields: Vec<&str> = text.split_ascii_whitespace().collect();
        if fields.len() != 5 {
            return Err("cron expression must have five fields: minute hour day-of-month month day-of-week".to_owned());
        }
        let (minutes, _) = parse_field(&Field { name: "minute", min: 0, max: 59, names: &[] }, fields[0])?;
        let (hours, _) = parse_field(&Field { name: "hour", min: 0, max: 23, names: &[] }, fields[1])?;
        let (days, days_any) = parse_field(&Field { name: "day-of-month", min: 1, max: 31, names: &[] }, fields[2])?;
        let (months, _) = parse_field(&Field { name: "month", min: 1, max: 12, names: &MONTHS }, fields[3])?;
        let (weekdays, weekdays_any) =
            parse_field(&Field { name: "day-of-week", min: 0, max: 7, names: &WEEKDAYS }, fields[4])?;
        // 7 is Sunday too.
        let weekdays = (weekdays | (weekdays >> 7)) & 0x7f;
        let schedule = Self {
            minutes,
            hours: hours as u32,
            days: days as u32,
            months: months as u16,
            weekdays: weekdays as u8,
            days_any,
            weekdays_any,
        };
        if schedule.next_after(OffsetDateTime::UNIX_EPOCH).is_none() {
            return Err("cron expression never fires".to_owned());
        }
        Ok(schedule)
    }

    fn day_matches(&self, date: Date) -> bool {
        if self.months & (1 << u8::from(date.month())) == 0 {
            return false;
        }
        let day = self.days & (1 << date.day()) != 0;
        let weekday = self.weekdays & (1 << date.weekday().number_days_from_sunday()) != 0;
        match (self.days_any, self.weekdays_any) {
            (true, true) => true,
            (true, false) => weekday,
            (false, true) => day,
            (false, false) => day || weekday,
        }
    }

    /// Whether the minute containing `at` is due.
    pub fn matches(&self, at: OffsetDateTime) -> bool {
        let at = at.to_offset(UtcOffset::UTC);
        self.minutes & (1 << at.minute()) != 0 && self.hours & (1 << at.hour()) != 0 && self.day_matches(at.date())
    }

    /// The first due minute strictly after the minute containing `at`.
    pub fn next_after(&self, at: OffsetDateTime) -> Option<OffsetDateTime> {
        let start = minute_of(at) + Duration::MINUTE;
        let mut date = start.date();
        // On the first day only minutes from `start` on count.
        let mut from = (start.hour(), start.minute());
        for _ in 0..HORIZON_DAYS {
            if self.day_matches(date) {
                for hour in from.0..24 {
                    if self.hours & (1 << hour) == 0 {
                        continue;
                    }
                    let first_minute = if hour == from.0 { from.1 } else { 0 };
                    let candidates = self.minutes >> first_minute;
                    if candidates != 0 {
                        let minute = first_minute + candidates.trailing_zeros() as u8;
                        let time = Time::from_hms(hour, minute, 0).ok()?;
                        return Some(date.with_time(time).assume_utc());
                    }
                }
            }
            date = date.next_day()?;
            from = (0, 0);
        }
        None
    }
}

/// `at` truncated to its minute, in UTC.
pub fn minute_of(at: OffsetDateTime) -> OffsetDateTime {
    let at = at.to_offset(UtcOffset::UTC);
    at.replace_second(0).and_then(|t| t.replace_nanosecond(0)).unwrap_or(at)
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    fn schedule(text: &str) -> Schedule {
        Schedule::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    #[test]
    fn every_minute_and_fixed_times() {
        let s = schedule("* * * * *");
        assert!(s.matches(datetime!(2026-12-12 18:00:59 UTC)));
        assert_eq!(s.next_after(datetime!(2026-12-12 18:00:59 UTC)), Some(datetime!(2026-12-12 18:01:00 UTC)));

        let s = schedule("0 18 * * *");
        assert!(s.matches(datetime!(2026-12-12 18:00:30 UTC)));
        assert!(!s.matches(datetime!(2026-12-12 18:01:00 UTC)));
        assert_eq!(s.next_after(datetime!(2026-12-12 17:59:59 UTC)), Some(datetime!(2026-12-12 18:00:00 UTC)));
        // Never the minute it is asked about: a run is not repeated.
        assert_eq!(s.next_after(datetime!(2026-12-12 18:00:00 UTC)), Some(datetime!(2026-12-13 18:00:00 UTC)));
        assert_eq!(s.next_after(datetime!(2026-12-31 18:00:10 UTC)), Some(datetime!(2027-01-01 18:00:00 UTC)));
    }

    #[test]
    fn steps_ranges_lists_and_names() {
        let s = schedule("*/15 9-17 * * mon-fri");
        assert!(s.matches(datetime!(2026-12-14 09:45:00 UTC))); // a Monday
        assert!(!s.matches(datetime!(2026-12-14 09:50:00 UTC)));
        assert!(!s.matches(datetime!(2026-12-13 09:45:00 UTC))); // a Sunday
        assert_eq!(s.next_after(datetime!(2026-12-11 17:45:00 UTC)), Some(datetime!(2026-12-14 09:00:00 UTC)));

        let s = schedule("5,35 0 1 JAN,jul *");
        assert_eq!(s.next_after(datetime!(2026-12-12 00:00:00 UTC)), Some(datetime!(2027-01-01 00:05:00 UTC)));
        assert_eq!(s.next_after(datetime!(2027-01-01 00:05:00 UTC)), Some(datetime!(2027-01-01 00:35:00 UTC)));
        assert_eq!(s.next_after(datetime!(2027-01-01 00:35:00 UTC)), Some(datetime!(2027-07-01 00:05:00 UTC)));

        let s = schedule("10-50/20 3/10 * * *");
        assert!(s.matches(datetime!(2026-12-12 13:30:00 UTC)));
        assert!(s.matches(datetime!(2026-12-12 23:50:00 UTC)));
        assert!(!s.matches(datetime!(2026-12-12 04:30:00 UTC)));
    }

    #[test]
    fn day_of_month_or_day_of_week() {
        // Both restricted: either matches.
        let s = schedule("0 0 13 * fri");
        assert!(s.matches(datetime!(2026-12-13 00:00:00 UTC))); // the 13th, a Sunday
        assert!(s.matches(datetime!(2026-12-18 00:00:00 UTC))); // a Friday
        assert!(!s.matches(datetime!(2026-12-14 00:00:00 UTC)));
        // Sunday as 0 and as 7.
        assert_eq!(schedule("0 0 * * 0"), schedule("0 0 * * 7"));
        assert!(schedule("0 0 * * sun").matches(datetime!(2026-12-13 00:00:00 UTC)));
        // A stepped `*` in the day field is a restriction.
        let s = schedule("0 0 */2 * mon");
        assert!(s.matches(datetime!(2026-12-14 00:00:00 UTC))); // Monday the 14th
        assert!(s.matches(datetime!(2026-12-15 00:00:00 UTC))); // odd day
    }

    #[test]
    fn leap_days_and_other_offsets() {
        let s = schedule("0 12 29 2 *");
        assert_eq!(s.next_after(datetime!(2026-12-12 00:00:00 UTC)), Some(datetime!(2028-02-29 12:00:00 UTC)));
        // The schedule is UTC whatever offset the caller's clock carries.
        let s = schedule("0 18 * * *");
        assert!(s.matches(datetime!(2026-12-13 01:00:00 +7)));
    }

    #[test]
    fn invalid_expressions_are_rejected() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "* 24 * * *",
            "* * 0 * *",
            "* * 32 * *",
            "* * * 13 *",
            "* * * * 8",
            "*/0 * * * *",
            "5-1 * * * *",
            "a * * * *",
            "1,,2 * * * *",
            "-1 * * * *",
            "1- * * * *",
            "*/ * * * *",
            "* * * foo *",
            "0 0 31 2 *",
            "0 0 30 feb *",
            "@daily",
            "0 0 * * *\n* * * * *",
            "٠ * * * *",
        ] {
            assert!(Schedule::parse(bad).is_err(), "{bad:?} must be rejected");
        }
        assert!(Schedule::parse(&format!("{} * * * *", "1,".repeat(200))).is_err());
    }
}
