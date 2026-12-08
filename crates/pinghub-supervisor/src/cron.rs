//! Five-field cron, plus the `@hourly` shortcuts. Day-of-month and
//! day-of-week combine the way Vixie cron does: if both are restricted, either
//! match is enough.

use chrono::{DateTime, Datelike, Local, NaiveDate, Timelike};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cron {
    minute: Field,
    hour: Field,
    day: Field,
    month: Field,
    weekday: Field,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Field {
    star: bool,
    values: [bool; 64],
}

impl Cron {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err("cron expression is empty".into());
        }
        let lower = raw.to_ascii_lowercase();
        let expanded = match lower.as_str() {
            "@yearly" | "@annually" => "0 0 1 1 *",
            "@monthly" => "0 0 1 * *",
            "@weekly" => "0 0 * * 0",
            "@daily" | "@midnight" => "0 0 * * *",
            "@hourly" => "0 * * * *",
            _ => lower.as_str(),
        };
        let parts: Vec<&str> = expanded.split_whitespace().collect();
        if parts.len() != 5 {
            return Err("use five fields: minute hour day month weekday".into());
        }
        Ok(Self {
            minute: parse_field(parts[0], 0, 59, &[])?,
            hour: parse_field(parts[1], 0, 23, &[])?,
            day: parse_field(parts[2], 1, 31, &[])?,
            month: parse_field(parts[3], 1, 12, MONTHS)?,
            weekday: parse_dow(parts[4])?,
        })
    }

    pub fn matches(&self, when: DateTime<Local>) -> bool {
        if !self.minute.values[when.minute() as usize] || !self.hour.values[when.hour() as usize] {
            return false;
        }
        if !self.month.values[when.month() as usize] {
            return false;
        }
        let day_ok = self.day.values[when.day() as usize];
        let dow = when.weekday().num_days_from_sunday() as usize;
        let dow_ok = self.weekday.values[dow];
        match (self.day.star, self.weekday.star) {
            (true, true) => true,
            (false, true) => day_ok,
            (true, false) => dow_ok,
            (false, false) => day_ok || dow_ok,
        }
    }

    /// The next fire strictly after `after`, rounded up to the following minute.
    pub fn next_after(&self, after: DateTime<Local>) -> Option<DateTime<Local>> {
        let mut cursor = after
            .with_second(0)
            .and_then(|value| value.with_nanosecond(0))
            .unwrap_or(after)
            + chrono::Duration::minutes(1);
        for _ in 0..(366 * 24 * 60) {
            if self.matches(cursor) {
                return Some(cursor);
            }
            cursor += chrono::Duration::minutes(1);
        }
        None
    }
}

const MONTHS: &[(&str, u32)] = &[
    ("jan", 1),
    ("feb", 2),
    ("mar", 3),
    ("apr", 4),
    ("may", 5),
    ("jun", 6),
    ("jul", 7),
    ("aug", 8),
    ("sep", 9),
    ("oct", 10),
    ("nov", 11),
    ("dec", 12),
];

const DAYS: &[(&str, u32)] = &[
    ("sun", 0),
    ("mon", 1),
    ("tue", 2),
    ("wed", 3),
    ("thu", 4),
    ("fri", 5),
    ("sat", 6),
];

fn parse_dow(raw: &str) -> Result<Field, String> {
    let mut field = parse_field(raw, 0, 7, DAYS)?;
    if field.values[7] {
        field.values[0] = true;
        field.values[7] = false;
    }
    Ok(field)
}

fn parse_field(raw: &str, min: u32, max: u32, names: &[(&str, u32)]) -> Result<Field, String> {
    let mut field = Field {
        star: raw == "*",
        values: [false; 64],
    };
    if max as usize >= field.values.len() {
        return Err("field is out of range".into());
    }
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("empty cron field".into());
        }
        let (range, step) = part.split_once('/').unwrap_or((part, "1"));
        let step: u32 = step.parse().map_err(|_| format!("bad step in `{part}`"))?;
        if step == 0 {
            return Err("cron step cannot be 0".into());
        }
        let (start, end) = if range == "*" {
            (min, max)
        } else if let Some((left, right)) = range.split_once('-') {
            (token(left, min, max, names)?, token(right, min, max, names)?)
        } else {
            let value = token(range, min, max, names)?;
            (value, value)
        };
        if start > end {
            return Err(format!("cron range `{part}` is reversed"));
        }
        let mut value = start;
        while value <= end {
            field.values[value as usize] = true;
            value = value.saturating_add(step);
            if step == 0 {
                break;
            }
        }
    }
    Ok(field)
}

fn token(raw: &str, min: u32, max: u32, names: &[(&str, u32)]) -> Result<u32, String> {
    let lower = raw.to_ascii_lowercase();
    let value = if let Some((_, number)) = names.iter().find(|(name, _)| *name == lower) {
        *number
    } else {
        lower.parse::<u32>().map_err(|_| format!("bad cron value `{raw}`"))?
    };
    if value < min || value > max {
        return Err(format!("`{raw}` is outside {min}-{max}"));
    }
    Ok(value)
}

pub fn minute_key(when: DateTime<Local>) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02}", when.year(), when.month(), when.day(), when.hour(), when.minute())
}

#[allow(dead_code)]
pub fn at_minute(stamp: &str) -> Option<DateTime<Local>> {
    let date = NaiveDate::parse_from_str(&stamp[..10], "%Y-%m-%d").ok()?;
    let hour: u32 = stamp[11..13].parse().ok()?;
    let minute: u32 = stamp[14..16].parse().ok()?;
    date.and_hms_opt(hour, minute, 0)?.and_local_timezone(Local).single()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(y: i32, m: u32, d: u32, h: u32, min: u32) -> DateTime<Local> {
        Local.with_ymd_and_hms(y, m, d, h, min, 0).single().expect("local")
    }

    #[test]
    fn hourly_and_names() {
        let hourly = Cron::parse("@hourly").unwrap();
        assert!(hourly.matches(at(2026, 10, 22, 4, 0)));
        assert!(!hourly.matches(at(2026, 10, 22, 4, 1)));
        let weekdays = Cron::parse("15 9 * * MON-FRI").unwrap();
        let thursday = at(2026, 10, 22, 9, 15);
        assert_eq!(thursday.weekday().num_days_from_sunday(), 4);
        assert!(weekdays.matches(thursday));
        assert!(!weekdays.matches(at(2026, 10, 24, 9, 15)));
    }

    #[test]
    fn either_day_or_weekday_matches() {
        let cron = Cron::parse("0 0 1 * MON").unwrap();
        assert!(cron.matches(at(2026, 10, 1, 0, 0)));
        assert!(cron.matches(at(2026, 10, 5, 0, 0)));
        assert!(!cron.matches(at(2026, 10, 2, 0, 0)));
    }

    #[test]
    fn next_fire_skips_the_current_minute() {
        let cron = Cron::parse("0 * * * *").unwrap();
        let next = cron.next_after(at(2026, 10, 22, 4, 0)).unwrap();
        assert_eq!(next, at(2026, 10, 22, 5, 0));
    }
}
