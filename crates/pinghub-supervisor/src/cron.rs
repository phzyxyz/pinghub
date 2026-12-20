//! Five-field cron, plus the `@hourly` shortcuts. Day-of-month and
//! day-of-week combine the way Vixie cron does: if both are restricted, either
//! match is enough.

use jiff::civil::DateTime;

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

    pub fn matches(&self, when: DateTime) -> bool {
        if !self.minute.values[when.minute() as usize] || !self.hour.values[when.hour() as usize] {
            return false;
        }
        if !self.month.values[when.month() as usize] {
            return false;
        }
        let day_ok = self.day.values[when.day() as usize];
        let dow = when.weekday().to_sunday_zero_offset() as usize;
        let dow_ok = self.weekday.values[dow];
        match (self.day.star, self.weekday.star) {
            (true, true) => true,
            (false, true) => day_ok,
            (true, false) => dow_ok,
            (false, false) => day_ok || dow_ok,
        }
    }

    /// The next fire strictly after `after`, rounded up to the following minute.
    pub fn next_after(&self, after: jiff::ZonedDateTime) -> Option<jiff::Timestamp> {
        // Step through real minutes. Local minutes can repeat or disappear at DST changes.
        let zone = after.time_zone();
        let mut seconds = after.timestamp().as_second().div_euclid(60) * 60;
        for _ in 0..(366 * 24 * 60) {
            seconds += 60;
            let cursor = jiff::Timestamp::from_second(seconds).ok()?;
            if self.matches(zone.to_datetime(cursor)) {
                return Some(cursor);
            }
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

pub fn minute_key(when: DateTime) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02}", when.year(), when.month(), when.day(), when.hour(), when.minute())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(y: i16, m: i8, d: i8, h: i8, min: i8) -> DateTime {
        jiff::civil::datetime(y, m, d, h, min, 0, 0)
    }

    #[test]
    fn hourly_and_names() {
        let hourly = Cron::parse("@hourly").unwrap();
        assert!(hourly.matches(at(2026, 10, 22, 4, 0)));
        assert!(!hourly.matches(at(2026, 10, 22, 4, 1)));
        let weekdays = Cron::parse("15 9 * * MON-FRI").unwrap();
        let thursday = at(2026, 10, 22, 9, 15);
        assert_eq!(thursday.weekday().to_sunday_zero_offset(), 4);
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
        let now = "2026-10-22T04:00:35.500Z[UTC]".parse().unwrap();
        assert_eq!(cron.next_after(now).unwrap(), "2026-10-22T05:00:00Z".parse::<jiff::Timestamp>().unwrap());
    }

    #[test]
    fn next_fire_skips_missing_minutes_and_visits_both_offsets() {
        let cron = Cron::parse("0 * * * *").unwrap();
        for (start, expected) in [
            ("2026-03-08T01:59:30-05:00[America/New_York]", "2026-03-08T07:00:00Z"),
            ("2026-11-01T01:59:30-04:00[America/New_York]", "2026-11-01T06:00:00Z"),
        ] {
            let next = cron.next_after(start.parse().unwrap()).unwrap();
            assert_eq!(next, expected.parse::<jiff::Timestamp>().unwrap());
        }
    }
}
