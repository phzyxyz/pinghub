//! Five-field cron, plus the `@hourly` shortcuts. Day-of-month and day-of-week
//! combine the way Vixie cron does: if both are restricted, either match is enough.

use chrono::{DateTime, Datelike, Local, Timelike};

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
    let mut field = Field { star: raw == "*", values: [false; 64] };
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
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        when.year(),
        when.month(),
        when.day(),
        when.hour(),
        when.minute()
    )
}
