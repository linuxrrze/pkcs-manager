//! Dates and times as the user's region writes them, in the computer's time zone.
//!
//! `PKCS11_MANAGER_LANG` decides if it is set, or else the system's setting for dates (`LC_ALL`,
//! `LC_TIME`, `LANG`), which may be another one than the language of the texts. Regions the
//! program has no form for get `2026-12-24`, which reads the same everywhere.

use std::sync::OnceLock;

use chrono::{DateTime, FixedOffset, Local, Offset, Utc};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Style {
    /// `2026-12-24`, `13:05`
    Iso,
    /// `24.12.2026`, `13:05`
    German,
    /// `24 Dec 2026`, `13:05`
    English,
    /// `Dec 24, 2026`, `1:05 PM`
    American,
}

static STYLE: OnceLock<Style> = OnceLock::new();

fn wanted() -> String {
    let named = ["PKCS11_MANAGER_LANG", "LC_ALL", "LC_TIME", "LANG"].iter().find_map(|name| std::env::var(name).ok().filter(|v| !v.is_empty()));
    #[cfg(windows)]
    let named = named.or_else(crate::windows::region);
    named.unwrap_or_default()
}

fn choose(locale: &str) -> Style {
    let name = locale.split(['.', '@']).next().unwrap_or_default();
    let mut parts = name.split(['_', '-']);
    let language = parts.next().unwrap_or_default().to_ascii_lowercase();
    let region = parts.next().unwrap_or_default().to_ascii_uppercase();
    match (language.as_str(), region.as_str()) {
        ("de", _) => Style::German,
        ("en", "US") => Style::American,
        // English texts with the date order of these places, which is the ISO one; and
        // English without a place.
        ("en", "" | "CA" | "DK" | "SE") => Style::Iso,
        ("en", _) => Style::English,
        _ => Style::Iso,
    }
}

/// Settles the form of dates for the rest of the run. Without this they are ISO dates in UTC.
pub fn init() {
    STYLE.get_or_init(|| choose(&wanted()));
}

/// The moment in the time zone to show, and the form to show it in.
fn settled(timestamp: i64) -> Option<(DateTime<FixedOffset>, Style)> {
    let utc = DateTime::<Utc>::from_timestamp(timestamp, 0)?;
    Some(match STYLE.get() {
        Some(style) => (utc.with_timezone(&Local).fixed_offset(), *style),
        None => (utc.fixed_offset(), Style::Iso),
    })
}

fn date(at: &DateTime<FixedOffset>, style: Style) -> String {
    let form = match style {
        Style::Iso => "%Y-%m-%d",
        Style::German => "%d.%m.%Y",
        Style::English => "%-d %b %Y",
        Style::American => "%b %-d, %Y",
    };
    at.format(form).to_string()
}

fn date_time(at: &DateTime<FixedOffset>, style: Style) -> String {
    let time = at.format(if style == Style::American { "%-I:%M %p" } else { "%H:%M" });
    let comma = if style == Style::Iso { "" } else { "," };
    format!("{}{comma} {time} {}", date(at, style), zone(at.offset().fix().local_minus_utc()))
}

/// `UTC`, `UTC+1`, `UTC-3:30`: names such as CET differ between languages and are ambiguous.
fn zone(seconds: i32) -> String {
    let minutes = seconds.abs() / 60;
    let sign = if seconds < 0 { '-' } else { '+' };
    match (minutes / 60, minutes % 60) {
        (0, 0) => "UTC".into(),
        (hours, 0) => format!("UTC{sign}{hours}"),
        (hours, rest) => format!("UTC{sign}{hours}:{rest:02}"),
    }
}

/// A date, such as `24.12.2026`.
pub fn format_date(timestamp: i64) -> String {
    settled(timestamp).map_or("?".into(), |(at, style)| date(&at, style))
}

/// A date and time with its time zone, such as `24.12.2026, 13:05 UTC+1`.
pub fn format_date_time(timestamp: i64) -> String {
    settled(timestamp).map_or("?".into(), |(at, style)| date_time(&at, style))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_follow_the_region() {
        for (locale, style) in [
            ("de_DE.UTF-8", Style::German),
            ("de", Style::German),
            ("de_AT@euro", Style::German),
            ("en_US.UTF-8", Style::American),
            ("en_GB.UTF-8", Style::English),
            ("en-IE", Style::English),
            ("en_DK.UTF-8", Style::Iso),
            ("en", Style::Iso),
            ("C.UTF-8", Style::Iso),
            ("fr_FR.UTF-8", Style::Iso),
            ("", Style::Iso),
        ] {
            assert_eq!(choose(locale), style, "{locale}");
        }
    }

    #[test]
    fn dates_and_times_are_written() {
        // 2026-12-04 23:05 UTC, which is the next day in Germany
        let utc = DateTime::<Utc>::from_timestamp(1_796_425_500, 0).unwrap();
        let at = |minutes: i32| utc.with_timezone(&FixedOffset::east_opt(minutes * 60).unwrap());
        assert_eq!(date_time(&at(0), Style::Iso), "2026-12-04 23:05 UTC");
        assert_eq!(date(&at(60), Style::German), "05.12.2026");
        assert_eq!(date_time(&at(60), Style::German), "05.12.2026, 00:05 UTC+1");
        assert_eq!(date_time(&at(0), Style::English), "4 Dec 2026, 23:05 UTC");
        assert_eq!(date_time(&at(-210), Style::American), "Dec 4, 2026, 7:35 PM UTC-3:30");
        assert_eq!(date_time(&at(60), Style::American), "Dec 5, 2026, 12:05 AM UTC+1");
    }

    #[test]
    fn unsettled_dates_are_iso_in_utc() {
        assert_eq!(format_date(1_796_425_500), "2026-12-04");
        assert_eq!(format_date_time(1_796_425_500), "2026-12-04 23:05 UTC");
        assert_eq!(format_date(i64::MAX), "?");
    }
}
