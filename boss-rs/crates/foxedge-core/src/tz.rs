//! `--tz` resolution (mirrors `gecko/tzmap.py`). On Windows only 3-letter US-DST zones are accepted: the Microsoft C runtime silently falls back to UTC otherwise.
use crate::data;
use regex::Regex;
use std::sync::OnceLock;

fn iana() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^[A-Za-z][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+){0,2}$").unwrap())
}
fn posix() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(concat!(
            r"^[A-Za-z]{3,6}[+-]?[0-9]{1,2}(?::[0-5][0-9]){0,2}(?:[A-Za-z]{3,6}(?:[+-]?[0-9]{1,2}(?::[0-5][0-9]){0,2})?",
            r"(?:,M[0-9]{1,2}\.[0-9]\.[0-9](?:/[0-9]{1,3}(?::[0-5][0-9]){0,2})?,M[0-9]{1,2}\.[0-9]\.[0-9](?:/[0-9]{1,3}(?::[0-5][0-9]){0,2})?)?)?$"
        ))
        .unwrap()
    })
}

fn windows_ok(zone: &str, posix: &str) -> Result<String, String> {
    if data::windows_supported().contains(&posix) {
        return Ok(posix.to_string());
    }
    Err(format!(
        "--tz {zone} is not supported on Windows: the Microsoft C runtime only honours 3-letter US-DST zones (CST6CDT, EST5EDT, MST7MDT, PST8PDT) and would silently fall back to UTC for {posix}. Use one of those zones, or run on Linux/macOS."
    ))
}

fn zone_exists(name: &str) -> bool {
    data::tz_posix().contains_key(name)
        || std::path::Path::new("/usr/share/zoneinfo")
            .join(name)
            .is_file()
}

/// The `TZ` value for the browser process, or an error. `exists` is injectable for tests.
pub fn resolve(
    tz: &str,
    windows: bool,
    exists: Option<&dyn Fn(&str) -> bool>,
) -> Result<String, String> {
    let bad = "timezone must be an IANA name (America/New_York) or a POSIX TZ string (EST5EDT)";
    if tz.trim().is_empty() || tz.chars().count() > 64 {
        return Err(bad.into());
    }
    let tz = tz.trim();
    if tz.starts_with(':') {
        return Err("timezone must not start with ':'".into());
    }
    if (iana().is_match(tz) && tz.contains('/')) || tz == "UTC" || tz == "GMT" {
        if windows {
            let table = data::tz_posix();
            let Some(p) = table.get(tz) else {
                return Err(format!(
                    "no Windows POSIX mapping for {tz}; pass a POSIX TZ string such as EST5EDT instead"
                ));
            };
            return windows_ok(tz, p);
        }
        let ok = exists.map_or_else(|| zone_exists(tz), |f| f(tz));
        return if ok {
            Ok(tz.to_string())
        } else {
            Err(format!("unknown timezone {tz}"))
        };
    }
    if posix().is_match(tz) {
        return if windows {
            windows_ok(tz, tz)
        } else {
            Ok(tz.to_string())
        };
    }
    Err(bad.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_allowlist_is_strict() {
        for ok in ["EST5EDT", "PST8PDT", "CST6CDT", "MST7MDT"] {
            assert_eq!(resolve(ok, true, None).unwrap(), ok);
        }
        for bad in [
            "AEST-10AEDT",
            "GMT0BST",
            "CET-1CEST",
            "NZST-12NZDT",
            "IST-5:30",
            "America/New_York_x",
            "EST5EDT,M3.2.0,M11.1.0",
            ":UTC",
            "",
        ] {
            assert!(resolve(bad, true, None).is_err(), "{bad}");
        }
        assert_eq!(resolve("America/New_York", true, None).unwrap(), "EST5EDT");
    }
    #[test]
    fn unix_accepts_posix_and_known_iana() {
        assert_eq!(resolve("IST-5:30", false, None).unwrap(), "IST-5:30");
        assert!(resolve("Nope/Zone", false, Some(&|_| false)).is_err());
        assert!(resolve("Europe/Paris", false, Some(&|_| true)).is_ok());
    }
}
