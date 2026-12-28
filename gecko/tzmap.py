"""[NEW DRAFT] Session timezone for Custom Proxy mode ONLY (never Tor/Arti, which stays UTC under full resistFingerprinting).
`resolve(tz, windows)` returns the exact value for Firefox's TZ environment variable, or raises ValueError.
Linux/macOS: IANA names are passed through (glibc/ICU read them). Windows: the C runtime and many ICU builds do not read IANA names,
so common IANA zones map to POSIX-style strings. The Microsoft C runtime only knows US daylight-saving rules, so non-US zones
whose DST differs (Europe, Australia, ...) map to the nearest string and are listed in WINDOWS_DST_CAVEAT: verify live. Standard library only."""
from __future__ import annotations

import re

# IANA zone -> POSIX TZ string valid in the Windows C runtime (std offset [dst]). Offsets are sign-inverted POSIX style: PST8PDT = UTC-8.
POSIX = {
    "America/Los_Angeles": "PST8PDT", "America/Vancouver": "PST8PDT", "America/Tijuana": "PST8PDT",
    "America/Denver": "MST7MDT", "America/Edmonton": "MST7MDT", "America/Phoenix": "MST7",
    "America/Chicago": "CST6CDT", "America/Winnipeg": "CST6CDT", "America/Mexico_City": "CST6",
    "America/New_York": "EST5EDT", "America/Toronto": "EST5EDT", "America/Detroit": "EST5EDT",
    "America/Halifax": "AST4ADT", "America/Sao_Paulo": "BRT3", "America/Argentina/Buenos_Aires": "ART3",
    "America/Anchorage": "AKST9AKDT", "Pacific/Honolulu": "HST10",
    "UTC": "UTC0", "Etc/UTC": "UTC0", "GMT": "GMT0", "Etc/GMT": "GMT0",
    "Europe/London": "GMT0BST", "Europe/Dublin": "GMT0IST", "Europe/Lisbon": "WET0WEST",
    "Europe/Paris": "CET-1CEST", "Europe/Berlin": "CET-1CEST", "Europe/Madrid": "CET-1CEST", "Europe/Rome": "CET-1CEST",
    "Europe/Amsterdam": "CET-1CEST", "Europe/Zurich": "CET-1CEST", "Europe/Stockholm": "CET-1CEST", "Europe/Warsaw": "CET-1CEST",
    "Europe/Athens": "EET-2EEST", "Europe/Helsinki": "EET-2EEST", "Europe/Kiev": "EET-2EEST", "Europe/Kyiv": "EET-2EEST",
    "Europe/Istanbul": "TRT-3", "Europe/Moscow": "MSK-3",
    "Asia/Dubai": "GST-4", "Asia/Kolkata": "IST-5:30", "Asia/Karachi": "PKT-5", "Asia/Dhaka": "BDT-6",
    "Asia/Bangkok": "ICT-7", "Asia/Jakarta": "WIB-7", "Asia/Shanghai": "CST-8", "Asia/Hong_Kong": "HKT-8",
    "Asia/Singapore": "SGT-8", "Asia/Manila": "PHT-8", "Asia/Seoul": "KST-9", "Asia/Tokyo": "JST-9",
    "Australia/Perth": "AWST-8", "Australia/Sydney": "AEST-10AEDT", "Australia/Melbourne": "AEST-10AEDT",
    "Australia/Brisbane": "AEST-10", "Pacific/Auckland": "NZST-12NZDT",
    "Africa/Cairo": "EET-2", "Africa/Johannesburg": "SAST-2", "Africa/Lagos": "WAT-1", "Africa/Nairobi": "EAT-3",
}
# The Microsoft C runtime applies only the US DST schedule to any "std offset dst" string. These zones observe DST on other dates
# (or the zone is DST-free in the table above and therefore exact). The offset can be wrong for a few weeks a year on Windows.
WINDOWS_DST_CAVEAT = frozenset(z for z, v in POSIX.items()
                               if re.search(r"[A-Z]{3,5}$", v) and not v.endswith(("PDT", "MDT", "CDT", "EDT", "ADT", "AKDT"))
                               and not z.startswith(("America/", "Pacific/Honolulu")))

# What the Microsoft C runtime (_tzset) actually honours, VERIFIED live on Windows Server 2025 in both seasons (windows-live-verify.yml):
# a 3-letter standard name, an offset, and a 3-letter US-rules DST name. Anything else (4-letter names such as AEST/AKST/NZST/SAST/AWST,
# non-US DST such as GMT0BST / CET-1CEST, "rule" suffixes, fixed-offset strings not yet proven) silently falls back to UTC, so on Windows
# those are REFUSED instead of starting a session whose clock is wrong. Fixed-offset zones can be added here once CI proves them.
WINDOWS_SUPPORTED = frozenset({"PST8PDT", "MST7MDT", "CST6CDT", "EST5EDT"})

_IANA = re.compile(r"^[A-Za-z][A-Za-z0-9_+\-]*(?:/[A-Za-z0-9_+\-]+){0,2}$")
# std offset [dst [offset] [,rule]] e.g. EST5EDT, IST-5:30, PST8PDT,M3.2.0,M11.1.0
_POSIX = re.compile(r"^[A-Za-z]{3,6}[+-]?\d{1,2}(?::[0-5]\d){0,2}(?:[A-Za-z]{3,6}(?:[+-]?\d{1,2}(?::[0-5]\d){0,2})?"
                    r"(?:,M\d{1,2}\.\d\.\d(?:/\d{1,3}(?::[0-5]\d){0,2})?,M\d{1,2}\.\d\.\d(?:/\d{1,3}(?::[0-5]\d){0,2})?)?)?$")


def is_posix(text: str) -> bool:
    return bool(_POSIX.fullmatch(text))


def resolve(tz, windows: bool, zone_exists=None) -> str:
    """The TZ value for the Firefox process. `zone_exists(name) -> bool` is injectable for tests (default: the zoneinfo database)."""
    if not isinstance(tz, str) or not tz.strip() or len(tz) > 64:
        raise ValueError("timezone must be an IANA name (America/New_York) or a POSIX TZ string (EST5EDT)")
    tz = tz.strip()
    if tz.startswith(":"):
        raise ValueError("timezone must not start with ':'")
    if _IANA.fullmatch(tz) and "/" in tz or tz in ("UTC", "GMT"):
        if windows:
            if tz not in POSIX:
                raise ValueError(f"no Windows POSIX mapping for {tz}; pass a POSIX TZ string such as EST5EDT instead")
            return _windows_ok(tz, POSIX[tz])
        exists = zone_exists or _zone_exists
        if not exists(tz):
            raise ValueError(f"unknown timezone {tz}")
        return tz
    if is_posix(tz):
        return _windows_ok(tz, tz) if windows else tz
    raise ValueError("timezone must be an IANA name (America/New_York) or a POSIX TZ string (EST5EDT)")


def _windows_ok(zone: str, posix: str) -> str:
    if posix not in WINDOWS_SUPPORTED:
        raise ValueError(f"--tz {zone} is not supported on Windows: the Microsoft C runtime only honours 3-letter US-DST zones "
                         f"({', '.join(sorted(WINDOWS_SUPPORTED))}) and would silently fall back to UTC for {posix}. "
                         "Use one of those zones, or run on Linux/macOS.")
    return posix


def _zone_exists(name: str) -> bool:
    try:
        import zoneinfo
        zoneinfo.ZoneInfo(name)
        return True
    except Exception:
        return name in POSIX              # no tz database installed: accept the names this module knows


def windows_caveat(tz: str) -> str | None:
    """A warning for zones whose Windows mapping can be wrong for a few weeks a year (non-US DST rules), else None."""
    if tz in WINDOWS_DST_CAVEAT:
        return (f"{tz}: Windows applies the US daylight-saving schedule to {POSIX[tz]}; the offset may be off by an hour for a few "
                "weeks a year. Verify with Intl.DateTimeFormat and getTimezoneOffset before relying on it.")
    return None
