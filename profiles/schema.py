"""[NEW DRAFT] Strict profile schema. A profile is METADATA only: no cookies, keys, passwords or proxy credentials ever live here.
Everything is validated on load, on save and on import; unknown keys are refused; ids and names cannot be used for path traversal."""
from __future__ import annotations

import re

SCHEMA_VERSION = 1
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
NAME_BAD = re.compile(r"[\x00-\x1f\x7f/\\:*?\"<>|]")
RESERVED_WINDOWS = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
ICONS = ("shield", "lock", "globe", "layers", "terminal", "wallet", "eye-off", "flame")
ACCENTS = ("slate", "green", "amber", "blue", "violet")           # design tokens, never raw colours
MODES = ("ephemeral", "persistent_opt_in")
BACKENDS = ("firefox-esr", "tor-arti", "chrome", "edge")
NETWORKS = ("tor-arti", "vpn", "custom-proxy")
# A proxy is referenced, never stored: env:NAME reads an environment variable at launch; keychain:LABEL names an OS keychain entry.
PROXY_REF_RE = re.compile(r"^(env:[A-Z_][A-Z0-9_]{0,63}|keychain:[A-Za-z0-9._ -]{1,64})$")
ISO_RE = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$")
FIELDS = ("schema_version", "id", "name", "icon", "accent_token", "mode", "backend", "network", "proxy_ref", "tz", "ubo_enabled",
          "wallet_enabled", "created_at", "last_launched_at")


class ProfileError(ValueError):
    pass


def _need(cond, message):
    if not cond:
        raise ProfileError(message)


def validate(doc) -> dict:
    """Return a clean copy or raise ProfileError. Pure function: nothing touches the disk."""
    _need(isinstance(doc, dict), "profile must be an object")
    unknown = sorted(set(doc) - set(FIELDS))
    _need(not unknown, f"unknown profile keys {unknown} (metadata only: no cookies, keys or credentials)")
    missing = sorted(set(FIELDS) - set(doc))
    _need(not missing, f"missing profile keys {missing}")
    p = dict(doc)
    _need(p["schema_version"] == SCHEMA_VERSION and type(p["schema_version"]) is int, "unsupported schema_version")
    _need(isinstance(p["id"], str) and ID_RE.fullmatch(p["id"]) and p["id"] not in RESERVED_WINDOWS and ".." not in p["id"],
          "id must be 1-40 chars of a-z 0-9 - and start with a letter or digit")
    name = p["name"]
    _need(isinstance(name, str) and 1 <= len(name) <= 40 and name == name.strip() and not NAME_BAD.search(name)
          and name.lower() not in RESERVED_WINDOWS and ".." not in name and not name.startswith("."),
          "name must be 1-40 printable characters without / \\ : * ? \" < > | .. or control characters")
    _need(p["icon"] in ICONS, f"icon must be one of {ICONS}")
    _need(p["accent_token"] in ACCENTS, f"accent_token must be one of {ACCENTS}")
    _need(p["mode"] in MODES, f"mode must be one of {MODES}")
    _need(p["backend"] in BACKENDS, f"backend must be one of {BACKENDS}")
    _need(p["network"] in NETWORKS, f"network must be one of {NETWORKS}")
    ref = p["proxy_ref"]
    _need(ref is None or (isinstance(ref, str) and PROXY_REF_RE.fullmatch(ref)),
          "proxy_ref must be null, env:NAME or keychain:LABEL (a URL, host:port or password is never stored)")
    _need(p["tz"] is None or (isinstance(p["tz"], str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_+./-]{0,63}", p["tz"]) and ".." not in p["tz"]),
          "tz must be null or an IANA/POSIX zone string")
    for key in ("ubo_enabled", "wallet_enabled"):
        _need(type(p[key]) is bool, f"{key} must be true or false")
    _need(isinstance(p["created_at"], str) and ISO_RE.fullmatch(p["created_at"]), "created_at must be an ISO-8601 UTC time")
    _need(p["last_launched_at"] is None or (isinstance(p["last_launched_at"], str) and ISO_RE.fullmatch(p["last_launched_at"])),
          "last_launched_at must be null or an ISO-8601 UTC time")
    # cross-field rules: the combinations FoxEdge refuses outright
    if p["network"] == "tor-arti":
        _need(p["backend"] == "tor-arti", "network tor-arti needs backend tor-arti")
        _need(p["tz"] is None, "tor-arti stays UTC (Atlantic/Reykjavik): tz must be null")
        _need(not p["ubo_enabled"], "tor-arti: uBO is off (every Tor session must look identical)")
    else:
        _need(p["backend"] != "tor-arti", "backend tor-arti needs network tor-arti")
    if p["network"] == "vpn":
        _need(p["proxy_ref"] is None and p["tz"] is None, "vpn: no proxy_ref and no tz")
    if p["network"] == "custom-proxy":
        _need(p["proxy_ref"] is not None, "custom-proxy needs a proxy_ref")
    if p["wallet_enabled"]:
        _need(p["backend"] == "firefox-esr" and not p["ubo_enabled"], "wallet profiles: firefox-esr only and uBO off (minimal surface)")
    return p
