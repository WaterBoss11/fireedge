"""[NEW DRAFT] Launch plans for the two production backends: the exact opsec_launcher arguments for a profile. Pure functions (nothing starts).
No silent fallback: an impossible profile raises. A proxy login is never placed in argv: it is read from the environment at launch."""
from __future__ import annotations

from .capabilities import CapabilityError, check_profile


def resolve_proxy_ref(ref: str, environ) -> str:
    if ref.startswith("env:"):
        value = environ.get(ref[4:])
        if not value:
            raise CapabilityError(f"environment variable {ref[4:]} is not set (proxy_ref {ref})")
        return value
    raise CapabilityError(f"{ref}: OS keychain lookup is not implemented in this build; use env:NAME")


def plan(profile: dict, environ=None, experimental: bool = False, profile_dir=None) -> dict:
    """{"argv": [...], "env": {...}, "notes": [...]}; argv are arguments for gecko/opsec_launcher.py."""
    environ = {} if environ is None else environ
    backend = profile["backend"]
    if backend in ("chrome", "edge"):
        raise CapabilityError(f"{backend} is experimental and policy-only: use backends.chromium.generate (--experimental-backends); it cannot be launched")
    caps = check_profile(profile)
    argv = ["--network", "arti" if profile["network"] == "tor-arti" else "proxy" if profile["network"] == "custom-proxy" else "vpn"]
    env, notes = {}, [f"{caps.name} ({caps.status_badge})"]
    if profile["network"] == "custom-proxy":
        env["FOXEDGE_PROXY_URI"] = resolve_proxy_ref(profile["proxy_ref"], environ)       # the launcher reads it from the environment, never argv
        if profile["tz"]:
            argv.append("--tz=" + profile["tz"])             # --opt=value: a value can never be read as another option
    if profile["ubo_enabled"]:
        argv.append("--with-ubo")
        notes.append("uBO needs the pinned XPI staged in THIS install (scripts/fetch_pinned_ubo.py); the Wallet Vault install must not have it")
    else:
        argv.append("--without-ubo")
    if profile_dir is not None:
        argv.append("--profile-dir=" + str(profile_dir))
        if profile["mode"] == "persistent_opt_in":
            argv.append("--persist")
            notes.append("persistent_opt_in: this profile's data stays on disk after a clean exit")
    if profile["network"] == "custom-proxy" and not profile["tz"]:
        notes.append("no time zone selected: the session clock is UTC (Atlantic/Reykjavik) until you pick one")
    if profile["wallet_enabled"]:
        notes.append("wallet: testnet only, broadcast disabled")
    return {"argv": argv, "env": env, "notes": notes}
