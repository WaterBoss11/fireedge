"""[NEW DRAFT] Truthful backend capability contract, consumed by the CLI and by the Settings UI (one source of truth)."""
from __future__ import annotations

from dataclasses import asdict, dataclass


class CapabilityError(ValueError):
    """A profile asks for something its backend cannot do. Raised loudly; there is never a silent fallback to another backend."""


class ExperimentalBackendError(RuntimeError):
    pass


@dataclass(frozen=True)
class BackendCapabilities:
    name: str
    supports_full_mv2_ubo: bool          # real uBlock Origin (MV2), not uBO Lite
    supports_strict_dns_pin: bool        # proxy-side DNS pinned by prefs/policy, verified by the leak preflight
    supports_rfp: bool                   # resistFingerprinting with the fixed Atlantic/Reykjavik UTC lock (Tor/Arti only)
    supports_fpp: bool                   # native Firefox Fingerprinting Protection
    supports_wallet_xpi: bool            # the (testnet-only) FoxEdge wallet extension
    ephemeral_wipe_grade: str            # "verified" (leak-tested, junction-safe wipe) | "best-effort" | "none"
    telemetry_floor: str                 # honest summary of what the browser still sends
    status_badge: str                    # "production" | "experimental"
    production: bool
    notes: tuple = ()

    def as_dict(self) -> dict:
        return asdict(self)


FIREFOX_ESR = BackendCapabilities(
    name="firefox-esr", supports_full_mv2_ubo=True, supports_strict_dns_pin=True, supports_rfp=False, supports_fpp=True, supports_wallet_xpi=True,
    ephemeral_wipe_grade="verified", status_badge="production", production=True,
    telemetry_floor="Mozilla Remote Settings (blocklists, security updates) stays enabled and goes through the proxy; no telemetry, no AMO fetch at launch",
    notes=("Firefox ESR 153.9.0", "policies.json lockdown", "pinned uBlock Origin 1.78.2 only in a separate install directory"))
TOR_ARTI = BackendCapabilities(
    name="tor-arti", supports_full_mv2_ubo=False, supports_strict_dns_pin=True, supports_rfp=True, supports_fpp=False, supports_wallet_xpi=False,
    ephemeral_wipe_grade="verified", status_badge="production", production=True,
    telemetry_floor="same Firefox ESR floor, all traffic through the Arti SOCKS listener the launcher proved it owns",
    notes=("RFP with Atlantic/Reykjavik UTC lock", "uBO and the wallet are refused: every Tor session must look identical", "NOT Tor Browser"))
CHROME = BackendCapabilities(
    name="chrome", supports_full_mv2_ubo=False, supports_strict_dns_pin=False, supports_rfp=False, supports_fpp=False, supports_wallet_xpi=False,
    ephemeral_wipe_grade="none", status_badge="experimental", production=False,
    telemetry_floor="Chrome still talks to Google services (update, Safe Browsing, extension store); policies lower it, they do not remove it",
    notes=("policy generator only; nothing is launched or installed", "uBlock Origin Lite (MV3, fewer features) is the only uBO option"))
EDGE = BackendCapabilities(
    name="edge", supports_full_mv2_ubo=False, supports_strict_dns_pin=False, supports_rfp=False, supports_fpp=False, supports_wallet_xpi=False,
    ephemeral_wipe_grade="none", status_badge="experimental", production=False,
    telemetry_floor="Edge still talks to Microsoft services; policies lower it, they do not remove it",
    notes=("policy generator only; nothing is launched or installed", "uBlock Origin Lite (MV3, fewer features) is the only uBO option"))
REGISTRY = {c.name: c for c in (FIREFOX_ESR, TOR_ARTI, CHROME, EDGE)}


def capabilities(name: str) -> BackendCapabilities:
    try:
        return REGISTRY[name]
    except KeyError:
        raise CapabilityError(f"unknown backend {name!r}") from None


def check_profile(profile: dict, require_full_mv2_ubo: bool = False, require_rfp: bool = False, require_wallet_xpi: bool = False,
                  require_strict_dns_pin: bool = False) -> BackendCapabilities:
    """Raise CapabilityError listing EVERY unsupported request. A profile's own fields imply requirements:
    network tor-arti needs RFP, wallet_enabled needs the wallet XPI. The explicit require_* flags add more."""
    caps = capabilities(profile["backend"])
    problems = []
    if (require_full_mv2_ubo) and not caps.supports_full_mv2_ubo:
        problems.append(f"{caps.name} cannot run full MV2 uBlock Origin" + (" (uBlock Origin Lite only)" if caps.name in ("chrome", "edge") else ""))
    if profile.get("ubo_enabled") and caps.name == "tor-arti":
        problems.append("tor-arti refuses uBO (Tor sessions must be identical)")
    if (require_rfp or profile["network"] == "tor-arti") and not caps.supports_rfp:
        problems.append(f"{caps.name} has no resistFingerprinting / Atlantic/Reykjavik lock")
    if (require_wallet_xpi or profile.get("wallet_enabled")) and not caps.supports_wallet_xpi:
        problems.append(f"{caps.name} cannot load the FoxEdge wallet extension")
    if require_strict_dns_pin and not caps.supports_strict_dns_pin:
        problems.append(f"{caps.name} cannot pin DNS to the proxy with a verified leak preflight")
    if profile["network"] == "tor-arti" and caps.name != "tor-arti":
        problems.append("Tor/Arti networking only exists on the tor-arti backend")
    if profile.get("tz") and caps.name == "tor-arti":
        problems.append("tor-arti stays UTC: no --tz")
    if problems:
        raise CapabilityError(f"profile {profile['id']!r} on backend {caps.name!r}: " + "; ".join(problems))
    return caps
