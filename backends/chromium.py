"""[NEW DRAFT] EXPERIMENTAL Chrome and Edge enterprise-policy generators. They only produce JSON; they do not install a policy, start a browser
or change a setting. Policy names below follow the vendors' published policy lists as of this writing but were NOT validated against a running
browser or the current ADMX files in this build: check chrome://policy / edge://policy before deploying. No privacy claim is made beyond what each policy does."""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from .capabilities import CapabilityError, ExperimentalBackendError, check_profile

UBO_LITE = {"chrome": "ddkjiahejlhfcafbddmgiahcphecmpfh", "edge": "cimighlppcgcoapaliogpjjdehbnofhn"}
UPDATE_URL = {"chrome": "https://clients2.google.com/service/update2/crx", "edge": "https://edge.microsoft.com/extensionwebstorebase/v1/crx"}
MV2_NOTES = {
    "chrome": ("Chrome Manifest V2 timeline. Verified against Chrome's published timeline page (last updated 2026-09-09): MV2 disabled for all users in Chrome 138 (2025-07-24), "
               "the ExtensionManifestV2Availability enterprise policy removed in Chrome 139, all MV2 items removed from the Chrome Web Store on 2026-08-31. Supplied by the project owner "
               "and not re-verified (not on that page): re-enable flags removed in Chrome 151 (July 2026). Full uBlock Origin therefore cannot run on Chrome; "
               "uBlock Origin Lite (MV3, id ddkjiahejlhfcafbddmgiahcphecmpfh) has fewer features (no dynamic filtering, a static ruleset). "
               "This policy JSON is generated statically and has not been validated inside a running Chrome."),
    "edge": ("Edge Manifest V2 timeline (as supplied by the project owner; not re-verified here): Microsoft 365 message-centre item MC1467356, enterprise rollout "
             "early January to late April 2027. Full uBlock Origin will not run; uBlock Origin Lite (MV3, id cimighlppcgcoapaliogpjjdehbnofhn) has fewer features. "
             "This policy JSON is generated statically and has not been validated inside a running Edge."),
}


def _proxy_server(proxy_uri: str) -> str:
    """Accepts socks5://host:port only, loopback or a host you chose. Credentials in the URI are refused: a policy file is world-readable."""
    parts = urlsplit(proxy_uri)
    if parts.scheme not in ("socks5", "socks5h", "http", "https") or not parts.hostname or not parts.port or parts.username or parts.password:
        raise CapabilityError("proxy must be scheme://host:port with no credentials (a policy file is not a secret store)")
    scheme = "socks5" if parts.scheme.startswith("socks5") else parts.scheme
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    return f"{scheme}://{host}:{parts.port}"


def generate(profile: dict, proxy_uri: str | None = None, experimental: bool = False) -> dict:
    """Return {"backend", "policy", "warnings"}. Refuses without experimental=True and fails loudly on anything the backend cannot do."""
    backend = profile["backend"]
    if backend not in UBO_LITE:
        raise CapabilityError(f"{backend} is not a Chromium backend")
    if not experimental:
        raise ExperimentalBackendError(f"{backend} is experimental: pass --experimental-backends to generate its policy")
    check_profile(profile)                                         # wallet / RFP / Tor requests raise here
    if profile["network"] == "vpn":
        proxy_block = {}
    else:
        if not proxy_uri:
            raise CapabilityError("custom-proxy needs a proxy URL (scheme://host:port, no credentials)")
        proxy_block = {"ProxySettings": {"ProxyMode": "fixed_servers", "ProxyServer": _proxy_server(proxy_uri)}}
    policy = {
        **proxy_block,
        "DnsOverHttpsMode": "off",                                  # no DoH side channel next to the proxy
        "BuiltInDnsClientEnabled": False,
        "WebRtcIPHandling": "disable_non_proxied_udp",
        "SyncDisabled": True,
        "PasswordManagerEnabled": False,
        "AutofillAddressEnabled": False,
        "AutofillCreditCardEnabled": False,
        "MetricsReportingEnabled": False,
        "SearchSuggestEnabled": False,
        "BrowserSignin": 0,
        "IncognitoModeAvailability": 2,                              # force incognito (profile is disposable)
    }
    warnings = [MV2_NOTES[backend], "EXPERIMENTAL: policy JSON only. Nothing is installed or launched; there is no wipe guarantee and no leak preflight for this backend."]
    if profile.get("ubo_enabled"):
        policy["ExtensionInstallForcelist"] = [f"{UBO_LITE[backend]};{UPDATE_URL[backend]}"]
        warnings.append(f"uBlock Origin Lite ({UBO_LITE[backend]}) is installed from the vendor store: the browser contacts {urlsplit(UPDATE_URL[backend]).hostname} to fetch and update it.")
    if backend == "edge":
        policy.update({"DiagnosticData": 0, "HubsSidebarEnabled": False, "PersonalizationReportingEnabled": False})
    if profile["network"] == "vpn":
        warnings.append("vpn: the browser sets no proxy; if the VPN drops, traffic leaves directly unless the VPN has a kill switch.")
    return {"backend": backend, "policy": policy, "warnings": warnings}


def render(result: dict) -> str:
    return json.dumps(result["policy"], indent=2, sort_keys=True) + "\n"
