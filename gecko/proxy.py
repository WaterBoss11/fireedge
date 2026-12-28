"""[NEW DRAFT] Optional, fail-closed proxy / Tor SOCKS5 transport for the Gecko configuration layer.

Pure configuration: no sockets, no DNS, no process control. The FireEdge Wallet extension is not
touched and keeps its zero-network CSP. Nothing here runs unless the user asks for a proxy; the
default profile (privacy.json) contains no proxy pref.

The builder accepts only (kind, host, port). There is no way to pass extra prefs, so a caller cannot
weaken a leak-prevention pref. `audit` re-checks any pref set, including one read back from a profile.
"""
from __future__ import annotations
import argparse
import ipaddress
import json
from pathlib import Path
import re
import sys

DISCLAIMER = ("Optional proxy/Tor transport (experimental). "
              "IP routing only\u2014does NOT provide Tor Browser fingerprint anonymity.")
KINDS = {"socks5": "SOCKS5 proxy", "tor": "Tor SOCKS5 proxy", "http": "HTTP proxy"}

# Enforced for every proxy kind. Each entry closes one way traffic could leave without the proxy.
LEAK_PREFS = {
    "network.proxy.type": 1,                          # manual only: never system (5), PAC (2), WPAD (4) or none (0)
    "network.proxy.failover_direct": False,           # proxy failure is a hard error, never a direct connection
    "network.proxy.allow_bypass": False,              # Firefox-internal requests may not retry direct after a proxy failure
    "network.proxy.no_proxies_on": "",                # no host is exempt from the proxy
    "network.proxy.allow_hijacking_localhost": True,  # loopback goes through the proxy too, never a direct bypass
    "network.proxy.autoconfig_url": "",               # no PAC script can reroute traffic
    "network.proxy.socks_remote_dns": True,           # names are resolved by the proxy, not locally
    "network.proxy.socks5_remote_dns": True,          # the SOCKS5-specific twin of the pref above (present in ESR 153); pinned as well
    "network.trr.mode": 5,                            # DoH/TRR explicitly off
    "media.peerconnection.enabled": False,            # WebRTC can open direct UDP sockets
    "network.http.http3.enable": False,               # QUIC is UDP and cannot ride SOCKS5 TCP or HTTP CONNECT
    "network.captive-portal-service.enabled": False,  # background probe to a fixed host
    "network.connectivity-service.enabled": False,    # background probe to a fixed host
    "network.predictor.enabled": False,               # speculative connections
    "network.dns.disablePrefetch": True,              # no speculative name lookups
    "network.prefetch-next": False,                   # no link prefetch
    "network.http.speculative-parallel-limit": 0,     # no speculative pre-connects
}
ENDPOINT_PREFS = ("network.proxy.socks", "network.proxy.socks_port", "network.proxy.socks_version",
                  "network.proxy.http", "network.proxy.http_port", "network.proxy.ssl", "network.proxy.ssl_port")

_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME = re.compile(rf"{_LABEL}(?:\.{_LABEL})*")
_PORT = re.compile(r"[1-9][0-9]{0,4}")


def _ip(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        return None


def validate_host(host) -> str:
    """ASCII DNS name, or an IPv4/IPv6 literal. No scheme, port, credentials, path, zone, space or wildcard."""
    if not isinstance(host, str) or not host or len(host) > 253 or not host.isascii() or not host.isprintable() \
            or host != host.strip() or any(c in host for c in " \t\r\n/\\@?#%[]*"):
        raise ValueError("Invalid proxy host")
    address = _ip(host)
    if address is not None:
        if address.is_unspecified or address.is_multicast or (address.version == 4 and host == "255.255.255.255"):
            raise ValueError("Invalid proxy host")
        return str(address) if address.version == 6 else host
    if ":" in host or not _HOSTNAME.fullmatch(host):
        raise ValueError("Invalid proxy host")
    # A final all-digit label is an old-style or malformed IPv4 form ("127.1", "0x7f.1", "2130706433").
    # Resolvers disagree about those, so refuse them rather than guess.
    if host.rsplit(".", 1)[-1].isdigit() or re.fullmatch(r"0[xX][0-9a-fA-F]*", host.rsplit(".", 1)[-1]):
        raise ValueError("Invalid proxy host")
    return host


def validate_port(port) -> int:
    if isinstance(port, bool):
        raise ValueError("Invalid proxy port")
    if isinstance(port, int):
        text = str(port)
    elif isinstance(port, str):
        text = port
    else:
        raise ValueError("Invalid proxy port")
    if not _PORT.fullmatch(text) or not 1 <= int(text) <= 65535:
        raise ValueError("Invalid proxy port")
    return int(text)


def direct_prefs() -> dict:
    """System VPN mode: no browser-level proxy (type 0, explicitly NOT 'system'), every other leak pref still enforced."""
    prefs = dict(LEAK_PREFS)
    prefs["network.proxy.type"] = 0
    return prefs


def audit_direct(prefs: dict) -> list[str]:
    """Problems with a System VPN pref set: type must be exactly 0 and every other leak pref must hold."""
    wanted = direct_prefs()
    problems = []
    for name, want in wanted.items():
        got = prefs.get(name, "<missing>")
        if got != want or type(got) is not type(want):
            problems.append(f"{name} is {got!r}, required {want!r}")
    for name in ENDPOINT_PREFS:
        if prefs.get(name) not in (None, "", 0, 5):         # 5 is the inert default of socks_version
            problems.append(f"{name} must not be set in System VPN mode")
    return problems


def proxy_prefs(kind, host, port) -> dict:
    """Complete pref set for one proxy. Raises ValueError for anything malformed."""
    if kind not in KINDS:
        raise ValueError("Unknown proxy kind")
    host, port = validate_host(host), validate_port(port)
    if kind == "tor":
        # A Tor SOCKS port on another machine would hand every request to that machine's operator.
        address = _ip(host)
        if address is None or not address.is_loopback:
            raise ValueError("Tor SOCKS5 must be a loopback address (127.0.0.1 or ::1)")
    prefs = dict(LEAK_PREFS)
    prefs["network.proxy.socks_version"] = 5
    if kind == "http":
        prefs.update({"network.proxy.http": host, "network.proxy.http_port": port,
                      "network.proxy.ssl": host, "network.proxy.ssl_port": port,
                      "network.proxy.socks": "", "network.proxy.socks_port": 0})
    else:
        prefs.update({"network.proxy.socks": host, "network.proxy.socks_port": port,
                      "network.proxy.http": "", "network.proxy.http_port": 0,
                      "network.proxy.ssl": "", "network.proxy.ssl_port": 0})
    return prefs


def audit(prefs: dict, require_proxy: bool = True) -> list[str]:
    """Return every reason this pref set could let traffic bypass the configured proxy. Empty means clean."""
    problems = []
    if prefs.get("network.proxy.type", 0) != 1:
        return ["network.proxy.type is not 1 (manual): proxy is not enabled or can be bypassed"] if require_proxy else []
    for name, want in LEAK_PREFS.items():
        got = prefs.get(name, "<missing>")
        # bool is an int subclass in Python: compare types too, so 1 never satisfies True.
        if got != want or type(got) is not type(want):
            problems.append(f"{name} is {got!r}, required {want!r}")
    for name in ("network.proxy.socks_port", "network.proxy.http_port", "network.proxy.ssl_port"):
        if name in prefs and (type(prefs[name]) is not int or not 0 <= prefs[name] <= 65535):
            problems.append(f"{name} must be an integer 0-65535, got {prefs[name]!r}")
    socks, http, ssl = (prefs.get(k, "") for k in ("network.proxy.socks", "network.proxy.http", "network.proxy.ssl"))
    try:
        if socks and (http or ssl):
            problems.append("SOCKS and HTTP proxies are both set")
        elif socks:
            validate_host(socks)
            validate_port(prefs.get("network.proxy.socks_port"))
            if prefs.get("network.proxy.socks_version") != 5:
                problems.append("network.proxy.socks_version must be 5")
        elif http or ssl:
            if http != ssl or prefs.get("network.proxy.http_port") != prefs.get("network.proxy.ssl_port"):
                problems.append("HTTP and HTTPS proxy endpoints differ")
            validate_host(http)
            validate_port(prefs.get("network.proxy.http_port"))
        else:
            problems.append("no proxy endpoint is configured")
    except ValueError as error:
        problems.append(str(error))
    return problems


_VERBS = frozenset({"user_pref", "pref", "sticky_pref", "defaultPref", "lockPref"})
_SPACE = " \t\r\n\x0b\x0c\ufeff"
_INT = re.compile(r"[+-]?[0-9]+")


def parse_assignments(text: str) -> list:
    """Strict reader for the Gecko prefs / autoconfig grammar. Returns [(verb, key, value)] in file order.
    Anything it does not fully understand raises, so an unreadable or hand-crafted file can never pass an audit."""
    i, n, found = 0, len(text), []

    def fail(why):
        raise ValueError(f"Unparseable prefs file at offset {i}: {why}")

    def skip():
        nonlocal i
        while i < n:
            if text[i] in _SPACE:
                i += 1
            elif text.startswith("//", i) or text[i] == "#":
                while i < n and text[i] not in "\r\n":
                    i += 1
            elif text.startswith("/*", i):
                end = text.find("*/", i + 2)
                if end < 0:
                    fail("unterminated comment")
                i = end + 2
            else:
                return

    def expect(char):
        nonlocal i
        skip()
        if i >= n or text[i] != char:
            fail(f"expected {char!r}")
        i += 1

    def string():
        nonlocal i
        skip()
        if i >= n or text[i] not in "\"'":
            fail("expected a string")
        quote, i, out = text[i], i + 1, []
        while True:
            if i >= n or text[i] in "\r\n":
                fail("unterminated string")
            c = text[i]
            i += 1
            if c == quote:
                return "".join(out)
            if c != "\\":
                out.append(c)
                continue
            if i >= n:
                fail("dangling escape")
            c, i = text[i], i + 1
            if c in "\"'\\":
                out.append(c)
            elif c in "nr":
                out.append("\n" if c == "n" else "\r")
            elif c in "xu":
                width = 2 if c == "x" else 4
                digits = text[i:i + width]
                if len(digits) != width or not all(d in "0123456789abcdefABCDEF" for d in digits):
                    fail("bad escape")
                out.append(chr(int(digits, 16)))
                i += width
            else:
                fail("unknown escape")

    skip()
    while i < n:
        start = i
        while i < n and (text[i].isascii() and (text[i].isalpha() or text[i] == "_")):
            i += 1
        verb = text[start:i]
        if verb not in _VERBS:
            fail(f"unsupported statement {verb!r}")
        expect("(")
        key = string()
        expect(",")
        skip()
        if text.startswith("true", i) or text.startswith("false", i):
            word = "true" if text.startswith("true", i) else "false"
            i += len(word)
            value = word == "true"
        elif i < n and text[i] in "\"'":
            value = string()
        else:
            match = _INT.match(text, i)
            if not match:
                fail("unsupported value")
            i, value = match.end(), int(match[0])
        expect(")")
        expect(";")
        found.append((verb, key, value))
        skip()
    return found


def read_prefs(path: Path) -> dict:
    """Last-wins view of one file. For assurance use audit_files, which checks every assignment."""
    return {key: value for _, key, value in parse_assignments(Path(path).read_text(encoding="utf-8"))}


def audit_files(paths, require_proxy: bool = True, direct: bool = False) -> list[str]:
    """Fail on ANY assignment, in any file, with any verb, that weakens an enforced pref. Order and verb
    precedence (user vs default vs lock) are deliberately not modelled: a weak assignment anywhere is a failure."""
    statements = [s for path in paths for s in parse_assignments(Path(path).read_text(encoding="utf-8"))]
    problems, final = [], {}
    for verb, key, value in statements:
        final[key] = value
        want = (direct_prefs() if direct else LEAK_PREFS).get(key, value)
        if value != want or type(value) is not type(want):
            problems.append(f"{verb} sets {key} to {value!r}, required {want!r}")
    if direct:
        return problems + [p for p in audit_direct(final) if p not in problems]
    return problems + [p for p in audit(final, require_proxy) if p not in problems]


def render(prefs: dict, fmt: str = "user") -> str:
    """`user`: user.js, reapplied at every start. `lock`: autoconfig .cfg, not changeable in about:config."""
    if fmt not in ("user", "lock"):
        raise ValueError("Unknown format")
    call = "user_pref" if fmt == "user" else "lockPref"
    lines = ["// [NEW DRAFT] " + DISCLAIMER,
             "// Fail-closed: if the proxy is unreachable, connections fail. They never go direct."]
    lines += [f"{call}({json.dumps(k)}, {json.dumps(v)});" for k, v in sorted(prefs.items())]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=DISCLAIMER)
    sub = cli.add_subparsers(dest="command", required=True)
    gen = sub.add_parser("generate", help="print prefs for one proxy")
    gen.add_argument("--kind", choices=sorted(KINDS), required=True)
    gen.add_argument("--host", required=True)
    gen.add_argument("--port", required=True)
    gen.add_argument("--format", choices=("user", "lock"), default="user")
    chk = sub.add_parser("audit", help="check a prefs.js, user.js or .cfg from a closed profile")
    chk.add_argument("files", type=Path, nargs="+", help="every prefs.js / user.js / .cfg that Firefox reads")
    args = cli.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):                 # the header text has non-ASCII; never depend on the Windows locale code page
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    try:
        if args.command == "generate":
            sys.stdout.write(render(proxy_prefs(args.kind, args.host, args.port), args.format))
            print(DISCLAIMER, file=sys.stderr)
            return 0
        problems = audit_files(args.files)
    except (ValueError, OSError) as error:
        print("REFUSED: " + str(error), file=sys.stderr)
        return 2
    for problem in problems:
        print("LEAK  " + problem)
    print("PASS fail-closed proxy prefs" if not problems else f"FAIL {len(problems)} problem(s)")
    print(DISCLAIMER)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
