"""[NEW DRAFT] Non-custodial, loopback-only client for the official `monero-wallet-rpc`, for a VIEW-ONLY wallet. Stdlib only.

What it does: reads balance and incoming transfers with their confirmation counts, creates fresh subaddresses, and asks the
wallet to PREPARE an unsigned transaction (`transfer` with do_not_relay=true) whose `unsigned_txset` you carry to an
offline/air-gapped wallet to sign. Spend keys and seeds never come near this process; nothing is signed or broadcast here.

How it stays safe:
  * The URL must be http://127.0.0.1:PORT/json_rpc or http://[::1]:PORT/json_rpc, literal addresses only. No hostnames
    (not even "localhost"), no other loopback addresses, no redirects, no proxies, no credentials in the URL.
  * Credentials (`--rpc-login user:password`) come from an environment variable, are used only after the server sends a
    Digest challenge, and never appear in logs, errors, reprs or output.
  * Only the methods in METHODS can be called, with only the parameters listed for them. Everything else, signing and key
    export in particular, is refused BEFORE any network I/O. `transfer` always sends do_not_relay=true, and a reply that
    carries a signed transaction (the wallet is not view-only) is refused and discarded.

It cannot prove the wallet you point it at is view-only. Start monero-wallet-rpc with a view-only wallet (made offline from
the address and view key) and `--rpc-bind-ip 127.0.0.1`. Experimental, unaudited.
"""
from __future__ import annotations
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import sys
import urllib.parse

LOGIN_ENV = "FOXEDGE_XMR_RPC_LOGIN"
RPC_PATH = "/json_rpc"
MAX_RESPONSE = 4 * 1024 * 1024
MAX_TXSET_HEX = 2 * 1024 * 1024
CONFIRMATIONS_TO_SPEND = 10                        # Monero's default unlock window
ATOMIC = 10 ** 12
MAX_DESTINATIONS = 15


class MoneroRpcError(Exception):
    """Base class. Messages never contain credentials."""


class UrlRefused(MoneroRpcError):
    pass


class MethodRefused(MoneroRpcError):
    pass


class AuthRequired(MoneroRpcError):
    pass


class AuthFailed(MoneroRpcError):
    pass


class RpcError(MoneroRpcError):
    def __init__(self, code, message):
        super().__init__(f"wallet-rpc error {code}: {message}")
        self.code = code


class UnsafeReply(MoneroRpcError):
    pass


# ---------------------------------------------------------------- keccak-256 (Monero checksums; stdlib has only SHA-3)
_M64 = (1 << 64) - 1


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _M64 if n else x


def _keccak_f(s: list[int]) -> None:
    r = 1
    for _ in range(24):
        c = [s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20] for x in range(5)]
        for x in range(5):
            d = c[(x + 4) % 5] ^ _rotl(c[(x + 1) % 5], 1)
            for y in range(5):
                s[x + 5 * y] ^= d
        x, y, cur = 1, 0, s[1]
        for t in range(24):
            x, y = y, (2 * x + 3 * y) % 5
            s[x + 5 * y], cur = _rotl(cur, ((t + 1) * (t + 2) // 2) % 64), s[x + 5 * y]
        for yy in range(5):
            row = s[5 * yy:5 * yy + 5]
            for xx in range(5):
                s[xx + 5 * yy] = row[xx] ^ (~row[(xx + 1) % 5] & _M64 & row[(xx + 2) % 5])
        for j in range(7):
            r = ((r << 1) ^ ((r >> 7) * 0x71)) % 256
            if r & 2:
                s[0] ^= 1 << ((1 << j) - 1)


def _sponge(data: bytes, domain: int) -> bytes:
    rate = 136
    padded = bytearray(data) + bytearray(rate - len(data) % rate)
    padded[len(data)] ^= domain
    padded[-1] ^= 0x80
    s = [0] * 25
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            s[i] ^= int.from_bytes(padded[off + i * 8:off + i * 8 + 8], "little")
        _keccak_f(s)
    return b"".join(s[i].to_bytes(8, "little") for i in range(4))


def keccak256(data: bytes) -> bytes:
    return _sponge(bytes(data), 0x01)


# ---------------------------------------------------------------- addresses and amounts
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BLOCK = [0, 2, 3, 5, 6, 7, 9, 10, 11]
NETBYTE = {18: "standard", 42: "subaddress", 19: "integrated"}       # mainnet only


def _xmr_decode(text: str):
    full, rest = divmod(len(text), 11)
    if rest not in _BLOCK:
        return None
    out = bytearray()

    def block(chunk: str, size: int) -> bool:
        n = 0
        for ch in chunk:
            v = _B58.find(ch)
            if v < 0:
                return False
            n = n * 58 + v
        if n >= 1 << (8 * size):
            return False
        out.extend(n.to_bytes(size, "big"))
        return True
    for i in range(full):
        if not block(text[i * 11:i * 11 + 11], 8):
            return None
    if rest and not block(text[full * 11:], _BLOCK.index(rest)):
        return None
    return bytes(out)


def address_kind(address) -> str | None:
    """'standard' | 'subaddress' | 'integrated' for a valid MAINNET Monero address, else None."""
    if not isinstance(address, str) or not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{95}|[1-9A-HJ-NP-Za-km-z]{106}", address):
        return None
    raw = _xmr_decode(address)
    if raw is None or len(raw) not in (69, 77) or keccak256(raw[:-4])[:4] != raw[-4:]:
        return None
    kind = NETBYTE.get(raw[0])
    return kind if kind and (kind == "integrated") == (len(raw) == 77) else None


def xmr_to_atomic(text: str) -> int:
    """Exact decimal XMR string -> piconero. No exponents, signs or more than 12 decimals."""
    if not isinstance(text, str) or not re.fullmatch(r"\d{1,9}(?:\.\d{1,12})?", text):
        raise ValueError("amount must be a plain decimal XMR value with at most 12 decimals")
    whole, _, frac = text.partition(".")
    value = int(whole) * ATOMIC + int((frac or "0").ljust(12, "0"))
    if value <= 0:
        raise ValueError("amount must be greater than zero")
    return value


# ---------------------------------------------------------------- URL: loopback literals only
def validate_url(url) -> tuple[str, int, str]:
    """Returns (host, port, path). Raises UrlRefused. host is exactly '127.0.0.1' or '::1'."""
    if not isinstance(url, str) or not url.isascii() or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        raise UrlRefused("RPC URL must be plain ASCII without spaces")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise UrlRefused("RPC URL is not valid") from None
    if parts.scheme != "http":
        raise UrlRefused("RPC URL must use http:// (the wallet RPC is bound to this machine only)")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise UrlRefused("no credentials in the URL: use the environment variable " + LOGIN_ENV)
    if parts.query or parts.fragment or parts.path not in (RPC_PATH,):
        raise UrlRefused("RPC URL path must be exactly " + RPC_PATH)
    if port is None or not 1 <= port <= 65535:
        raise UrlRefused("RPC URL needs an explicit port")
    try:
        addr = ipaddress.ip_address(host or "")
    except ValueError:
        raise UrlRefused("RPC host must be the literal address 127.0.0.1 or ::1 (hostnames are refused)") from None
    if addr not in (ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")) or (
            isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None):
        raise UrlRefused("RPC host must be exactly 127.0.0.1 or ::1: refusing to send wallet queries anywhere else")
    return str(addr), port, parts.path


# ---------------------------------------------------------------- Digest authentication (RFC 7616, qop=auth)
_HASHES = {"MD5": hashlib.md5, "SHA-256": hashlib.sha256}


def _parse_challenge(header: str) -> dict:
    if not header or not header.lower().startswith("digest "):
        raise AuthFailed("the server did not offer Digest authentication")
    out = {}
    for m in re.finditer(r'([a-zA-Z]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))', header[7:]):
        out[m.group(1).lower()] = (m.group(2) if m.group(2) is not None else m.group(3)).replace('\\"', '"')
    return out


def digest_header(challenge: dict, user: str, password: str, method: str, uri: str, nc: int = 1, cnonce: str | None = None) -> str:
    algorithm = challenge.get("algorithm", "MD5")
    base = algorithm[:-5] if algorithm.upper().endswith("-SESS") else algorithm
    if base.upper() not in _HASHES or not challenge.get("nonce") or "realm" not in challenge:
        raise AuthFailed("unsupported Digest challenge")
    h = lambda text: _HASHES[base.upper()](text.encode("utf-8")).hexdigest()    # noqa: E731
    qops = [q.strip() for q in challenge.get("qop", "").split(",") if q.strip()]
    if qops and "auth" not in qops:
        raise AuthFailed("unsupported Digest qop")
    cnonce = cnonce or secrets.token_hex(8)
    ncs = "%08x" % nc
    ha1 = h(f"{user}:{challenge['realm']}:{password}")
    if algorithm.upper().endswith("-SESS"):
        ha1 = h(f"{ha1}:{challenge['nonce']}:{cnonce}")
    ha2 = h(f"{method}:{uri}")
    if qops:
        response = h(f"{ha1}:{challenge['nonce']}:{ncs}:{cnonce}:auth:{ha2}")
    else:
        response = h(f"{ha1}:{challenge['nonce']}:{ha2}")
    quote = lambda v: '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'    # noqa: E731
    fields = [f"username={quote(user)}", f"realm={quote(challenge['realm'])}", f"nonce={quote(challenge['nonce'])}",
              f"uri={quote(uri)}", f"algorithm={algorithm}", f"response={quote(response)}"]
    if qops:
        fields += ["qop=auth", f"nc={ncs}", f"cnonce={quote(cnonce)}"]
    if challenge.get("opaque"):
        fields.append(f"opaque={quote(challenge['opaque'])}")
    return "Digest " + ", ".join(fields)


def login_from_env(environ=None, name: str = LOGIN_ENV):
    """('user','password') from `user:password` in the environment, or None. Never echoes the value."""
    raw = (os.environ if environ is None else environ).get(name)
    if raw is None or raw == "":
        return None
    user, sep, password = raw.partition(":")
    if not sep or not user or any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise MoneroRpcError(f"{name} must look like user:password (value not shown)")
    return user, password


# ---------------------------------------------------------------- the method allowlist (the real guard)
_int = lambda v: isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2 ** 32                 # noqa: E731
_bool = lambda v: isinstance(v, bool)                                                               # noqa: E731
_ints = lambda v: isinstance(v, list) and 0 < len(v) <= 1000 and all(_int(x) for x in v)            # noqa: E731
_label = lambda v: isinstance(v, str) and len(v) <= 80 and v.isprintable()                          # noqa: E731
_height = lambda v: isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2 ** 40             # noqa: E731

METHODS = {
    "get_version": {},
    "get_height": {},
    "get_address": {"account_index": _int, "address_index": _ints},
    "get_balance": {"account_index": _int, "address_indices": _ints},
    "get_transfers": {"in": _bool, "pending": _bool, "pool": _bool, "account_index": _int, "subaddr_indices": _ints,
                      "filter_by_height": _bool, "min_height": _height, "max_height": _height},
    "create_address": {"account_index": _int, "label": _label},
    "transfer": {"destinations": None, "account_index": _int, "subaddr_indices": _ints, "priority": lambda v: _int(v) and v <= 4,
                 "do_not_relay": lambda v: v is True},
}
# Named so the refusal can say why, and so tests can enumerate them. The allowlist above refuses these AND everything else.
SPEND_OR_SIGNING_METHODS = (
    "sign_transfer", "sign", "submit_transfer", "relay_tx", "query_key", "export_key_images", "import_key_images", "sweep_all",
    "sweep_single", "sweep_dust", "make_multisig", "finalize_multisig", "sign_multisig", "submit_multisig", "describe_transfer",
    "restore_deterministic_wallet", "generate_from_keys", "create_wallet", "open_wallet", "close_wallet", "change_wallet_password",
    "get_mnemonic", "set_daemon", "stop_wallet", "export_outputs", "import_outputs", "get_tx_key", "check_tx_key", "get_spend_proof",
)


def _check_destinations(dests) -> list[dict]:
    if not isinstance(dests, list) or not 1 <= len(dests) <= MAX_DESTINATIONS:
        raise MethodRefused(f"transfer needs 1 to {MAX_DESTINATIONS} destinations")
    out = []
    for d in dests:
        if not isinstance(d, dict) or set(d) != {"address", "amount"}:
            raise MethodRefused("each destination is exactly {address, amount}")
        if address_kind(d["address"]) is None:
            raise MethodRefused("destination is not a valid Monero mainnet address (checksum, network or length)")
        if not isinstance(d["amount"], int) or isinstance(d["amount"], bool) or not 0 < d["amount"] < 2 ** 63:
            raise MethodRefused("destination amount must be a positive integer number of piconero")
        out.append({"address": d["address"], "amount": d["amount"]})
    return out


def check_call(method, params) -> dict:
    """Refuse anything not on the allowlist, with only allowlisted parameters of the right type. No I/O. Returns clean params."""
    if not isinstance(method, str) or method not in METHODS:
        why = "is a spend, key or signing method" if method in SPEND_OR_SIGNING_METHODS else "is not on the allowlist"
        raise MethodRefused(f"refused: {str(method)[:40]!r} {why}; this client only reads a view-only wallet and prepares unsigned transactions")
    spec = METHODS[method]
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise MethodRefused("params must be an object")
    unknown = set(params) - set(spec)
    if unknown:
        raise MethodRefused(f"refused: parameter(s) {sorted(map(str, unknown))[:3]} not allowed for {method}")
    clean = {}
    for key, value in params.items():
        if key == "destinations":
            clean[key] = _check_destinations(value)
        elif not spec[key](value):
            raise MethodRefused(f"refused: invalid value for {method}.{key}")
        else:
            clean[key] = value
    if method == "transfer":
        if "destinations" not in clean:
            raise MethodRefused("transfer needs destinations")
        clean["do_not_relay"] = True                  # always: the wallet prepares, it never broadcasts
        clean["get_tx_hex"] = False
        clean["get_tx_key"] = False
    return clean


# ---------------------------------------------------------------- client
class MoneroWatchOnly:
    def __init__(self, url: str, environ=None, timeout: float = 60.0, connection=http.client.HTTPConnection):
        self.host, self.port, self.path = validate_url(url)
        self._login = login_from_env(environ)
        self.timeout = float(timeout)
        self._connection = connection
        self._id = 0
        self._seen_subaddresses: set[str] = set()

    def __repr__(self):
        return f"MoneroWatchOnly(host={self.host!r}, port={self.port}, auth={'yes' if self._login else 'no'})"

    # -- transport
    def _post(self, body: bytes, auth: str | None):
        conn = self._connection(self.host, self.port, timeout=self.timeout)
        try:
            headers = {"Content-Type": "application/json", "Accept": "application/json", "Connection": "close"}
            if auth:
                headers["Authorization"] = auth
            conn.request("POST", self.path, body, headers)
            resp = conn.getresponse()
            data = resp.read(MAX_RESPONSE + 1)
            if len(data) > MAX_RESPONSE:
                raise UnsafeReply("response is too large")
            return resp.status, resp.getheader("WWW-Authenticate"), data
        finally:
            conn.close()

    def call(self, method: str, params: dict | None = None) -> dict:
        clean = check_call(method, params)                 # refusals happen here, before any connection is made
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": str(self._id), "method": method, "params": clean}).encode("utf-8")
        status, challenge, data = self._post(body, None)
        if status == 401:
            if self._login is None:
                raise AuthRequired(f"the wallet RPC wants a login: set {LOGIN_ENV}=user:password (the --rpc-login value)")
            header = digest_header(_parse_challenge(challenge or ""), self._login[0], self._login[1], "POST", self.path)
            status, challenge, data = self._post(body, header)
            if status == 401:
                raise AuthFailed("the wallet RPC rejected the login")
        if 300 <= status < 400:
            raise UnsafeReply("redirects are never followed")
        if status != 200:
            raise MoneroRpcError(f"wallet RPC answered HTTP {status}")
        try:
            doc = json.loads(data.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise UnsafeReply("wallet RPC reply is not JSON") from None
        if not isinstance(doc, dict) or str(doc.get("id")) != str(self._id):
            raise UnsafeReply("wallet RPC reply does not match the request")
        if "error" in doc and doc["error"]:
            err = doc["error"] if isinstance(doc["error"], dict) else {}
            msg = re.sub(r"[^\x20-\x7e]", "?", str(err.get("message", "error")))[:160]
            raise RpcError(err.get("code", "?"), msg)
        result = doc.get("result")
        if not isinstance(result, dict):
            raise UnsafeReply("wallet RPC reply has no result object")
        return result

    # -- view-only operations
    def balance(self, account_index: int = 0) -> dict:
        r = self.call("get_balance", {"account_index": account_index})
        for key in ("balance", "unlocked_balance"):
            if not isinstance(r.get(key), int) or r[key] < 0:
                raise UnsafeReply("unexpected balance reply")
        subs = [{"address_index": s.get("address_index"), "address": s.get("address"), "balance": s.get("balance"),
                 "unlocked_balance": s.get("unlocked_balance"), "label": str(s.get("label", ""))[:80]}
                for s in r.get("per_subaddress", []) if isinstance(s, dict)]
        return {"balance": r["balance"], "unlocked_balance": r["unlocked_balance"], "locked": r["balance"] - r["unlocked_balance"],
                "per_subaddress": subs}

    def incoming(self, account_index: int = 0, subaddr_indices=None, min_height: int | None = None) -> list[dict]:
        """Incoming payments only, with confirmation tracking. status: 'pool' (unconfirmed), 'confirming', 'spendable'."""
        params = {"in": True, "pending": True, "pool": True, "account_index": account_index}
        if subaddr_indices:
            params["subaddr_indices"] = list(subaddr_indices)
        if min_height is not None:
            params.update(filter_by_height=True, min_height=min_height)
        r = self.call("get_transfers", params)
        out = []
        for bucket, default in (("in", "confirming"), ("pool", "pool"), ("pending", "pool")):
            for t in r.get(bucket, []) or []:
                if not isinstance(t, dict) or not isinstance(t.get("amount"), int) or not isinstance(t.get("txid"), str):
                    raise UnsafeReply("unexpected transfer entry")
                conf = t.get("confirmations", 0)
                conf = conf if isinstance(conf, int) and conf >= 0 else 0
                status = "pool" if default == "pool" or conf == 0 else ("spendable" if conf >= CONFIRMATIONS_TO_SPEND else "confirming")
                sub = t.get("subaddr_index") if isinstance(t.get("subaddr_index"), dict) else {}
                out.append({"txid": t["txid"], "amount": t["amount"], "confirmations": conf, "status": status,
                            "height": t.get("height"), "address": t.get("address"), "subaddr_index": dict(sub),
                            "confirmations_needed": max(0, CONFIRMATIONS_TO_SPEND - conf)})
        return out

    def new_subaddress(self, label: str = "", account_index: int = 0) -> dict:
        """A fresh subaddress, so no two payments share an address. The reply is checked, and a repeat is an error."""
        params = {"account_index": account_index}
        if label:
            params["label"] = label
        r = self.call("create_address", params)
        address, index = r.get("address"), r.get("address_index")
        if address_kind(address) != "subaddress":
            raise UnsafeReply("the wallet returned something that is not a valid Monero subaddress")
        if not _int(index) or index == 0:
            raise UnsafeReply("the wallet returned an unexpected subaddress index")
        if address in self._seen_subaddresses:
            raise UnsafeReply("the wallet returned a subaddress that was already handed out")
        self._seen_subaddresses.add(address)
        return {"address": address, "address_index": index, "account_index": account_index}

    def prepare_unsigned(self, destinations, account_index: int = 0, priority: int = 0, subaddr_indices=None) -> dict:
        """Ask a view-only wallet for an UNSIGNED transaction set. destinations: [(address, piconero_int)]. Never relays."""
        params = {"destinations": [{"address": a, "amount": n} for a, n in destinations], "account_index": account_index,
                  "priority": priority}
        if subaddr_indices:
            params["subaddr_indices"] = list(subaddr_indices)
        r = self.call("transfer", params)
        txset = r.get("unsigned_txset")
        signed_markers = [k for k in ("tx_hash", "tx_blob", "tx_key", "tx_metadata", "multisig_txset") if r.get(k)]
        if signed_markers or not isinstance(txset, str):
            raise UnsafeReply("the wallet returned no unsigned_txset (or returned signed data): it is NOT a view-only wallet. "
                              "Stop it and use a view-only wallet; nothing from this reply was kept.")
        if not re.fullmatch(r"(?:[0-9a-f]{2}){1,%d}" % (MAX_TXSET_HEX // 2), txset):
            raise UnsafeReply("unsigned_txset is not valid hex")
        amount, fee = r.get("amount"), r.get("fee")
        if not isinstance(fee, int) or fee <= 0 or not isinstance(amount, int) or amount <= 0:
            raise UnsafeReply("unexpected fee/amount in the wallet reply")
        total = sum(n for _, n in destinations)
        if amount != total:
            raise UnsafeReply(f"the wallet prepared {amount} piconero but {total} was requested; do not sign it")
        return {"unsigned_txset": txset, "fee": fee, "amount": amount, "sha256": hashlib.sha256(txset.encode()).hexdigest()}


def write_private(path: Path, text: str) -> None:
    """Create a new private file (never overwrites, never follows a link): mode 0600 on POSIX; on Windows, where modes mean nothing,
    an ACL that grants only the current user, applied while the file is still empty. If that fails the file is removed and this raises."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    if os.name == "nt":
        import winacl
        try:
            winacl.restrict_to_current_user(path)
        except OSError:
            os.close(fd)
            Path(path).unlink(missing_ok=True)
            raise
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(text)


def main(argv=None, environ=None, out=None) -> int:
    out = out or sys.stdout
    cli = argparse.ArgumentParser(description="Loopback-only view-only Monero wallet-rpc client. Login: env " + LOGIN_ENV + "=user:password")
    cli.add_argument("--url", required=True, help="http://127.0.0.1:PORT/json_rpc or http://[::1]:PORT/json_rpc")
    sub = cli.add_subparsers(dest="cmd", required=True)
    sub.add_parser("balance")
    t = sub.add_parser("incoming")
    t.add_argument("--min-height", type=int)
    n = sub.add_parser("new-address")
    n.add_argument("--label", default="")
    p = sub.add_parser("prepare")
    p.add_argument("--to", required=True)
    p.add_argument("--amount", required=True, help="XMR, e.g. 0.25")
    p.add_argument("--out", type=Path, required=True, help="new file for the unsigned_txset (0600, never overwritten)")
    args = cli.parse_args(argv)
    try:
        client = MoneroWatchOnly(args.url, environ=environ)
        if args.cmd == "balance":
            result = client.balance()
        elif args.cmd == "incoming":
            result = client.incoming(min_height=args.min_height)
        elif args.cmd == "new-address":
            result = client.new_subaddress(args.label)
        else:
            prepared = client.prepare_unsigned([(args.to, xmr_to_atomic(args.amount))])
            write_private(args.out, prepared["unsigned_txset"] + "\n")
            result = {"written": str(args.out), "sha256": prepared["sha256"], "fee": prepared["fee"], "amount": prepared["amount"],
                      "next": "carry the file to your offline wallet, review the details there, sign there"}
    except (MoneroRpcError, ValueError, OSError) as error:
        print(f"refused or failed: {error}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2), file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
