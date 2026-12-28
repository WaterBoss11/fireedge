"""[NEW DRAFT] Tests for gecko/monero_rpc.py against a local mock monero-wallet-rpc (loopback only, Digest auth, synthetic data)."""
import contextlib
import hashlib
import http.client
import http.server
import io
import json
import os
from pathlib import Path
import re
import socket
import tempfile
import threading
import unittest
import unittest.mock as mock
import urllib.request

import monero_rpc as m
import testutil as tu

# ---- independent Monero base58 encoder + synthetic addresses (no real wallet) ----
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11]


def xmr58(raw: bytes) -> str:
    out = ""
    for i in range(0, len(raw), 8):
        chunk = raw[i:i + 8]
        n, s = int.from_bytes(chunk, "big"), ""
        for _ in range(SIZES[len(chunk)]):
            n, r = divmod(n, 58)
            s = B58[r] + s
        out += s
    return out


def addr(netbyte: int, tag: str, extra: int = 64) -> str:
    body = bytes([netbyte]) + (hashlib.sha256(tag.encode()).digest() * 3)[:extra]
    return xmr58(body + m.keccak256(body)[:4])


STANDARD = addr(18, "std")
SUBS = [addr(42, "sub%d" % i) for i in range(5)]
INTEGRATED = addr(19, "int", 72)
TESTNET = addr(53, "test")
USER, PASSWORD = "wallet", "p4ss-w0rd-synthetic"


class Mock:
    """A tiny wallet-rpc stand-in: loopback, optional RFC 7616 Digest (written here, independent of the client)."""
    def __init__(self, login=(USER, PASSWORD), handler=None, family=socket.AF_INET, redirect=False, big=False):
        self.login, self.handler, self.log, self.redirect, self.big = login, handler or (lambda method, params: {}), [], redirect, big
        self.nonces, self.unauth, self.seen_headers = set(), 0, []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                outer.seen_headers.append(dict(self.headers))
                if outer.redirect:
                    self.send_response(302)
                    self.send_header("Location", "http://example.invalid/json_rpc")
                    self.end_headers()
                    return
                if outer.login and not outer.check(self.headers.get("Authorization"), self.path):
                    outer.unauth += 1
                    nonce = hashlib.md5(os.urandom(8)).hexdigest()
                    outer.nonces.add(nonce)
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", f'Digest qop="auth", algorithm=MD5, realm="monero-wallet-rpc", nonce="{nonce}", stale=false')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                req = json.loads(body)
                outer.log.append((req["method"], req.get("params")))
                if outer.big:
                    data = b'{"x":"' + b"a" * (5 * 1024 * 1024) + b'"}'
                else:
                    try:
                        reply = {"jsonrpc": "2.0", "id": req["id"], "result": outer.handler(req["method"], req.get("params"))}
                    except Exception as e:                      # handler may raise ("code", "message") dicts
                        reply = {"jsonrpc": "2.0", "id": req["id"], "error": e.args[0]}
                    data = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
        Srv = type("Srv", (http.server.ThreadingHTTPServer,), {"address_family": family})
        self.server = Srv(("127.0.0.1" if family == socket.AF_INET else "::1", 0), H)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.family = family

    def check(self, header, path):
        if not header or not header.startswith("Digest "):
            return False
        f = {k.lower(): (a or b) for k, a, b in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', header[7:])}
        if f.get("nonce") not in self.nonces or f.get("username") != self.login[0] or f.get("uri") != path or f.get("qop") != "auth":
            return False
        md5 = lambda s: hashlib.md5(s.encode()).hexdigest()    # noqa: E731
        ha1 = md5(f"{self.login[0]}:monero-wallet-rpc:{self.login[1]}")
        want = md5(f"{ha1}:{f['nonce']}:{f['nc']}:{f['cnonce']}:auth:{md5('POST:' + path)}")
        return secrets_equal(f.get("response", ""), want)

    @property
    def url(self):
        host = "127.0.0.1" if self.family == socket.AF_INET else "[::1]"
        return f"http://{host}:{self.port}/json_rpc"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.server.shutdown()
        self.server.server_close()


def secrets_equal(a, b):
    import hmac
    return hmac.compare_digest(a, b)


ENV = {m.LOGIN_ENV: f"{USER}:{PASSWORD}"}


class Primitives(unittest.TestCase):
    def test_keccak_known_answers_and_permutation_vs_hashlib(self):
        self.assertEqual(m.keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(m.keccak256(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        for n in (0, 1, 135, 136, 137, 271, 272, 400):
            d = bytes((i * 7) % 256 for i in range(n))
            self.assertEqual(m._sponge(d, 0x06), hashlib.sha3_256(d).digest(), n)

    def test_address_kinds_and_rejections(self):
        self.assertEqual(m.address_kind(STANDARD), "standard")
        self.assertEqual(m.address_kind(SUBS[0]), "subaddress")
        self.assertEqual(m.address_kind(INTEGRATED), "integrated")
        bad = [TESTNET, STANDARD[:-1], STANDARD[:-1] + ("1" if STANDARD[-1] != "1" else "2"), "", None, 5, STANDARD + "1", " " + STANDARD]
        for a in bad:
            self.assertIsNone(m.address_kind(a), a)

    def test_amounts(self):
        self.assertEqual(m.xmr_to_atomic("1"), 10 ** 12)
        self.assertEqual(m.xmr_to_atomic("0.000000000001"), 1)
        self.assertEqual(m.xmr_to_atomic("2.5"), 2_500_000_000_000)
        for bad in ("0", "0.0", "-1", "1e3", "1,5", "0.0000000000001", "", "abc", "1.", ".5", " 1", None, 1):
            with self.assertRaises(ValueError, msg=repr(bad)):
                m.xmr_to_atomic(bad)


class LoopbackOnly(unittest.TestCase):
    def test_accepts_exactly_two_literals(self):
        self.assertEqual(m.validate_url("http://127.0.0.1:18083/json_rpc"), ("127.0.0.1", 18083, "/json_rpc"))
        self.assertEqual(m.validate_url("http://[::1]:18083/json_rpc"), ("::1", 18083, "/json_rpc"))

    def test_everything_else_is_refused(self):
        bad = [
            "http://localhost:18083/json_rpc", "http://127.0.0.2:18083/json_rpc", "http://127.1:18083/json_rpc", "http://0.0.0.0:18083/json_rpc",
            "http://[::ffff:127.0.0.1]:18083/json_rpc", "http://[::]:18083/json_rpc", "http://0:18083/json_rpc",
            "http://2130706433:18083/json_rpc", "http://0x7f000001:18083/json_rpc", "http://0177.0.0.1:18083/json_rpc",
            "http://192.168.1.10:18083/json_rpc", "http://10.0.0.1:18083/json_rpc", "http://8.8.8.8:18083/json_rpc",
            "http://example.com:18083/json_rpc", "http://127.0.0.1.example.com:18083/json_rpc", "http://127.0.0.1.:18083/json_rpc",
            "https://127.0.0.1:18083/json_rpc", "ftp://127.0.0.1:18083/json_rpc", "//127.0.0.1:18083/json_rpc", "127.0.0.1:18083/json_rpc",
            "http://user:pw@127.0.0.1:18083/json_rpc", "http://user@127.0.0.1:18083/json_rpc", "http://example.com@127.0.0.1:18083/json_rpc",
            "http://127.0.0.1@example.com:18083/json_rpc", "http://127.0.0.1/json_rpc", "http://127.0.0.1:0/json_rpc",
            "http://127.0.0.1:65536/json_rpc", "http://127.0.0.1:abc/json_rpc", "http://127.0.0.1:18083/", "http://127.0.0.1:18083",
            "http://127.0.0.1:18083/json_rpc?x=1", "http://127.0.0.1:18083/json_rpc#f", "http://127.0.0.1:18083/other",
            "http://127.0.0.1:18083/json_rpc ", " http://127.0.0.1:18083/json_rpc", "http://127.0.0.1:18083/json_rpc\n",
            "http://127.0.0.1:18083\\@example.com/json_rpc", "http://１２７.０.０.１:18083/json_rpc", "", None, 7, b"http://127.0.0.1:1/json_rpc",
        ]
        for url in bad:
            with self.assertRaises(m.UrlRefused, msg=repr(url)):
                m.validate_url(url)

    def test_refused_url_never_opens_a_connection(self):
        boom = mock.Mock(side_effect=AssertionError("a connection was attempted"))
        for url in ("http://example.com:18083/json_rpc", "http://localhost:18083/json_rpc", "http://10.1.2.3:18083/json_rpc"):
            with self.assertRaises(m.UrlRefused):
                m.MoneroWatchOnly(url, environ=ENV, connection=boom)
        boom.assert_not_called()

    def test_the_client_only_ever_dials_the_validated_literal(self):
        dialled = []

        class Conn(http.client.HTTPConnection):
            def __init__(self, host, port, timeout):
                dialled.append((host, port))
                super().__init__(host, port, timeout=timeout)
        with Mock(login=None, handler=lambda *a: {"version": 1}) as srv:
            m.MoneroWatchOnly(srv.url, environ={}, connection=Conn).call("get_version")
        self.assertEqual(dialled, [("127.0.0.1", srv.port)])

    def test_ipv6_loopback_works(self):
        try:
            with Mock(login=None, family=socket.AF_INET6, handler=lambda *a: {"version": 7}) as srv:
                self.assertEqual(m.MoneroWatchOnly(srv.url, environ={}).call("get_version"), {"version": 7})
        except OSError:
            self.skipTest("no IPv6 loopback in this container")

    def test_redirects_are_never_followed(self):
        with Mock(redirect=True, login=None) as srv:
            with self.assertRaises(m.UnsafeReply):
                m.MoneroWatchOnly(srv.url, environ={}).call("get_version")

    def test_oversized_and_malformed_replies_are_rejected(self):
        with Mock(login=None, big=True) as srv, self.assertRaises(m.UnsafeReply):
            m.MoneroWatchOnly(srv.url, environ={}).call("get_version")
        with Mock(login=None, handler=lambda *a: [1, 2]) as srv, self.assertRaises(m.UnsafeReply):
            m.MoneroWatchOnly(srv.url, environ={}).call("get_version")


class DigestAuth(unittest.TestCase):
    def test_the_mock_follows_the_standard(self):
        """Cross-check: urllib's own Digest client authenticates against the mock, so the mock is not bending the rules."""
        with Mock(handler=lambda *a: {"ok": 1}) as srv:
            pw = urllib.request.HTTPPasswordMgrWithDefaultRealm()
            pw.add_password(None, srv.url, USER, PASSWORD)
            opener = urllib.request.build_opener(urllib.request.HTTPDigestAuthHandler(pw))
            req = urllib.request.Request(srv.url, data=json.dumps({"jsonrpc": "2.0", "id": "1", "method": "get_version"}).encode())
            self.assertEqual(json.loads(opener.open(req, timeout=5).read())["result"], {"ok": 1})

    def test_login_from_environment_works_and_is_only_sent_after_a_challenge(self):
        with Mock(handler=lambda method, params: {"version": 65539}) as srv:
            client = m.MoneroWatchOnly(srv.url, environ=ENV)
            self.assertEqual(client.call("get_version"), {"version": 65539})
            self.assertEqual(srv.unauth, 1, "first request carries no credentials; the challenge triggers the Digest retry")
            self.assertNotIn("Authorization", {k.title(): v for k, v in srv.seen_headers[0].items()})
            auth = [h for h in srv.seen_headers if "Authorization" in h][0]["Authorization"]
            self.assertNotIn(PASSWORD, auth, "Digest never sends the password itself")
            self.assertIn('username="wallet"', auth)

    def test_missing_login_and_wrong_password(self):
        with Mock() as srv:
            with self.assertRaises(m.AuthRequired) as c:
                m.MoneroWatchOnly(srv.url, environ={}).call("get_version")
            self.assertIn(m.LOGIN_ENV, str(c.exception))
            with self.assertRaises(m.AuthFailed):
                m.MoneroWatchOnly(srv.url, environ={m.LOGIN_ENV: "wallet:wrong"}).call("get_version")
            self.assertEqual(srv.log, [], "no method ever ran")

    def test_exactly_one_retry_never_a_loop(self):
        posts = []

        class Always401(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                posts.append(1)
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Digest qop="auth", realm="r", nonce="n"')
                self.send_header("Content-Length", "0")
                self.end_headers()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Always401)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(m.AuthFailed):
                m.MoneroWatchOnly(f"http://127.0.0.1:{srv.server_address[1]}/json_rpc", environ=ENV).call("get_version")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(len(posts), 2)

    def test_non_digest_challenge_is_refused_so_no_basic_password_is_ever_sent(self):
        class Basic(http.server.BaseHTTPRequestHandler):
            seen = []

            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", 0)))
                Basic.seen.append(self.headers.get("Authorization"))
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="x"')
                self.send_header("Content-Length", "0")
                self.end_headers()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Basic)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(m.AuthFailed):
                m.MoneroWatchOnly(f"http://127.0.0.1:{srv.server_address[1]}/json_rpc", environ=ENV).call("get_version")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(Basic.seen, [None])

    def test_digest_header_matches_rfc_2617_example(self):
        """RFC 2617 section 3.5 worked example (MD5, qop=auth): a published vector, independent of this code."""
        h = m.digest_header({"realm": "testrealm@host.com", "nonce": "dcd98b7102dd2f0e8b11d0f600bfb0c093", "qop": "auth,auth-int",
                             "opaque": "5ccc069c403ebaf9f0171e9517f40e41"}, "Mufasa", "Circle Of Life", "GET", "/dir/index.html",
                            nc=1, cnonce="0a4f113b")
        self.assertIn('response="6629fae49393a05397450978507c4ef1"', h)

    def test_credentials_never_leak_into_errors_repr_or_output(self):
        collected = []
        with Mock() as srv:
            client = m.MoneroWatchOnly(srv.url, environ=ENV)
            collected += [repr(client), str(client.__dict__.get("url", ""))]
            for env in ({m.LOGIN_ENV: "wallet:wrong-" + PASSWORD},):
                try:
                    m.MoneroWatchOnly(srv.url, environ=env).call("get_version")
                except m.MoneroRpcError as e:
                    collected.append(str(e))
            try:
                m.MoneroWatchOnly(srv.url, environ={m.LOGIN_ENV: "nocolonhere" + PASSWORD})
            except m.MoneroRpcError as e:
                collected.append(str(e))
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stderr(err):
                code = m.main(["--url", srv.url, "balance"], environ={m.LOGIN_ENV: "wallet:wrong-" + PASSWORD}, out=out)
            collected += [out.getvalue(), err.getvalue()]
            self.assertEqual(code, 2)
        for text in collected:
            self.assertNotIn(PASSWORD, text)
            self.assertNotIn("wrong-", text)
        self.assertNotIn("password", repr(client).lower())

    def test_malformed_login_variable_is_refused(self):
        for bad in ("nocolon", ":nouser", "u:p\nx", "u:p\x00"):
            with self.assertRaises(m.MoneroRpcError, msg=repr(bad)):
                m.login_from_env({m.LOGIN_ENV: bad})
        self.assertIsNone(m.login_from_env({}))
        self.assertIsNone(m.login_from_env({m.LOGIN_ENV: ""}))


def wallet(state=None):
    """A scripted view-only wallet."""
    state = state if state is not None else {"subs": 0}

    def handler(method, params):
        if method == "get_balance":
            return {"balance": 5_000_000_000_000, "unlocked_balance": 3_000_000_000_000,
                    "per_subaddress": [{"address_index": 0, "address": STANDARD, "balance": 5_000_000_000_000, "unlocked_balance": 3_000_000_000_000, "label": "main"}]}
        if method == "get_transfers":
            return {"in": [{"txid": "a" * 64, "amount": 1_000_000_000_000, "confirmations": 12, "height": 100, "address": SUBS[0], "subaddr_index": {"major": 0, "minor": 1}},
                           {"txid": "b" * 64, "amount": 2_000_000_000_000, "confirmations": 4, "height": 108, "address": SUBS[1], "subaddr_index": {"major": 0, "minor": 2}}],
                    "pool": [{"txid": "c" * 64, "amount": 3_000_000_000_000, "confirmations": 0, "address": SUBS[2], "subaddr_index": {"major": 0, "minor": 3}}]}
        if method == "create_address":
            state["subs"] += 1
            return {"address": SUBS[state["subs"] - 1], "address_index": state["subs"]}
        if method == "transfer":
            total = sum(d["amount"] for d in params["destinations"])
            return {"unsigned_txset": "deadbeef" * 8, "amount": total, "fee": 30_000_000, "tx_hash": ""}
        return {}
    return handler


class ViewOnlyOperations(unittest.TestCase):
    def test_balance_and_confirmation_tracking(self):
        with Mock(handler=wallet()) as srv:
            c = m.MoneroWatchOnly(srv.url, environ=ENV)
            b = c.balance()
            self.assertEqual((b["balance"], b["unlocked_balance"], b["locked"]), (5 * 10 ** 12, 3 * 10 ** 12, 2 * 10 ** 12))
            rows = {t["txid"][0]: t for t in c.incoming()}
            self.assertEqual((rows["a"]["status"], rows["a"]["confirmations_needed"]), ("spendable", 0))
            self.assertEqual((rows["b"]["status"], rows["b"]["confirmations_needed"]), ("confirming", 6))
            self.assertEqual((rows["c"]["status"], rows["c"]["confirmations_needed"]), ("pool", 10))
            method, params = srv.log[-1]
            self.assertEqual(method, "get_transfers")
            self.assertEqual({k: v for k, v in params.items() if k in ("in", "pending", "pool")}, {"in": True, "pending": True, "pool": True})
            self.assertNotIn("out", params, "watch-only: incoming only")

    def test_each_new_subaddress_is_fresh_and_a_repeat_is_an_error(self):
        with Mock(handler=wallet()) as srv:
            c = m.MoneroWatchOnly(srv.url, environ=ENV)
            made = [c.new_subaddress("order-%d" % i) for i in range(3)]
            self.assertEqual(len({a["address"] for a in made}), 3)
            self.assertEqual([a["address_index"] for a in made], [1, 2, 3])
            self.assertTrue(all(m.address_kind(a["address"]) == "subaddress" for a in made))
            self.assertEqual([p.get("label") for k, p in srv.log if k == "create_address"], ["order-0", "order-1", "order-2"])
        dup = lambda method, params: {"address": SUBS[0], "address_index": 1}      # noqa: E731
        with Mock(handler=dup) as srv:
            c = m.MoneroWatchOnly(srv.url, environ=ENV)
            c.new_subaddress()
            with self.assertRaises(m.UnsafeReply):
                c.new_subaddress()

    def test_bogus_subaddress_replies_are_refused(self):
        for reply in ({"address": STANDARD, "address_index": 1}, {"address": TESTNET, "address_index": 1}, {"address": SUBS[0], "address_index": 0},
                      {"address": "nonsense", "address_index": 1}, {"address_index": 1}, {"address": SUBS[0], "address_index": "1"}):
            with Mock(handler=lambda *a, r=reply: r) as srv, self.assertRaises(m.UnsafeReply, msg=reply):
                m.MoneroWatchOnly(srv.url, environ=ENV).new_subaddress()

    def test_unsigned_txset_is_extracted_and_never_relayed(self):
        with Mock(handler=wallet()) as srv:
            c = m.MoneroWatchOnly(srv.url, environ=ENV)
            r = c.prepare_unsigned([(STANDARD, m.xmr_to_atomic("0.25"))], priority=1)
            self.assertEqual(r["unsigned_txset"], "deadbeef" * 8)
            self.assertEqual((r["amount"], r["fee"]), (250_000_000_000, 30_000_000))
            self.assertEqual(r["sha256"], hashlib.sha256(("deadbeef" * 8).encode()).hexdigest())
            method, params = srv.log[-1]
            self.assertEqual(method, "transfer")
            self.assertIs(params["do_not_relay"], True)
            self.assertIs(params["get_tx_hex"], False)
            self.assertEqual(params["destinations"], [{"address": STANDARD, "amount": 250_000_000_000}])

    def test_do_not_relay_cannot_be_turned_off(self):
        with Mock(handler=wallet()) as srv:
            c = m.MoneroWatchOnly(srv.url, environ=ENV)
            with self.assertRaises(m.MethodRefused):
                c.call("transfer", {"destinations": [{"address": STANDARD, "amount": 1}], "do_not_relay": False})
            self.assertEqual(srv.log, [])
            c.call("transfer", {"destinations": [{"address": STANDARD, "amount": 1}], "do_not_relay": True})
            self.assertIs(srv.log[-1][1]["do_not_relay"], True)
            c.call("transfer", {"destinations": [{"address": STANDARD, "amount": 1}]})
            self.assertIs(srv.log[-1][1]["do_not_relay"], True, "omitted means true")

    def test_a_wallet_that_returns_signed_data_is_not_view_only_and_is_refused(self):
        for extra in ({"tx_hash": "f" * 64}, {"tx_blob": "00"}, {"tx_key": "11" * 32}, {"tx_metadata": "ab"}):
            def h(method, params, extra=extra):
                return {"unsigned_txset": "deadbeef", "amount": params["destinations"][0]["amount"], "fee": 1, **extra}
            with Mock(handler=h) as srv, self.assertRaises(m.UnsafeReply, msg=extra) as c:
                m.MoneroWatchOnly(srv.url, environ=ENV).prepare_unsigned([(STANDARD, 5)])
            self.assertIn("NOT a view-only wallet", str(c.exception))
        full_wallet = lambda method, params: {"tx_hash": "e" * 64, "tx_blob": "00ff", "amount": 5, "fee": 1}      # noqa: E731
        with Mock(handler=full_wallet) as srv, self.assertRaises(m.UnsafeReply):
            m.MoneroWatchOnly(srv.url, environ=ENV).prepare_unsigned([(STANDARD, 5)])

    def test_bad_txset_or_mismatched_amount_is_refused(self):
        for reply in ({"unsigned_txset": "xyz", "amount": 5, "fee": 1}, {"unsigned_txset": "abc", "amount": 5, "fee": 1},
                      {"unsigned_txset": "", "amount": 5, "fee": 1}, {"unsigned_txset": "ab", "amount": 6, "fee": 1},
                      {"unsigned_txset": "ab", "amount": 5, "fee": 0}, {"unsigned_txset": "ab", "amount": 5}, {"amount": 5, "fee": 1},
                      {"unsigned_txset": "AB", "amount": 5, "fee": 1}):
            with Mock(handler=lambda *a, r=reply: r) as srv, self.assertRaises(m.UnsafeReply, msg=reply):
                m.MoneroWatchOnly(srv.url, environ=ENV).prepare_unsigned([(STANDARD, 5)])

    def test_bad_destinations_never_reach_the_wallet(self):
        with Mock(handler=wallet()) as srv:
            c = m.MoneroWatchOnly(srv.url, environ=ENV)
            for dests in ([(TESTNET, 5)], [(STANDARD[:-1] + "1", 5)], [(STANDARD, 0)], [(STANDARD, -5)], [(STANDARD, True)], [], [(STANDARD, 1.5)],
                          [(STANDARD, 1)] * (m.MAX_DESTINATIONS + 1), [("4" + "A" * 94, 5)]):
                with self.assertRaises(m.MethodRefused, msg=dests):
                    c.prepare_unsigned(dests)
            with self.assertRaises(m.MethodRefused):
                c.call("transfer", {"destinations": [{"address": STANDARD, "amount": 1, "extra": 1}]})
            self.assertEqual(srv.log, [])

    def test_rpc_errors_are_sanitised(self):
        def h(method, params):
            raise Exception({"code": -17, "message": "not enough money\x1b[31m" + "x" * 500})
        with Mock(handler=h) as srv, self.assertRaises(m.RpcError) as c:
            m.MoneroWatchOnly(srv.url, environ=ENV).balance()
        self.assertEqual(c.exception.code, -17)
        self.assertNotIn("\x1b", str(c.exception))
        self.assertLess(len(str(c.exception)), 220)


class HardGuardrails(unittest.TestCase):
    def test_every_spend_key_or_signing_method_is_refused_before_any_io(self):
        boom = mock.Mock(side_effect=AssertionError("network I/O for a refused method"))
        with Mock(handler=wallet()) as srv:
            c = m.MoneroWatchOnly(srv.url, environ=ENV)
            c._connection = boom
            for method in m.SPEND_OR_SIGNING_METHODS + ("sign_transfer", "query_key", "get_mnemonic"):
                with self.assertRaises(m.MethodRefused, msg=method):
                    c.call(method, {})
            for params in ({"key_type": "spend_key"}, {"key_type": "mnemonic"}, {"key_type": "view_key"}, {}, None):
                with self.assertRaises(m.MethodRefused):
                    c.call("query_key", params)
            with self.assertRaises(m.MethodRefused):
                c.call("sign_transfer", {"unsigned_txset": "00", "export_raw": True})
            boom.assert_not_called()
            self.assertEqual(srv.log, [])

    def test_anything_not_on_the_allowlist_is_refused_including_odd_spellings(self):
        c = m.MoneroWatchOnly("http://127.0.0.1:1/json_rpc", environ={}, connection=mock.Mock(side_effect=AssertionError("io")))
        for method in ("Query_Key", "query_key ", " query_key", "QUERY_KEY", "query_key\x00", "sign_transfer\n", "transfer ", "Transfer", "getbalance",
                       "", None, 5, ["get_balance"], b"get_balance", "get_balance;query_key", "../query_key", "set_attribute", "sweep_all", "stop_wallet"):
            with self.assertRaises(m.MethodRefused, msg=repr(method)):
                c.call(method, {})

    def test_unknown_or_smuggled_parameters_are_refused(self):
        c = m.MoneroWatchOnly("http://127.0.0.1:1/json_rpc", environ={}, connection=mock.Mock(side_effect=AssertionError("io")))
        cases = [("get_balance", {"key_type": "spend_key"}), ("get_balance", {"account_index": "0"}), ("get_balance", {"account_index": -1}),
                 ("get_balance", {"account_index": True}), ("get_transfers", {"out": True}), ("get_transfers", {"failed": True}),
                 ("create_address", {"label": "x" * 81}), ("create_address", {"label": "bad\x00"}), ("create_address", {"seed": "x"}),
                 ("get_address", {"password": "x"}), ("transfer", {"destinations": [{"address": STANDARD, "amount": 1}], "priority": 9}),
                 ("get_version", {"anything": 1}), ("get_balance", [1, 2]), ("get_balance", "x")]
        for method, params in cases:
            with self.assertRaises(m.MethodRefused, msg=(method, params)):
                c.call(method, params)

    def test_the_allowlist_has_no_signing_or_key_method(self):
        self.assertEqual(set(m.METHODS), {"get_version", "get_height", "get_address", "get_balance", "get_transfers", "create_address", "transfer"})
        self.assertFalse(set(m.METHODS) & set(m.SPEND_OR_SIGNING_METHODS))
        for name in ("sign_transfer", "query_key", "get_mnemonic", "submit_transfer", "relay_tx", "export_key_images"):
            self.assertIn(name, m.SPEND_OR_SIGNING_METHODS)

    def test_cli_refuses_remote_urls_and_never_writes_on_failure(self):
        with tempfile.TemporaryDirectory() as t:
            target = Path(t) / "txset.hex"
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                code = m.main(["--url", "http://example.com:18083/json_rpc", "prepare", "--to", STANDARD, "--amount", "0.1", "--out", str(target)],
                              environ=ENV, out=io.StringIO())
            self.assertEqual(code, 2)
            self.assertIn("127.0.0.1", err.getvalue())
            self.assertFalse(target.exists())

    def test_cli_prepare_writes_a_private_new_file_and_refuses_to_overwrite(self):
        with Mock(handler=wallet()) as srv, tempfile.TemporaryDirectory() as t:
            target = Path(t) / "txset.hex"
            out = io.StringIO()
            args = ["--url", srv.url, "prepare", "--to", STANDARD, "--amount", "0.25", "--out", str(target)]
            self.assertEqual(m.main(args, environ=ENV, out=out), 0)
            self.assertEqual(target.read_text().strip(), "deadbeef" * 8)
            tu.assert_private(self, target, exact=0o600)
            report = json.loads(out.getvalue())
            self.assertEqual(report["amount"], 250_000_000_000)
            self.assertNotIn("deadbeef", out.getvalue(), "the txset goes to the file, not the terminal log")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(m.main(args, environ=ENV, out=io.StringIO()), 2)
            self.assertEqual(target.read_text().strip(), "deadbeef" * 8)

    def test_cli_other_commands(self):
        with Mock(handler=wallet()) as srv:
            for argv, key in ((["balance"], "balance"), (["new-address", "--label", "x"], "address")):
                out = io.StringIO()
                self.assertEqual(m.main(["--url", srv.url, *argv], environ=ENV, out=out), 0)
                self.assertIn(key, json.loads(out.getvalue()))
            out = io.StringIO()
            self.assertEqual(m.main(["--url", srv.url, "incoming"], environ=ENV, out=out), 0)
            self.assertEqual(len(json.loads(out.getvalue())), 3)

    def test_static_source_properties(self):
        text = (Path(__file__).parent / "monero_rpc.py").read_text()
        code = re.sub(r'"""[\s\S]*?"""', "", text)
        self.assertNotRegex(code, r"\burlopen\b|\brequests\b|\bsubprocess\b|shell\s*=\s*True|os\.system|\bsocket\b|\blogging\b|\bprint\([^)]*(?:login|password)")
        self.assertNotRegex(code, r"https?://(?!127\.0\.0\.1|\[::1\])[a-z]")
        self.assertEqual(len(re.findall(r"self\._connection\(", code)), 1, "exactly one place opens a connection")
        # no wrapper method exists for any signing or key operation
        for fn in re.findall(r"def (\w+)", code):
            for bad in ("sign", "query_key", "mnemonic", "spend_key", "sweep", "relay", "submit"):
                self.assertFalse(bad in fn and fn != "prepare_unsigned", f"{fn} looks like a {bad} wrapper")
        self.assertNotRegex(code, r"call\(\s*[\"'](?:sign_transfer|query_key|get_mnemonic|submit_transfer|relay_tx)")


if __name__ == "__main__":
    unittest.main()
