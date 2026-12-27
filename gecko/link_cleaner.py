#!/usr/bin/env python3
"""[NEW DRAFT] Link share sanitizer. Standard library only, no network. Python twin of tools/link_cleaner.js.

Deterministic and offline: removes known tracking / identity-linking query parameters and nothing else. Works on the raw
text of the link (no re-serialisation): retained parameters, their order, encoding, the path and the fragment come out
byte-for-byte as they went in, and a link with nothing to remove is returned unchanged.

  * global rules: utm_*, fbclid, gclid, msclkid, mc_eid, _hsenc, igsh, igshid, ref_src, ref_url ...
  * host-scoped rules for names that are tracking on one site but functional on another (si, feature, s, t, ref, tag ...):
    `t=` is a timestamp on YouTube (kept) but a tracking token on X (removed).
  * redirect wrappers (google.com/url?q=, l.facebook.com/l.php?u= ...) are unwrapped to the real target, then cleaned.
  * short links, email click-trackers and per-share path ids cannot be cleaned offline: returned as-is with a warning.
  * http(s) only; credentials (user:pass@) are removed; anything else is rejected, never guessed.

Not covered: `;`-separated params, tracking in the fragment, path ids other than Amazon's /ref=..., sites not listed,
and what the destination does after you open the link.

  python3 gecko/link_cleaner.py 'https://youtu.be/abc?si=X&t=9'      # prints the cleaned link; warnings go to stderr
  printf '%s\n' URL1 URL2 | python3 gecko/link_cleaner.py            # one link per line from stdin
  python3 gecko/link_cleaner.py --json URL                           # full report
Exit: 0 ok, 1 warnings with --fail-on-warn, 2 any link rejected.

RULES is data shared with tools/link_cleaner.js; a test fails if the two copies differ.
"""
import argparse
import json
import re
import sys
from urllib.parse import unquote

# RULES-BEGIN
RULES_JSON = r'''{
 "global": {
  "exact": [
   "fbclid",
   "gclid",
   "gclsrc",
   "dclid",
   "gbraid",
   "wbraid",
   "msclkid",
   "yclid",
   "ysclid",
   "twclid",
   "ttclid",
   "li_fat_id",
   "epik",
   "irclickid",
   "cjevent",
   "ef_id",
   "s_kwcid",
   "sscid",
   "mkt_tok",
   "_hsenc",
   "_hsmi",
   "__hssc",
   "__hstc",
   "__hsfp",
   "hsctatracking",
   "mc_eid",
   "mc_cid",
   "igsh",
   "igshid",
   "ref_src",
   "ref_url",
   "_ga",
   "_gl",
   "_gac",
   "vero_id",
   "vero_conv",
   "oly_enc_id",
   "oly_anon_id",
   "rb_clickid",
   "s_cid",
   "wickedid",
   "_openstat",
   "srsltid",
   "ml_subscriber",
   "ml_subscriber_hash",
   "ck_subscriber_id",
   "fb_action_ids",
   "fb_action_types",
   "fb_ref",
   "fb_source",
   "_branch_match_id",
   "_branch_referrer",
   "trk_contact",
   "trk_msg",
   "trk_module",
   "trk_sid"
  ],
  "prefix": [
   "utm_",
   "pk_",
   "mtm_",
   "matomo_",
   "piwik_",
   "hsa_",
   "stm_"
  ]
 },
 "hosts": [
  {
   "id": "youtube",
   "hosts": [
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com"
   ],
   "exact": [
    "si",
    "feature",
    "pp",
    "embeds_referring_euri",
    "source_ve_path"
   ]
  },
  {
   "id": "spotify",
   "hosts": [
    "spotify.com"
   ],
   "exact": [
    "si",
    "nd",
    "dlsi"
   ]
  },
  {
   "id": "twitter",
   "hosts": [
    "x.com",
    "twitter.com"
   ],
   "exact": [
    "s",
    "t",
    "cxt",
    "src"
   ]
  },
  {
   "id": "amazon",
   "hosts": [
    "amazon.*"
   ],
   "exact": [
    "tag",
    "ref",
    "ref_",
    "linkcode",
    "linkid",
    "ascsubtag",
    "qid",
    "sr",
    "sprefix",
    "crid",
    "dib",
    "dib_tag",
    "content-id",
    "dchild",
    "_encoding",
    "pldnsite",
    "hvadid",
    "hvpos",
    "hvnetw",
    "hvrand",
    "hvpone",
    "hvptwo",
    "hvqmt",
    "hvdev",
    "hvdvcmdl",
    "hvlocint",
    "hvlocphy",
    "hvtargid",
    "hydadcr",
    "camp",
    "creative",
    "creativeasin"
   ],
   "prefix": [
    "pf_rd_",
    "pd_rd_",
    "cv_ct_"
   ],
   "pathSegments": [
    "^ref=.*$"
   ]
  },
  {
   "id": "facebook",
   "hosts": [
    "facebook.com",
    "fb.com",
    "messenger.com"
   ],
   "exact": [
    "mibextid",
    "__tn__",
    "ref",
    "refsrc",
    "_rdr",
    "sfnsn",
    "fref",
    "hc_ref",
    "comment_tracking",
    "notif_id",
    "notif_t",
    "ref_component"
   ],
   "prefix": [
    "__cft__"
   ]
  },
  {
   "id": "linkedin",
   "hosts": [
    "linkedin.com"
   ],
   "exact": [
    "trk",
    "trkemail",
    "trackingid",
    "lipi",
    "midtoken",
    "midsig",
    "eid",
    "otptoken",
    "refid",
    "originalsubdomain",
    "trkinfo",
    "rcm"
   ]
  },
  {
   "id": "reddit",
   "hosts": [
    "reddit.com"
   ],
   "exact": [
    "share_id",
    "ref",
    "ref_source",
    "rdt_cid"
   ]
  },
  {
   "id": "tiktok",
   "hosts": [
    "tiktok.com"
   ],
   "exact": [
    "_t",
    "_r",
    "_d",
    "is_from_webapp",
    "is_copy_url",
    "sender_device",
    "sender_web_id",
    "share_app_id",
    "share_app_name",
    "share_link_id",
    "share_item_id",
    "source",
    "u_code",
    "user_id",
    "tt_from",
    "refer",
    "web_id",
    "social_sharing",
    "checksum",
    "timestamp",
    "sec_user_id",
    "enter_from",
    "enter_method"
   ]
  },
  {
   "id": "google",
   "hosts": [
    "google.*"
   ],
   "exact": [
    "ved",
    "ei",
    "sca_esv",
    "sxsrf",
    "uact",
    "gs_lcrp",
    "gs_lp",
    "gs_l",
    "oq",
    "aqs",
    "sourceid",
    "sclient"
   ]
  },
  {
   "id": "bing",
   "hosts": [
    "bing.com"
   ],
   "exact": [
    "form",
    "qs",
    "sp",
    "pq",
    "sc",
    "sk",
    "cvid",
    "ghsh",
    "ghacc"
   ]
  },
  {
   "id": "medium",
   "hosts": [
    "medium.com"
   ],
   "exact": [
    "source"
   ]
  },
  {
   "id": "substack",
   "hosts": [
    "substack.com"
   ],
   "exact": [
    "r",
    "triedredirect"
   ]
  }
 ],
 "shorteners": [
  "t.co",
  "bit.ly",
  "j.mp",
  "bit.do",
  "tinyurl.com",
  "tiny.cc",
  "vm.tiktok.com",
  "vt.tiktok.com",
  "lnkd.in",
  "goo.gl",
  "ow.ly",
  "buff.ly",
  "is.gd",
  "t.ly",
  "rebrand.ly",
  "cutt.ly",
  "shorturl.at",
  "rb.gy",
  "fb.me",
  "fb.watch",
  "amzn.to",
  "amzn.eu",
  "a.co",
  "spoti.fi",
  "spotify.link",
  "pin.it",
  "dlvr.it",
  "ift.tt",
  "trib.al",
  "adf.ly",
  "shorte.st",
  "bl.ink",
  "wp.me"
 ],
 "clickTrackers": [
  "list-manage.com",
  "sendgrid.net",
  "mandrillapp.com",
  "hubspotlinks.com",
  "mailchi.mp",
  "awstrack.me",
  "rs6.net",
  "exct.net"
 ],
 "sharePaths": [
  {
   "hosts": [
    "reddit.com"
   ],
   "pattern": "^/r/[^/]+/s/[A-Za-z0-9]+/?$"
  },
  {
   "hosts": [
    "tiktok.com"
   ],
   "pattern": "^/t/[A-Za-z0-9]+/?$"
  },
  {
   "hosts": [
    "instagram.com",
    "facebook.com"
   ],
   "pattern": "^/share/(?:[a-z]+/)?[A-Za-z0-9_-]+/?$"
  }
 ],
 "wrappers": [
  {
   "hosts": [
    "google.*"
   ],
   "paths": [
    "/url"
   ],
   "params": [
    "q",
    "url"
   ]
  },
  {
   "hosts": [
    "l.facebook.com",
    "lm.facebook.com",
    "l.messenger.com",
    "l.instagram.com"
   ],
   "paths": [
    "/l.php",
    "/"
   ],
   "params": [
    "u"
   ]
  },
  {
   "hosts": [
    "youtube.com"
   ],
   "paths": [
    "/redirect"
   ],
   "params": [
    "q"
   ]
  },
  {
   "hosts": [
    "steamcommunity.com"
   ],
   "paths": [
    "/linkfilter/",
    "/linkfilter"
   ],
   "params": [
    "u",
    "url"
   ]
  },
  {
   "hosts": [
    "slack-redir.net"
   ],
   "paths": [
    "/link"
   ],
   "params": [
    "url"
   ]
  },
  {
   "hosts": [
    "linkedin.com"
   ],
   "paths": [
    "/safety/go/",
    "/safety/go"
   ],
   "params": [
    "url"
   ]
  }
 ]
}'''
# RULES-END
RULES = json.loads(RULES_JSON)

MAX_LEN = 8192
MAX_DEPTH = 3
_WS = "\t\n\x0b\x0c\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
_BAD_CHARS = re.compile("[\u0000-\u0020\u007f-\u009f\u2028\u2029\\\\]")
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):(//)?")
_PARTS = re.compile(r"^([^/?#]*)([^?#]*)(\?[^#]*)?(#[\s\S]*)?$")
_HOSTPORT = re.compile(r"^(.*):([^:\]]*)$", re.S)
_HOSTCHARS = re.compile("^[A-Za-z0-9._~\u0080-\U0010ffff-]+$")
_BAD_PCT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_family_cache = {}


def _decode(s):
    if _BAD_PCT.search(s):
        return s
    try:
        return unquote(s, errors="strict")
    except UnicodeDecodeError:
        return s


def _host_is(host, spec):
    if spec.endswith(".*"):
        rx = _family_cache.get(spec)
        if rx is None:
            rx = _family_cache[spec] = re.compile(r"(^|\.)" + re.escape(spec[:-2]) + r"\.(?:(?:com?|org|net)\.)?[a-z]{2,3}$")
        return bool(rx.search(host))
    return host == spec or host.endswith("." + spec)


def _host_in(host, specs):
    return any(_host_is(host, s) for s in specs)


def _parse(text):
    if not isinstance(text, str):
        return {"error": "Not text"}
    s = text.strip(_WS)
    if not s:
        return {"error": "Empty input"}
    if len(s) > MAX_LEN:
        return {"error": "Link is longer than %d characters" % MAX_LEN}
    if _BAD_CHARS.search(s):
        return {"error": "Link contains spaces, control characters or a backslash"}
    m = _SCHEME.match(s)
    if not m:
        return {"error": "Not an http(s) link: no scheme (add https://)"}
    scheme = m.group(1).lower()
    if scheme not in ("http", "https"):
        return {"error": "Not an http(s) link: %s: links are not handled" % scheme}
    if not m.group(2):
        return {"error": "Not a valid http(s) link: missing //"}
    rest = s[m.end():]
    am = _PARTS.match(rest)
    authority = am.group(1)
    at = authority.rfind("@")
    userinfo = authority[:at] if at >= 0 else ""
    hostport = authority[at + 1:] if at >= 0 else authority
    host, port = hostport, ""
    pm = _HOSTPORT.match(hostport)
    if pm and not re.match(r"^\[[^\]]*$", pm.group(1)):
        host, port = pm.group(1), pm.group(2)
    if not host:
        return {"error": "Not a valid http(s) link: no host"}
    if port and not (re.match(r"^[0-9]{1,5}$", port) and int(port) <= 65535):
        return {"error": "Not a valid http(s) link: bad port"}
    if host[0] == "[":
        if not re.match(r"^\[[0-9A-Fa-f:.]+\]$", host):
            return {"error": "Not a valid http(s) link: bad IPv6 host"}
        host_key = host.lower()
    else:
        h = host[:-1] if host.endswith(".") else host
        if not h or not _HOSTCHARS.match(h) or h.startswith(".") or ".." in h:
            return {"error": "Not a valid http(s) link: bad host"}
        host_key = h.lower()
    return {"scheme": scheme, "userinfo": userinfo, "host": host_key, "port": port, "authority": hostport,
            "path": am.group(2), "query": am.group(3)[1:] if am.group(3) else None, "fragment": am.group(4) or ""}


def _removal_rule(name, host):
    n = _decode(name).lower()
    if n in RULES["global"]["exact"]:
        return "global"
    if any(n.startswith(p) for p in RULES["global"]["prefix"]):
        return "global-prefix"
    for g in RULES["hosts"]:
        if not _host_in(host, g["hosts"]):
            continue
        if n in g.get("exact", ()):
            return g["id"]
        if any(n.startswith(p) for p in g.get("prefix", ())):
            return g["id"]
    return None


def _wrapper_target(p):
    if p["query"] is None:
        return None
    for w in RULES["wrappers"]:
        if not _host_in(p["host"], w["hosts"]) or (p["path"] or "/") not in w["paths"]:
            continue
        for part in p["query"].split("&"):
            i = part.find("=")
            name = _decode(part if i < 0 else part[:i]).lower()
            if i >= 0 and name in w["params"]:
                return {"via": p["host"] + (p["path"] or "/"), "value": _decode(part[i + 1:])}
    return None


def _warnings(p, credentials):
    out = []
    host = p["host"]
    if credentials:
        out.append({"code": "credentials", "message": "The link contained a username/password; it was removed."})
    if _host_in(host, RULES["shorteners"]):
        out.append({"code": "shortener", "message": host + " is a short/redirect link: the tracking id is in the path and cannot be removed offline. Opening it tells the service who clicked. Prefer the full link from the original page."})
    if _host_in(host, RULES["clickTrackers"]):
        out.append({"code": "click-tracker", "message": host + " is an email click-tracker: the recipient id is inside the link and cannot be removed offline. Do not share or open it from a profile you want unlinkable."})
    for sp in RULES["sharePaths"]:
        if _host_in(host, sp["hosts"]) and re.search(sp["pattern"], p["path"]):
            out.append({"code": "share-id-path", "message": host + p["path"] + " is a per-share link: the id in the path identifies who shared it and cannot be removed offline."})
    return out


def _clean_one(text, depth):
    p = _parse(text)
    if "error" in p:
        return {"ok": False, "input": text, "error": p["error"]}
    target = _wrapper_target(p)
    if target:
        if depth >= MAX_DEPTH:
            return {"ok": False, "input": text, "error": "Too many nested redirect wrappers"}
        inner = _clean_one(target["value"], depth + 1)
        if inner["ok"]:
            res = dict(inner)
            res.update({"input": text, "changed": True,
                        "unwrapped": [{"via": target["via"], "to": target["value"]}] + list(inner.get("unwrapped", []))})
            return res
    removed, path_removed = [], []
    path = p["path"]
    amazon = [g for g in RULES["hosts"] if g.get("pathSegments") and _host_in(p["host"], g["hosts"])]
    if amazon and path:
        res_ = [[re.compile(r) for r in g["pathSegments"]] for g in amazon]
        keep = []
        for i, seg in enumerate(path.split("/")):
            if i > 0 and any(rx.search(seg) for rs in res_ for rx in rs):
                path_removed.append(seg)
            else:
                keep.append(seg)
        if path_removed:
            path = "/".join(keep) or "/"
    kept = []
    if p["query"] is not None:
        for part in p["query"].split("&"):
            if part == "":
                continue
            i = part.find("=")
            name = part if i < 0 else part[:i]
            rule = _removal_rule(name, p["host"])
            if rule:
                removed.append({"name": _decode(name), "value": "" if i < 0 else _decode(part[i + 1:]), "rule": rule})
            else:
                kept.append(part)
    credentials = p["userinfo"] != ""
    changed = bool(removed or path_removed or credentials)
    out = {"ok": True, "input": text, "changed": changed, "removed": removed, "pathRemoved": path_removed,
           "kept": [_decode(k.split("=")[0]) for k in kept], "warnings": _warnings(p, credentials), "unwrapped": []}
    if target:
        out["warnings"].append({"code": "wrapper-target-invalid", "message": "The redirect wrapper pointed at something that is not an http(s) link; it was not unwrapped."})
    if not changed:
        out["output"] = text.strip(_WS)
        return out
    scheme = text.strip(_WS)[:len(p["scheme"])]
    query = "" if p["query"] is None else ("?" + "&".join(kept) if kept else "")
    out["output"] = scheme + "://" + p["authority"] + path + query + p["fragment"]
    return out


def clean(text):
    """Returns a dict: ok, input, output, changed, removed, pathRemoved, kept, warnings, unwrapped; or ok=False and error."""
    return _clean_one(text, 0)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Offline link share sanitizer (strips tracking parameters).")
    ap.add_argument("urls", nargs="*", help="links to clean; with none (or -), read one link per line from stdin")
    ap.add_argument("--json", action="store_true", help="print the full report as JSON")
    ap.add_argument("--fail-on-warn", action="store_true", help="exit 1 if any link triggers a warning")
    args = ap.parse_args(argv)
    urls = args.urls
    if not urls or urls == ["-"]:
        urls = [ln for ln in sys.stdin.read().splitlines() if ln.strip()]
    results = [clean(u) for u in urls]
    if args.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            if r["ok"]:
                print(r["output"])
                for w in r["warnings"]:
                    print("warning: %s" % w["message"], file=sys.stderr)
            else:
                print("error: %s: %r" % (r["error"], r["input"][:80]), file=sys.stderr)
    if any(not r["ok"] for r in results):
        return 2
    if args.fail_on_warn and any(r["warnings"] for r in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
