/* [NEW DRAFT] Link share sanitizer. Zero dependencies, zero network, classic script (browser, Node, or vm).
 *
 * Deterministic and offline: removes known tracking / identity-linking query parameters and nothing else.
 * Works on the raw text of the link (no re-serialisation), so retained parameters, their order, their encoding, the path
 * and the fragment come out byte-for-byte as they went in. A link that has nothing to remove is returned unchanged.
 *
 *  - Global rules: utm_*, fbclid, gclid, msclkid, mc_eid, _hsenc, igsh, igshid, ref_src, ref_url ...
 *  - Host-scoped rules for names that are tracking on one site but functional on another (si, feature, s, t, ref, tag ...).
 *    e.g. `t=` is a timestamp on YouTube (kept) but a tracking token on X (removed); `si` is YouTube/Spotify only.
 *  - Redirect wrappers (google.com/url?q=, l.facebook.com/l.php?u= ...) are unwrapped to their real target, then cleaned.
 *  - Short links, email click-trackers and per-share path ids cannot be cleaned offline: the link is returned as-is with a
 *    warning, because the tracking id lives in the path or behind the redirect.
 *  - http(s) only. Credentials in the link (user:pass@) are removed. Anything else is rejected, never guessed.
 *
 * Not covered: tracking in `;`-separated params, in the fragment, or in path segments other than Amazon's /ref=...;
 * opaque ids on sites not listed; what the destination does after you open the link.
 *
 * RULES is data shared with gecko/link_cleaner.py; a test fails if the two copies differ.
 */
(function (root) {
  'use strict';
  const RULES = /*RULES-BEGIN*/{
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
}/*RULES-END*/;

  const MAX_LEN = 8192;
  const MAX_DEPTH = 3;
  const lc = (s) => s.toLowerCase();
  const decode = (s) => { try { return decodeURIComponent(s); } catch (e) { return s; } };
  const familyRe = (spec) => new RegExp('(^|\\.)' + spec.slice(0, -2).replace(/\./g, '\\.') + '\\.(?:(?:com?|org|net)\\.)?[a-z]{2,3}$');
  const hostIs = (host, spec) => spec.endsWith('.*') ? familyRe(spec).test(host) : host === spec || host.endsWith('.' + spec);
  const hostIn = (host, specs) => specs.some((s) => hostIs(host, s));

  function parse(text) {
    if (typeof text !== 'string') return { error: 'Not text' };
    const s = text.trim();
    if (!s) return { error: 'Empty input' };
    if (s.length > MAX_LEN) return { error: 'Link is longer than ' + MAX_LEN + ' characters' };
    if (/[\u0000-\u0020\u007f-\u009f\u2028\u2029\\]/.test(s)) return { error: 'Link contains spaces, control characters or a backslash' };
    const m = /^([A-Za-z][A-Za-z0-9+.-]*):(\/\/)?/.exec(s);
    if (!m) return { error: 'Not an http(s) link: no scheme (add https://)' };
    const scheme = lc(m[1]);
    if (scheme !== 'http' && scheme !== 'https') return { error: 'Not an http(s) link: ' + scheme + ': links are not handled' };
    if (!m[2]) return { error: 'Not a valid http(s) link: missing //' };
    const rest = s.slice(m[0].length);
    const am = /^([^/?#]*)([^?#]*)(\?[^#]*)?(#[\s\S]*)?$/.exec(rest);
    const authority = am[1];
    const at = authority.lastIndexOf('@');
    const userinfo = at >= 0 ? authority.slice(0, at) : '';
    const hostport = at >= 0 ? authority.slice(at + 1) : authority;
    let host = hostport, port = '';
    const pm = /^(.*):([^:\]]*)$/.exec(hostport);
    if (pm && !/^\[[^\]]*$/.test(pm[1])) { host = pm[1]; port = pm[2]; }
    if (!host) return { error: 'Not a valid http(s) link: no host' };
    if (port && !(/^[0-9]{1,5}$/.test(port) && Number(port) <= 65535)) return { error: 'Not a valid http(s) link: bad port' };
    let hostKey;
    if (host[0] === '[') {
      if (!/^\[[0-9A-Fa-f:.]+\]$/.test(host)) return { error: 'Not a valid http(s) link: bad IPv6 host' };
      hostKey = lc(host);
    } else {
      const h = host.endsWith('.') ? host.slice(0, -1) : host;
      if (!h || !/^[A-Za-z0-9._~\u0080-\uffff-]+$/.test(h) || /(^|\.)\.|^\./.test(h) || h.includes('..')) return { error: 'Not a valid http(s) link: bad host' };
      hostKey = lc(h);
    }
    return { scheme, userinfo, host: hostKey, port, authority: hostport, path: am[2], query: am[3] ? am[3].slice(1) : null, fragment: am[4] || '' };
  }

  function removalRule(name, host) {
    const n = lc(decode(name));
    if (RULES.global.exact.includes(n)) return 'global';
    if (RULES.global.prefix.some((p) => n.startsWith(p))) return 'global-prefix';
    for (const g of RULES.hosts) {
      if (!hostIn(host, g.hosts)) continue;
      if (g.exact && g.exact.includes(n)) return g.id;
      if (g.prefix && g.prefix.some((p) => n.startsWith(p))) return g.id;
    }
    return null;
  }

  function wrapperTarget(p) {
    if (p.query === null) return null;
    for (const w of RULES.wrappers) {
      if (!hostIn(p.host, w.hosts) || !w.paths.includes(p.path || '/')) continue;
      for (const part of p.query.split('&')) {
        const i = part.indexOf('=');
        const name = lc(decode(i < 0 ? part : part.slice(0, i)));
        if (i >= 0 && w.params.includes(name)) return { via: p.host + (p.path || '/'), value: decode(part.slice(i + 1)) };
      }
    }
    return null;
  }

  function warnings(p, credentials) {
    const out = [];
    if (credentials) out.push({ code: 'credentials', message: 'The link contained a username/password; it was removed.' });
    if (hostIn(p.host, RULES.shorteners))
      out.push({ code: 'shortener', message: p.host + ' is a short/redirect link: the tracking id is in the path and cannot be removed offline. Opening it tells the service who clicked. Prefer the full link from the original page.' });
    if (hostIn(p.host, RULES.clickTrackers))
      out.push({ code: 'click-tracker', message: p.host + ' is an email click-tracker: the recipient id is inside the link and cannot be removed offline. Do not share or open it from a profile you want unlinkable.' });
    for (const sp of RULES.sharePaths)
      if (hostIn(p.host, sp.hosts) && new RegExp(sp.pattern).test(p.path))
        out.push({ code: 'share-id-path', message: p.host + p.path + ' is a per-share link: the id in the path identifies who shared it and cannot be removed offline.' });
    return out;
  }

  function cleanOne(text, depth) {
    const p = parse(text);
    if (p.error) return { ok: false, input: text, error: p.error };
    const target = wrapperTarget(p);
    if (target) {
      if (depth >= MAX_DEPTH) return { ok: false, input: text, error: 'Too many nested redirect wrappers' };
      const inner = cleanOne(target.value, depth + 1);
      if (inner.ok) {
        return Object.assign({}, inner, { input: text, changed: true, unwrapped: [{ via: target.via, to: target.value }].concat(inner.unwrapped || []) });
      }
    }
    const removed = [], pathRemoved = [];
    let path = p.path;
    const amazon = RULES.hosts.filter((g) => g.pathSegments && hostIn(p.host, g.hosts));
    if (amazon.length && path) {
      const res = amazon.map((g) => g.pathSegments.map((r) => new RegExp(r)));
      const segs = path.split('/');
      const keep = [];
      segs.forEach((seg, i) => { if (i > 0 && res.some((rs) => rs.some((re) => re.test(seg)))) pathRemoved.push(seg); else keep.push(seg); });
      if (pathRemoved.length) path = keep.join('/') || '/';
    }
    const kept = [];
    if (p.query !== null) {
      for (const part of p.query.split('&')) {
        if (part === '') continue;
        const i = part.indexOf('=');
        const name = i < 0 ? part : part.slice(0, i);
        const rule = removalRule(name, p.host);
        if (rule) removed.push({ name: decode(name), value: i < 0 ? '' : decode(part.slice(i + 1)), rule });
        else kept.push(part);
      }
    }
    const credentials = p.userinfo !== '';
    const changed = removed.length > 0 || pathRemoved.length > 0 || credentials;
    const out = {
      ok: true, input: text, changed, removed, pathRemoved,
      kept: kept.map((k) => decode(k.split('=')[0])),
      warnings: warnings(p, credentials), unwrapped: [],
    };
    if (target && !out.warnings.some((w) => w.code === 'wrapper-target-invalid'))
      out.warnings.push({ code: 'wrapper-target-invalid', message: 'The redirect wrapper pointed at something that is not an http(s) link; it was not unwrapped.' });
    if (!changed) { out.output = text.trim(); return out; }
    const scheme = text.trim().slice(0, p.scheme.length);
    const query = p.query === null ? '' : (kept.length ? '?' + kept.join('&') : '');
    out.output = scheme + '://' + p.authority + path + query + p.fragment;
    return out;
  }

  /** @returns {{ok:boolean,input:string,output?:string,changed?:boolean,removed?:Array,pathRemoved?:string[],kept?:string[],warnings?:Array,unwrapped?:Array,error?:string}} */
  function clean(text) { return cleanOne(text, 0); }
  const api = { clean, RULES };
  root.LinkCleaner = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
