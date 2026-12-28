//! Strict profile schema (mirrors `profiles/schema.py`). Metadata only: no cookies, keys, passwords or proxy credentials.
use regex::Regex;
use serde_json::Value;
use std::sync::OnceLock;

pub const FIELDS: [&str; 14] = [
    "schema_version",
    "id",
    "name",
    "icon",
    "accent_token",
    "mode",
    "backend",
    "network",
    "proxy_ref",
    "tz",
    "ubo_enabled",
    "wallet_enabled",
    "created_at",
    "last_launched_at",
];
const ICONS: [&str; 8] = [
    "shield", "lock", "globe", "layers", "terminal", "wallet", "eye-off", "flame",
];
const ACCENTS: [&str; 5] = ["slate", "green", "amber", "blue", "violet"];
pub const MODES: [&str; 2] = ["ephemeral", "persistent_opt_in"];
const BACKENDS: [&str; 4] = ["firefox-esr", "tor-arti", "chrome", "edge"];
const NETWORKS: [&str; 3] = ["tor-arti", "vpn", "custom-proxy"];

fn re(cell: &'static OnceLock<Regex>, pattern: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pattern).unwrap())
}
fn reserved(s: &str) -> bool {
    let l = s.to_lowercase();
    matches!(l.as_str(), "con" | "prn" | "aux" | "nul")
        || ((l.starts_with("com") || l.starts_with("lpt"))
            && l.len() == 4
            && l.as_bytes()[3].is_ascii_digit()
            && l.as_bytes()[3] != b'0')
}

fn need(cond: bool, msg: &str) -> Result<(), String> {
    if cond { Ok(()) } else { Err(msg.to_string()) }
}

/// A clean copy of `doc`, or the first rule it breaks (same order as Python).
pub fn validate(doc: &Value) -> Result<Value, String> {
    static ID: OnceLock<Regex> = OnceLock::new();
    static BAD: OnceLock<Regex> = OnceLock::new();
    static REF: OnceLock<Regex> = OnceLock::new();
    static TZ: OnceLock<Regex> = OnceLock::new();
    static ISO: OnceLock<Regex> = OnceLock::new();
    let p = doc.as_object().ok_or("profile must be an object")?;
    let unknown: Vec<&String> = p.keys().filter(|k| !FIELDS.contains(&k.as_str())).collect();
    need(
        unknown.is_empty(),
        &format!(
            "unknown profile keys {unknown:?} (metadata only: no cookies, keys or credentials)"
        ),
    )?;
    let missing: Vec<&str> = FIELDS
        .iter()
        .copied()
        .filter(|k| !p.contains_key(*k))
        .collect();
    need(
        missing.is_empty(),
        &format!("missing profile keys {missing:?}"),
    )?;
    need(
        p["schema_version"].as_u64() == Some(1),
        "unsupported schema_version",
    )?;
    let s = |k: &str| p[k].as_str();
    let id = s("id").unwrap_or("\u{0}");
    need(
        re(&ID, r"^[a-z0-9][a-z0-9-]{0,39}$").is_match(id) && !reserved(id) && !id.contains(".."),
        "id must be 1-40 chars of a-z 0-9 - and start with a letter or digit",
    )?;
    let name = s("name").unwrap_or("");
    need(
        !name.is_empty()
            && name.chars().count() <= 40
            && name == name.trim()
            && !re(&BAD, r#"[\x00-\x1f\x7f/\\:*?"<>|]"#).is_match(name)
            && !reserved(name)
            && !name.contains("..")
            && !name.starts_with('.'),
        "name must be 1-40 printable characters without / \\ : * ? \" < > | .. or control characters",
    )?;
    need(
        s("icon").is_some_and(|v| ICONS.contains(&v)),
        "icon must be one of the allowed icons",
    )?;
    need(
        s("accent_token").is_some_and(|v| ACCENTS.contains(&v)),
        "accent_token must be one of the allowed tokens",
    )?;
    need(
        s("mode").is_some_and(|v| MODES.contains(&v)),
        "mode must be ephemeral or persistent_opt_in",
    )?;
    need(
        s("backend").is_some_and(|v| BACKENDS.contains(&v)),
        "backend must be one of the allowed backends",
    )?;
    need(
        s("network").is_some_and(|v| NETWORKS.contains(&v)),
        "network must be one of the allowed networks",
    )?;
    let proxy_ref = &p["proxy_ref"];
    need(
        proxy_ref.is_null()
            || proxy_ref.as_str().is_some_and(|r| {
                re(
                    &REF,
                    r"^(env:[A-Z_][A-Z0-9_]{0,63}|keychain:[A-Za-z0-9._ -]{1,64})$",
                )
                .is_match(r)
            }),
        "proxy_ref must be null, env:NAME or keychain:LABEL (a URL, host:port or password is never stored)",
    )?;
    need(
        p["tz"].is_null()
            || p["tz"].as_str().is_some_and(|t| {
                re(&TZ, r"^[A-Za-z][A-Za-z0-9_+./-]{0,63}$").is_match(t) && !t.contains("..")
            }),
        "tz must be null or an IANA/POSIX zone string",
    )?;
    for key in ["ubo_enabled", "wallet_enabled"] {
        need(p[key].is_boolean(), &format!("{key} must be true or false"))?;
    }
    let iso = r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$";
    need(
        s("created_at").is_some_and(|t| re(&ISO, iso).is_match(t)),
        "created_at must be an ISO-8601 UTC time",
    )?;
    need(
        p["last_launched_at"].is_null()
            || p["last_launched_at"]
                .as_str()
                .is_some_and(|t| re(&ISO, iso).is_match(t)),
        "last_launched_at must be null or an ISO-8601 UTC time",
    )?;
    let (network, backend) = (s("network").unwrap(), s("backend").unwrap());
    let flag = |k: &str| p[k].as_bool().unwrap();
    if network == "tor-arti" {
        need(
            backend == "tor-arti",
            "network tor-arti needs backend tor-arti",
        )?;
        need(
            p["tz"].is_null(),
            "tor-arti stays UTC (Atlantic/Reykjavik): tz must be null",
        )?;
        need(
            !flag("ubo_enabled"),
            "tor-arti: uBO is off (every Tor session must look identical)",
        )?;
    } else {
        need(
            backend != "tor-arti",
            "backend tor-arti needs network tor-arti",
        )?;
    }
    if network == "vpn" {
        need(
            proxy_ref.is_null() && p["tz"].is_null(),
            "vpn: no proxy_ref and no tz",
        )?;
    }
    if network == "custom-proxy" {
        need(!proxy_ref.is_null(), "custom-proxy needs a proxy_ref")?;
    }
    if flag("wallet_enabled") {
        need(
            backend == "firefox-esr" && !flag("ubo_enabled"),
            "wallet profiles: firefox-esr only and uBO off (minimal surface)",
        )?;
    }
    Ok(doc.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn base() -> Value {
        json!({"schema_version": 1, "id": "disposable-browsing", "name": "Disposable", "icon": "flame", "accent_token": "amber", "mode": "ephemeral",
               "backend": "firefox-esr", "network": "custom-proxy", "proxy_ref": "env:FOXEDGE_PROXY_URI", "tz": null, "ubo_enabled": true,
               "wallet_enabled": false, "created_at": "2026-12-01T00:00:00Z", "last_launched_at": null})
    }
    #[test]
    fn accepts_and_rejects() {
        assert!(validate(&base()).is_ok());
        for (k, v) in [
            ("id", json!("../x")),
            ("id", json!("con")),
            ("name", json!("a/b")),
            ("proxy_ref", json!("socks5://u:p@h:1")),
            ("ubo_enabled", json!(1)),
            ("schema_version", json!(true)),
            ("tz", json!("../x")),
            ("tz", json!("-h")),
            ("tz", json!("--proxy-uri")),
            ("tz", json!("+5")),
            ("mode", json!("always")),
        ] {
            let mut d = base();
            d[k] = v;
            assert!(validate(&d).is_err(), "{k}");
        }
        let mut extra = base();
        extra["password"] = json!("x");
        assert!(validate(&extra).is_err());
    }
}
