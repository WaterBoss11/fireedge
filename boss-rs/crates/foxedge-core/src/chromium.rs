//! Chrome/Edge enterprise-policy generator (mirrors `backends/chromium.py`). EXPERIMENTAL: static JSON only. Nothing is installed or launched,
//! and the output has not been validated inside a running Chrome or Edge.
use crate::{data, plan};
use serde_json::{Map, Value, json};

pub struct Output {
    pub policy: Value,
    pub warnings: Vec<String>,
}

/// `scheme://host:port` with no credentials; a policy file is world-readable, not a secret store.
pub fn proxy_server(uri: &str) -> Result<String, String> {
    let err = || {
        "proxy must be scheme://host:port with no credentials (a policy file is not a secret store)"
            .to_string()
    };
    let (scheme, rest) = uri.split_once("://").ok_or_else(err)?;
    if !matches!(scheme, "socks5" | "socks5h" | "http" | "https") {
        return Err(err());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(err());
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped.split_once(']').ok_or_else(err)?;
        (h.to_string(), tail.strip_prefix(':').ok_or_else(err)?)
    } else {
        let (h, p) = authority.rsplit_once(':').ok_or_else(err)?;
        (h.to_string(), p)
    };
    let port: u16 = port.parse().map_err(|_| err())?;
    if host.is_empty() || port == 0 {
        return Err(err());
    }
    let host = host.to_lowercase();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(format!(
        "{}://{}:{}",
        if scheme.starts_with("socks5") {
            "socks5"
        } else {
            scheme
        },
        host,
        port
    ))
}

pub fn generate(
    profile: &Value,
    proxy_uri: Option<&str>,
    experimental: bool,
) -> Result<Output, String> {
    let backend = profile["backend"].as_str().unwrap_or("");
    let lite =
        data::ubo_lite(backend).ok_or_else(|| format!("{backend} is not a Chromium backend"))?;
    if !experimental {
        return Err(format!(
            "{backend} is experimental: pass --experimental-backends to generate its policy"
        ));
    }
    plan::check_profile(profile)?;
    if profile["tz"].as_str().is_some_and(|t| !t.is_empty()) {
        // Python's check_profile has no tz rule for chrome/edge either; kept identical.
    }
    let mut policy = Map::new();
    let vpn = profile["network"] == "vpn";
    if !vpn {
        let uri = proxy_uri
            .filter(|u| !u.is_empty())
            .ok_or("custom-proxy needs a proxy URL (scheme://host:port, no credentials)")?;
        policy.insert(
            "ProxySettings".into(),
            json!({"ProxyMode": "fixed_servers", "ProxyServer": proxy_server(uri)?}),
        );
    }
    for (k, v) in [
        ("DnsOverHttpsMode", json!("off")),
        ("BuiltInDnsClientEnabled", json!(false)),
        ("WebRtcIPHandling", json!("disable_non_proxied_udp")),
        ("SyncDisabled", json!(true)),
        ("PasswordManagerEnabled", json!(false)),
        ("AutofillAddressEnabled", json!(false)),
        ("AutofillCreditCardEnabled", json!(false)),
        ("MetricsReportingEnabled", json!(false)),
        ("SearchSuggestEnabled", json!(false)),
        ("BrowserSignin", json!(0)),
        ("IncognitoModeAvailability", json!(2)),
    ] {
        policy.insert(k.into(), v);
    }
    let mut warnings = vec![
        data::mv2_note(backend).unwrap_or_default().to_string(),
        "EXPERIMENTAL: policy JSON only. Nothing is installed or launched; there is no wipe guarantee and no leak preflight for this backend.".to_string(),
    ];
    if profile["ubo_enabled"] == true {
        let url = data::update_url(backend).unwrap_or_default();
        policy.insert(
            "ExtensionInstallForcelist".into(),
            json!([format!("{lite};{url}")]),
        );
        let host = url
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .unwrap_or("");
        warnings.push(format!("uBlock Origin Lite ({lite}) is installed from the vendor store: the browser contacts {host} to fetch and update it."));
    }
    if backend == "edge" {
        policy.insert("DiagnosticData".into(), json!(0));
        policy.insert("HubsSidebarEnabled".into(), json!(false));
        policy.insert("PersonalizationReportingEnabled".into(), json!(false));
    }
    if vpn {
        warnings.push("vpn: the browser sets no proxy; if the VPN drops, traffic leaves directly unless the VPN has a kill switch.".into());
    }
    Ok(Output {
        policy: Value::Object(policy),
        warnings,
    })
}

pub fn render(out: &Output) -> String {
    serde_json::to_string_pretty(&out.policy).unwrap_or_default() + "\n"
}
