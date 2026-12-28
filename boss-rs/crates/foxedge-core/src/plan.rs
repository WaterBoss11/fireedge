//! Launch plans (mirrors `backends/plan.py` + `capabilities.py`): the exact launcher arguments for a profile. Nothing starts here.
//! A proxy login is never placed in argv: it travels in the environment (`FOXEDGE_PROXY_URI`).
use serde_json::Value;
use std::collections::BTreeMap;

pub struct Caps {
    pub name: &'static str,
    pub badge: &'static str,
    pub rfp: bool,
    pub wallet_xpi: bool,
    pub strict_dns: bool,
}

pub fn capabilities(name: &str) -> Result<Caps, String> {
    Ok(match name {
        "firefox-esr" => Caps {
            name: "firefox-esr",
            badge: "production",
            rfp: false,
            wallet_xpi: true,
            strict_dns: true,
        },
        "tor-arti" => Caps {
            name: "tor-arti",
            badge: "production",
            rfp: true,
            wallet_xpi: false,
            strict_dns: true,
        },
        "chrome" => Caps {
            name: "chrome",
            badge: "experimental",
            rfp: false,
            wallet_xpi: false,
            strict_dns: false,
        },
        "edge" => Caps {
            name: "edge",
            badge: "experimental",
            rfp: false,
            wallet_xpi: false,
            strict_dns: false,
        },
        other => return Err(format!("unknown backend {other:?}")),
    })
}

fn truthy_str(v: &Value) -> bool {
    v.as_str().is_some_and(|s| !s.is_empty())
}

/// Every unsupported request at once, never a silent fallback.
pub fn check_profile(profile: &Value) -> Result<Caps, String> {
    let caps = capabilities(profile["backend"].as_str().unwrap_or(""))?;
    let network = profile["network"].as_str().unwrap_or("");
    let mut problems = Vec::new();
    if profile["ubo_enabled"].as_bool() == Some(true) && caps.name == "tor-arti" {
        problems.push("tor-arti refuses uBO (Tor sessions must be identical)".to_string());
    }
    if network == "tor-arti" && !caps.rfp {
        problems.push(format!(
            "{} has no resistFingerprinting / Atlantic/Reykjavik lock",
            caps.name
        ));
    }
    if profile["wallet_enabled"].as_bool() == Some(true) && !caps.wallet_xpi {
        problems.push(format!(
            "{} cannot load the FoxEdge wallet extension",
            caps.name
        ));
    }
    if network == "tor-arti" && caps.name != "tor-arti" {
        problems.push("Tor/Arti networking only exists on the tor-arti backend".into());
    }
    if truthy_str(&profile["tz"]) && caps.name == "tor-arti" {
        problems.push("tor-arti stays UTC: no --tz".into());
    }
    if problems.is_empty() {
        Ok(caps)
    } else {
        Err(format!(
            "profile {} on backend {:?}: {}",
            profile["id"],
            caps.name,
            problems.join("; ")
        ))
    }
}

pub struct Plan {
    pub argv: Vec<String>,
    pub env_names: Vec<String>,
    pub notes: Vec<String>,
}

pub fn plan(
    profile: &Value,
    environ: &BTreeMap<String, String>,
    profile_dir: Option<&str>,
) -> Result<Plan, String> {
    let backend = profile["backend"].as_str().unwrap_or("");
    if backend == "chrome" || backend == "edge" {
        return Err(format!(
            "{backend} is experimental and policy-only: use the chromium-policy command (--experimental-backends); it cannot be launched"
        ));
    }
    let caps = check_profile(profile)?;
    let network = profile["network"].as_str().unwrap_or("");
    let mut argv: Vec<String> = vec![
        "--network".into(),
        match network {
            "tor-arti" => "arti",
            "custom-proxy" => "proxy",
            _ => "vpn",
        }
        .into(),
    ];
    let mut env_names = Vec::new();
    let mut notes = vec![format!("{} ({})", caps.name, caps.badge)];
    let tz = profile["tz"].as_str().filter(|t| !t.is_empty());
    if network == "custom-proxy" {
        let r = profile["proxy_ref"].as_str().unwrap_or("");
        let Some(name) = r.strip_prefix("env:") else {
            return Err(format!(
                "{r}: OS keychain lookup is not implemented in this build; use env:NAME"
            ));
        };
        if environ.get(name).is_none_or(String::is_empty) {
            return Err(format!(
                "environment variable {name} is not set (proxy_ref {r})"
            ));
        }
        env_names.push("FOXEDGE_PROXY_URI".to_string());
        if let Some(t) = tz {
            argv.extend(["--tz".into(), t.into()]);
        }
    }
    if profile["ubo_enabled"].as_bool() == Some(true) {
        argv.push("--with-ubo".into());
        notes.push("uBO needs the pinned XPI staged in THIS install (scripts/fetch_pinned_ubo.py); the Wallet Vault install must not have it".into());
    } else {
        argv.push("--without-ubo".into());
    }
    if let Some(dir) = profile_dir {
        argv.extend(["--profile-dir".into(), dir.into()]);
        if profile["mode"] == "persistent_opt_in" {
            argv.push("--persist".into());
            notes.push(
                "persistent_opt_in: this profile's data stays on disk after a clean exit".into(),
            );
        }
    }
    if network == "custom-proxy" && tz.is_none() {
        notes.push("no time zone selected: the session clock is UTC (Atlantic/Reykjavik) until you pick one".into());
    }
    if profile["wallet_enabled"].as_bool() == Some(true) {
        notes.push("wallet: testnet only, broadcast disabled".into());
    }
    Ok(Plan {
        argv,
        env_names,
        notes,
    })
}
