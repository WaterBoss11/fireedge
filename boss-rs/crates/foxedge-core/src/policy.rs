//! `policies.json` guard: mirrors `opsec_launcher._policy_doc_findings` and `ubo_pin` exactly (accept/reject and finding count are parity-tested).
use crate::{data, pin::UBO_ID};
use serde_json::{Map, Value, json};

const NETWORK_POLICY_KEYS: [&str; 8] = [
    "Proxy",
    "DNSOverHTTPS",
    "Certificates",
    "WebsiteFilter",
    "SecurityDevices",
    "Authentication",
    "NetworkPrediction",
    "DisableSystemAddonUpdate",
];
const NETWORK_PREF_PREFIXES: [&str; 12] = [
    "network.proxy.",
    "network.trr.",
    "media.peerconnection.",
    "network.http.http3.",
    "network.dns.",
    "network.predictor.",
    "network.prefetch",
    "network.captive-portal",
    "network.connectivity-service",
    "network.security.",
    "security.",
    "general.config.",
];
const FOXEDGE_EXTENSION_IDS: [&str; 2] = [
    "fireedge-wallet-labs@fireedge.invalid",
    "tab-freezer@fireedge.invalid",
];
const BLOCKED_EXTENSION_IDS: [&str; 5] = [
    "sponsorBlocker@ajay.app",
    "sponsorBlockerBETA@ajay.app",
    "uBlock0@raymondhill.net",
    "fireedge-wallet-labs@fireedge.invalid",
    "foxedge-opsec-button@fireedge.invalid",
];

/// Python truthiness of a JSON value (`if doc.get(...)`).
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_none_or(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn preferences_findings(label: &str, prefs: &Value) -> Vec<String> {
    let parsed;
    let prefs = if let Value::String(text) = prefs {
        match serde_json::from_str::<Value>(text) {
            Ok(v) => {
                parsed = v;
                &parsed
            }
            Err(_) => {
                return vec![format!(
                    "{label}: Preferences policy is not valid JSON; cannot prove it leaves the network prefs alone"
                )];
            }
        }
    } else {
        prefs
    };
    let Some(map) = prefs.as_object() else {
        return vec![format!("{label}: Preferences policy is not an object")];
    };
    let (leak, endpoint) = (data::leak_prefs(), data::endpoint_prefs());
    map.keys()
        .filter(|n| leak.contains(&n.as_str()) || endpoint.contains(&n.as_str()) || NETWORK_PREF_PREFIXES.iter().any(|p| n.starts_with(p)))
        .map(|n| format!("{label}: policy sets pref {n}, which can override FoxEdge's proxy and leak settings"))
        .collect()
}

/// The exact `3rdparty` shape accepted for uBO: only `Extensions[UBO_ID]` with `userSettings == [["autoUpdate","false"]]` (STRING pair) and/or stock `filterLists`.
pub fn filter_list_findings(label: &str, third_party: &Value) -> Vec<String> {
    let only = |m: &Map<String, Value>, key: &str| m.len() == 1 && m.contains_key(key);
    let Some(top) = third_party.as_object().filter(|m| only(m, "Extensions")) else {
        return vec![format!("{label}: 3rdparty must contain only Extensions")];
    };
    let Some(exts) = top["Extensions"].as_object().filter(|m| only(m, UBO_ID)) else {
        return vec![format!(
            "{label}: 3rdparty.Extensions may only configure {UBO_ID}"
        )];
    };
    let Some(storage) = exts[UBO_ID]
        .as_object()
        .filter(|m| !m.is_empty() && m.keys().all(|k| k == "toOverwrite" || k == "userSettings"))
    else {
        return vec![format!(
            "{label}: uBO managed storage may only set userSettings autoUpdate=\"false\" and toOverwrite.filterLists"
        )];
    };
    let mut found = Vec::new();
    if let Some(us) = storage.get("userSettings")
        && *us != json!([["autoUpdate", "false"]])
    {
        found.push(format!(
            "{label}: userSettings must be exactly [[\"autoUpdate\",\"false\"]]"
        ));
    }
    if let Some(over) = storage.get("toOverwrite") {
        let Some(over) = over.as_object().filter(|m| only(m, "filterLists")) else {
            found.push(format!("{label}: toOverwrite may only set filterLists (no trustedSiteDirectives, scriptlets or custom filters)"));
            return found;
        };
        let lists = over["filterLists"]
            .as_array()
            .filter(|l| !l.is_empty() && l.iter().all(Value::is_string));
        let Some(lists) = lists else {
            found.push(format!(
                "{label}: filterLists must be a non-empty list of stock tokens"
            ));
            return found;
        };
        let stock = data::stock_filter_lists();
        let tokens: Vec<&str> = lists.iter().filter_map(Value::as_str).collect();
        let mut seen = std::collections::BTreeSet::new();
        if tokens.iter().any(|t| !stock.contains(t)) || !tokens.iter().all(|t| seen.insert(*t)) {
            found.push(format!("{label}: filterLists holds non-stock or repeated tokens; only stock tokens are accepted"));
        }
    }
    found
}

/// Exactly the two pinned uBO ExtensionSettings shapes (compared as JSON values: `true` is never `1`, `"false"` is never `false`).
pub fn ubo_entry_findings(label: &str, entry: &Value) -> Vec<String> {
    let staged = json!({"installation_mode": "allowed", "private_browsing": true});
    let forced = json!({"installation_mode": "force_installed", "updates_disabled": true, "private_browsing": true});
    if *entry == staged || *entry == forced {
        Vec::new()
    } else {
        vec![format!(
            "{label}: policy entry for {UBO_ID} must be exactly {staged} or {forced}"
        )]
    }
}

pub fn findings(label: &str, doc: &Value, allow_ubo: bool) -> Vec<String> {
    let Some(doc) = doc.as_object() else {
        return vec![format!("{label}: policy document is not an object")];
    };
    let mut found = Vec::new();
    for key in NETWORK_POLICY_KEYS {
        if doc.contains_key(key) {
            found.push(format!(
                "{label}: policy {key} can reroute or weaken network traffic"
            ));
        }
    }
    if let Some(p) = doc.get("Preferences") {
        found.extend(preferences_findings(label, p));
    }
    let empty = Map::new();
    let settings = match doc.get("ExtensionSettings") {
        None => &empty,
        Some(Value::Object(m)) => m,
        Some(_) => {
            found.push(format!("{label}: ExtensionSettings is not an object"));
            &empty
        }
    };
    let lock_default = json!({"installation_mode": "blocked"});
    let lock_allow = json!({"installation_mode": "allowed"});
    for (ext_id, entry) in settings {
        let wants = entry.as_object().is_some_and(|e| {
            e.get("install_url").is_some_and(truthy)
                || matches!(
                    e.get("installation_mode").and_then(Value::as_str),
                    Some("force_installed" | "normal_installed")
                )
        });
        if ext_id == "*" {
            if *entry != lock_default {
                found.push(format!(
                    "{label}: ExtensionSettings \"*\" must be exactly {lock_default}"
                ));
            }
            continue;
        }
        if FOXEDGE_EXTENSION_IDS.contains(&ext_id.as_str()) {
            if *entry != lock_allow {
                found.push(format!(
                    "{label}: policy entry for {ext_id} must be exactly {lock_allow}"
                ));
            }
            continue;
        }
        if ext_id == UBO_ID && allow_ubo {
            found.extend(ubo_entry_findings(label, entry));
            continue;
        }
        if wants || BLOCKED_EXTENSION_IDS.contains(&ext_id.as_str()) {
            found.push(format!(
                "{label}: policy installs or manages extension {ext_id}"
            ));
        }
    }
    if doc
        .get("Extensions")
        .and_then(Value::as_object)
        .and_then(|e| e.get("Install"))
        .is_some_and(truthy)
    {
        found.push(format!("{label}: legacy Extensions.Install policy"));
    }
    if doc.get("3rdparty").is_some_and(truthy) {
        if allow_ubo && settings.contains_key(UBO_ID) {
            found.extend(filter_list_findings(label, &doc["3rdparty"]));
        } else {
            found.push(format!(
                "{label}: 3rdparty managed storage is set for extensions"
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(doc: Value, ubo: bool) -> usize {
        findings("t", &doc, ubo).len()
    }
    #[test]
    fn lockdown_and_ubo_shapes() {
        let lock = json!({"ExtensionSettings": {"*": {"installation_mode": "blocked"}}});
        assert_eq!(n(lock, false), 0);
        let ubo = |e: Value| json!({"ExtensionSettings": {"*": {"installation_mode": "blocked"}, UBO_ID: e}});
        assert_eq!(
            n(
                ubo(json!({"installation_mode": "allowed", "private_browsing": true})),
                true
            ),
            0
        );
        assert_eq!(
            n(
                ubo(json!({"installation_mode": "allowed", "private_browsing": true})),
                false
            ),
            1,
            "without --with-ubo uBO is refused"
        );
        assert_eq!(
            n(
                ubo(json!({"installation_mode": "allowed", "private_browsing": 1})),
                true
            ),
            1,
            "1 is not true"
        );
        assert_eq!(
            n(ubo(json!({"installation_mode": "allowed"})), true),
            1,
            "private_browsing missing"
        );
    }
    #[test]
    fn third_party_autoupdate_must_be_the_string_pair() {
        let with = |us: Value| json!({"ExtensionSettings": {UBO_ID: {"installation_mode": "allowed", "private_browsing": true}}, "3rdparty": {"Extensions": {UBO_ID: {"userSettings": us}}}});
        assert_eq!(n(with(json!([["autoUpdate", "false"]])), true), 0);
        assert_eq!(
            n(with(json!([["autoUpdate", false]])), true),
            1,
            "boolean form does not work in uBO"
        );
        assert_eq!(n(with(json!({"autoUpdate": "false"})), true), 1);
        assert_eq!(
            n(with(json!([["autoUpdate", "false"], ["x", "y"]])), true),
            1
        );
    }
}
