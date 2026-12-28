//! Tables exported from the Python implementation by `scripts/gen_boss_rs_data.py` (the parity harness checks they are fresh).
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

const RAW: &str = include_str!("../data/guard_data.json");

fn doc() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| serde_json::from_str(RAW).expect("guard_data.json is valid JSON"))
}

fn strings(key: &str) -> Vec<&'static str> {
    doc()[key]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

pub fn leak_prefs() -> Vec<&'static str> {
    strings("leak_prefs")
}
pub fn endpoint_prefs() -> Vec<&'static str> {
    strings("endpoint_prefs")
}
pub fn windows_supported() -> Vec<&'static str> {
    strings("windows_supported")
}
pub fn stock_filter_lists() -> Vec<&'static str> {
    strings("stock_filter_lists")
}
pub fn tz_posix() -> BTreeMap<&'static str, &'static str> {
    doc()["tz_posix"]
        .as_object()
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.as_str(), s)))
                .collect()
        })
        .unwrap_or_default()
}
pub fn mv2_note(backend: &str) -> Option<&'static str> {
    doc()["mv2_notes"][backend].as_str()
}
pub fn ubo_lite(backend: &str) -> Option<&'static str> {
    doc()["ubo_lite"][backend].as_str()
}
pub fn update_url(backend: &str) -> Option<&'static str> {
    doc()["update_url"][backend].as_str()
}
