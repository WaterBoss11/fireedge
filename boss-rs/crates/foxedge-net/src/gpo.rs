//! Read-only Windows Group Policy check: Firefox merges `HKLM`/`HKCU` `SOFTWARE\\Policies\\Mozilla\\Firefox` over `distribution\\policies.json`.
//! The registry access is injected so the logic is testable anywhere; the real reader is `windows::registry_key_exists`.
pub const KEY: &str = r"SOFTWARE\Policies\Mozilla\Firefox";
pub const HIVES: [&str; 2] = ["HKLM", "HKCU"];

pub fn message(hive: &str) -> String {
    format!(
        "Windows Group Policy key {hive}\\{KEY} exists. Group Policy overrides distribution\\policies.json, so Firefox may behave differently from what \
FoxEdge's policy file says (extensions, proxy, telemetry or update settings can be changed by that key). Review it with gpedit.msc / regedit, or about:policies in this Firefox."
    )
}

/// One warning per hive whose key exists. Empty when `windows` is false.
pub fn findings(windows: bool, exists: &dyn Fn(&str, &str) -> bool) -> Vec<String> {
    if !windows {
        return Vec::new();
    }
    HIVES
        .iter()
        .filter(|hive| exists(hive, KEY))
        .map(|hive| message(hive))
        .collect()
}

/// The real check on this machine (empty off Windows).
pub fn check() -> Vec<String> {
    #[cfg(windows)]
    {
        findings(true, &crate::windows::registry_key_exists)
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_machine_is_silent() {
        assert!(findings(true, &|_, _| false).is_empty());
    }

    #[test]
    fn either_hive_warns_and_names_it() {
        assert_eq!(findings(true, &|_, _| true).len(), 2);
        let one = findings(true, &|hive, _| hive == "HKCU");
        assert_eq!(one.len(), 1);
        assert!(one[0].contains("HKCU") && one[0].contains("overrides distribution"));
        assert!(one[0].contains(r"SOFTWARE\Policies\Mozilla\Firefox"));
    }

    #[test]
    fn nothing_to_check_off_windows() {
        assert!(findings(false, &|_, _| true).is_empty());
    }
}
