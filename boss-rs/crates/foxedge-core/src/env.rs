//! Environment sanitiser for the browser process (mirrors `opsec_launcher.firefox_environment`).
use std::collections::BTreeMap;

/// Dropped by exact (upper-cased) name. The `*_PROXY` variables go too: Firefox's proxy comes from pinned prefs, never from the parent.
pub const STRIP_EXACT: [&str; 14] = [
    "TZ",
    "SSLKEYLOGFILE",
    "LD_PRELOAD",
    "DYLD_INSERT_LIBRARIES",
    "FOXEDGE_PROXY_URI",
    "MOZ_LOG",
    "MOZ_LOG_FILE",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "FTP_PROXY",
    "SOCKS_PROXY",
    "SOCKS5_PROXY",
];
pub const STRIP_PREFIXES: [&str; 3] = ["XRE_", "NSPR_LOG", "FOXEDGE_"];

/// Case-insensitive on purpose: Windows variable names are, and `ssLkeylogfile` must not slip through.
pub fn sanitize<I: IntoIterator<Item = (String, String)>>(vars: I) -> BTreeMap<String, String> {
    vars.into_iter()
        .filter(|(k, _)| {
            let up = k.to_uppercase();
            !STRIP_EXACT.contains(&up.as_str()) && !STRIP_PREFIXES.iter().any(|p| up.starts_with(p))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }
    #[test]
    fn strips_secrets_case_insensitively_and_keeps_the_rest() {
        let out = sanitize(kv(&[
            ("SSLKEYLOGFILE", "x"),
            ("sslkeylogfile", "x"),
            ("TZ", "UTC"),
            ("http_proxy", "h"),
            ("HTTPS_PROXY", "h"),
            ("XRE_PROFILE_PATH", "p"),
            ("nspr_log_modules", "all"),
            ("FOXEDGE_X", "1"),
            ("PATH", "/bin"),
            ("HOME", "/h"),
        ]));
        assert_eq!(
            out.keys().cloned().collect::<Vec<_>>(),
            vec!["HOME", "PATH"]
        );
    }
}
