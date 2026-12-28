//! `arti.toml` generator aligned with Arti 2.9.0 (TROVE-2026-078 is fixed in 2.9.0; older Arti is refused by the launcher's version gate).
//! Paths go in as TOML basic strings (JSON string syntax), so `C:\Users\RUNNER~1\...` never becomes an invalid or injected escape.

/// Escape like Python's `json.dumps(text)`: `"` and `\` escaped, non-ASCII as `\uXXXX` (surrogate pairs above U+FFFF). Control characters are refused.
pub fn toml_string(value: &str) -> Result<String, String> {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 32 || c as u32 == 127 => {
                return Err("a path with control characters cannot go into the arti config".into());
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{u:04x}"));
                }
            }
        }
    }
    out.push('"');
    Ok(out)
}

/// The whole file. `sep` is the platform path separator (`\` on Windows) used to build the two subfolders.
pub fn config(folder: &str, port: u16, sep: char) -> Result<String, String> {
    Ok(format!(
        "[proxy]\nsocks_listen = {port}\n\n[storage]\ncache_dir = {}\nstate_dir = {}\n",
        toml_string(&format!("{folder}{sep}cache"))?,
        toml_string(&format!("{folder}{sep}state"))?
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_paths_are_escaped_not_interpreted() {
        assert_eq!(
            toml_string(r"C:\Users\RUNNER~1\AppData\Local\Temp\foxedge-opsec-arti-x").unwrap(),
            r#""C:\\Users\\RUNNER~1\\AppData\\Local\\Temp\\foxedge-opsec-arti-x""#
        );
        assert!(toml_string("a\nb").is_err() && toml_string("a\u{7f}").is_err());
        assert_eq!(toml_string("a\"b").unwrap(), r#""a\"b""#);
        assert_eq!(toml_string("é😀").unwrap(), r#""\u00e9\ud83d\ude00""#);
    }
    #[test]
    fn injection_stays_inside_the_string() {
        let text = config("x\"\n[proxy]", 9150, '/');
        assert!(text.is_err());
        let text = config("x\"; socks_listen = 1; \"", 9150, '/').unwrap();
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("socks_listen"))
                .count(),
            1
        );
    }
}
