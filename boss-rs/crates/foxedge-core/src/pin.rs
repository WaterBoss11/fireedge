//! Pinned-extension verifier: SHA-256 and size against `distribution/pinned_extensions.json`. Fail closed.
//! The manifest/permission checks of `gecko/ubo_pin.py` are NOT ported (they need a ZIP reader); the Python verifier stays authoritative.
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const UBO_ID: &str = "uBlock0@raymondhill.net";

#[derive(Debug, PartialEq, Eq)]
pub struct Pin {
    pub sha256: String,
    pub size_bytes: u64,
}

pub fn load_pin(doc: &Value, ext_id: &str) -> Result<Pin, String> {
    let pin = doc
        .get("extensions")
        .and_then(|e| e.get(ext_id))
        .ok_or("pinned extension file unreadable; refusing")?;
    let sha = pin.get("sha256").and_then(Value::as_str).unwrap_or("");
    if sha.len() != 64
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(format!(
            "pin for {ext_id} has no verified sha256; refusing until it is populated"
        ));
    }
    let size = pin
        .get("size_bytes")
        .and_then(Value::as_u64)
        .ok_or("pin has no size_bytes")?;
    if pin.get("id").and_then(Value::as_str) != Some(ext_id) {
        return Err(format!("pin for {ext_id} names another id"));
    }
    if !pin
        .get("amo_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .starts_with("https://addons.mozilla.org/")
    {
        return Err("pin amo_url must be an https://addons.mozilla.org/ URL".into());
    }
    Ok(Pin {
        sha256: sha.to_string(),
        size_bytes: size,
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub fn verify_bytes(data: &[u8], pin: &Pin) -> Result<(), String> {
    let got = sha256_hex(data);
    if got != pin.sha256 {
        return Err(format!("sha256 mismatch: got {got}, pinned {}", pin.sha256));
    }
    if data.len() as u64 != pin.size_bytes {
        return Err(format!(
            "size mismatch: got {}, pinned {}",
            data.len(),
            pin.size_bytes
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_vector_and_mismatch() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let pin = Pin {
            sha256: sha256_hex(b"abc"),
            size_bytes: 3,
        };
        assert!(verify_bytes(b"abc", &pin).is_ok());
        assert!(verify_bytes(b"abd", &pin).is_err());
        assert!(
            verify_bytes(
                b"abcd",
                &Pin {
                    sha256: sha256_hex(b"abcd"),
                    size_bytes: 3
                }
            )
            .is_err()
        );
    }
}
