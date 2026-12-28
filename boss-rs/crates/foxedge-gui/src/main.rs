//! Optional native front end. It only READS `ui/tokens/tokens.json` (the same design tokens as the web UI) and renders the profile list; it
//! starts nothing and talks to no network. Built without `--features gui` it is a stub, so the default workspace build needs no GUI toolkit.
use serde_json::Value;

/// Token lookup for `a.b.c` paths in the tokens document.
pub fn token<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(doc, |v, k| v.get(k))
}

#[cfg(not(feature = "gui"))]
fn main() {
    eprintln!(
        "foxedge-gui was built without the `gui` feature (cargo build -p foxedge-gui --features gui). Use foxedge-cli, or the loopback web UI in ui/."
    );
    std::process::exit(2);
}

#[cfg(feature = "gui")]
fn main() -> eframe::Result {
    let tokens: Value = std::env::args()
        .nth(1)
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let title = token(&tokens, "meta.name")
        .and_then(Value::as_str)
        .unwrap_or("FoxEdge Boss")
        .to_string();
    eframe::run_ui_native(
        &title.clone(),
        eframe::NativeOptions::default(),
        move |ui, _| {
            ui.heading(&title);
            ui.label(
                "Read-only preview. Launching happens in the launcher; this window starts nothing.",
            );
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_paths() {
        let doc = serde_json::json!({"a": {"b": {"c": 7}}});
        assert_eq!(token(&doc, "a.b.c"), Some(&serde_json::json!(7)));
        assert_eq!(token(&doc, "a.x"), None);
    }
}
