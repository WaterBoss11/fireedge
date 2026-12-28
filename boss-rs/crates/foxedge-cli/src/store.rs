//! Profile store CRUD on the same disk layout as `profiles/store.py`: `<data-dir>/profiles/<id>/profile.json` (mode 0600, atomic rename).
use clap::Subcommand;
use foxedge_core::profile;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Subcommand)]
pub enum ProfileCmd {
    List,
    Show {
        id: String,
    },
    Export {
        id: String,
    },
    Import {
        file: PathBuf,
        #[arg(long)]
        id: Option<String>,
    },
    Delete {
        id: String,
        #[arg(long)]
        confirm: bool,
    },
}

pub struct Store {
    root: PathBuf,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 40
        && !id.contains("..")
        && id
            .bytes()
            .enumerate()
            .all(|(i, b)| b.is_ascii_lowercase() || b.is_ascii_digit() || (b == b'-' && i > 0))
}

impl Store {
    pub fn new(root: Option<PathBuf>) -> Self {
        let root = root.unwrap_or_else(|| {
            let home = |k: &str| std::env::var_os(k).map(PathBuf::from);
            if cfg!(windows) {
                home("APPDATA").unwrap_or_default().join("FoxEdge")
            } else {
                home("XDG_DATA_HOME")
                    .unwrap_or_else(|| home("HOME").unwrap_or_default().join(".local/share"))
                    .join("foxedge")
            }
        });
        Store { root }
    }
    fn dir(&self, id: &str) -> Result<PathBuf, String> {
        if id_ok(id) {
            Ok(self.root.join("profiles").join(id))
        } else {
            Err("invalid profile id".into())
        }
    }
    pub fn get(&self, id: &str) -> Result<Value, String> {
        let path = self.dir(id)?.join("profile.json");
        let meta = fs::symlink_metadata(&path).map_err(|_| format!("no profile {id}"))?;
        if !meta.is_file() || foxedge_sweep::is_link_like(&meta) {
            return Err(format!("{} is not a regular file", path.display()));
        }
        let doc: Value =
            serde_json::from_str(&fs::read_to_string(&path).map_err(|e| e.to_string())?)
                .map_err(|e| format!("profile {id} is unreadable: {e}"))?;
        let clean = profile::validate(&doc)?;
        if clean["id"] != id {
            return Err("profile.json id does not match its folder".into());
        }
        Ok(clean)
    }
    fn list(&self) -> Vec<Value> {
        let mut out = Vec::new();
        let mut kids: Vec<PathBuf> = fs::read_dir(self.root.join("profiles"))
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        kids.sort();
        for k in kids {
            if let Some(Ok(p)) = k.file_name().and_then(|n| n.to_str()).map(|n| self.get(n)) {
                out.push(p);
            }
        }
        out
    }
    fn write(&self, p: &Value) -> Result<(), String> {
        let clean = profile::validate(p)?;
        let dir = self.dir(clean["id"].as_str().unwrap_or(""))?;
        let target = dir.join("profile.json");
        if target.exists() {
            return Err(format!(
                "profile {} already exists",
                clean["id"].as_str().unwrap_or("")
            ));
        }
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let tmp = dir.join(format!("profile.json.{}.tmp", std::process::id()));
        write_private(&tmp, (to_python_json(&clean) + "\n").as_bytes())
            .map_err(|e| e.to_string())?;
        fs::rename(&tmp, &target).map_err(|e| e.to_string())
    }
}

/// Like Python's `json.dumps(indent=2, sort_keys=True)` (serde's default map is sorted, and its pretty printer indents by two).
fn to_python_json(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(0x20000); // O_NOFOLLOW (Linux value); other Unix ignore it here
    }
    let mut f = opts.open(path)?;
    f.write_all(data)
}

pub fn run(cmd: &ProfileCmd, data_dir: Option<PathBuf>) -> ExitCode {
    let store = Store::new(data_dir);
    let out = |r: Result<Value, String>| match r {
        Ok(v) => {
            println!("{}", serde_json::to_string(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    };
    match cmd {
        ProfileCmd::List => out(Ok(Value::Array(store.list()))),
        ProfileCmd::Show { id } => out(store.get(id)),
        ProfileCmd::Export { id } => out(store.get(id).map(|p| {
            let mut body = p.as_object().cloned().unwrap_or_default();
            body.remove("created_at");
            body.remove("last_launched_at");
            json!({"magic": "foxedge-profile-export", "version": 1, "profile": body})
        })),
        ProfileCmd::Import { file, id } => out((|| {
            let doc: Value =
                serde_json::from_str(&fs::read_to_string(file).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let obj = doc
                .as_object()
                .filter(|o| {
                    o.len() == 3
                        && o.get("magic") == Some(&json!("foxedge-profile-export"))
                        && o.get("version") == Some(&json!(1))
                })
                .ok_or("not a FoxEdge profile export")?;
            let mut body = obj
                .get("profile")
                .and_then(Value::as_object)
                .cloned()
                .ok_or("not a FoxEdge profile export")?;
            if body.contains_key("created_at") || body.contains_key("last_launched_at") {
                return Err("exports carry no timestamps".to_string());
            }
            if let Some(new_id) = id {
                body.insert("id".into(), json!(new_id));
            }
            body.insert("created_at".into(), json!("1970-01-01T00:00:00Z"));
            body.insert("last_launched_at".into(), Value::Null);
            let p = Value::Object(body);
            store.write(&p)?;
            Ok(p)
        })()),
        ProfileCmd::Delete { id, confirm } => {
            if !confirm {
                return out(Err("deleting a profile needs --confirm".into()));
            }
            out((|| {
                store.get(id)?;
                let dir = store.dir(id)?;
                let lock = dir.join("lock.json");
                if lock.exists() {
                    let held = fs::read_to_string(&lock)
                        .ok()
                        .and_then(|t| serde_json::from_str::<Value>(&t).ok());
                    let pid = held
                        .as_ref()
                        .and_then(|h| h["pid"].as_u64())
                        .map(|p| p as u32);
                    if pid.is_none_or(|p| foxedge_net::identity(p) != foxedge_net::Identity::Gone) {
                        return Err(format!(
                            "{id} is running (or its lock cannot be read); close it first"
                        ));
                    }
                }
                foxedge_sweep::remove_profile_tree(&dir).map_err(|e| e.to_string())?;
                Ok(json!({"deleted": id}))
            })())
        }
    }
}
