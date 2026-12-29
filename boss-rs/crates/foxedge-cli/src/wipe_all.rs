//! Tier-2 wipe ("Wipe All FoxEdge Data") and tier-1 burn, mirroring `gecko/wipe_all.py` and `gecko/opsec_ui.py --burn`.
//! Deletes ONLY inside FoxEdge's own roots, never follows a link or junction, retries locked files for a bounded time, and reports every path it
//! could not remove (the caller exits 70 then). Never touches the Daily Driver Firefox, $HOME, the temp root itself, %APPDATA% itself, or the repo.
use foxedge_net as net;
use foxedge_sweep::{PERSIST_MARKER, PREFIX, SESSION, is_link_like};
use serde_json::{Value, json};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const EXIT_REFUSED: u8 = 2;
pub const EXIT_PARTIAL: u8 = 70;
const TEMP_PREFIXES: [&str; 2] = [PREFIX, "foxedge-preflight-"];

pub fn schedule(windows: bool) -> Vec<Duration> {
    if windows {
        (0..8)
            .map(|n| Duration::from_millis(((100u64) << n).min(2000)))
            .collect()
    } else {
        vec![Duration::from_millis(300); 3]
    }
}

fn forbidden() -> Vec<PathBuf> {
    let mut out = vec![std::env::temp_dir()];
    for name in [
        "USERPROFILE",
        "HOME",
        "APPDATA",
        "LOCALAPPDATA",
        "ProgramFiles",
        "SystemRoot",
    ] {
        if let Some(v) = std::env::var_os(name) {
            out.push(PathBuf::from(v));
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        out.push(cwd);
    }
    out.into_iter()
        .filter_map(|p| p.canonicalize().ok())
        .collect()
}

/// The data folder must be absolute, free of `..`, a real directory (not a link), not a system/user root, and look like ours.
pub fn check_data_root(dir: &Path) -> Result<PathBuf, String> {
    if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("the data folder must be an absolute path without '..'".into());
    }
    if let Ok(m) = fs::symlink_metadata(dir)
        && is_link_like(&m)
    {
        return Err("the data folder is a link or junction; refusing".into());
    }
    let root = dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    if root.parent().is_none() || forbidden().contains(&root) {
        return Err(format!(
            "refusing to wipe {}: it is a system or user root, not a FoxEdge folder",
            root.display()
        ));
    }
    let empty = fs::read_dir(&root).is_ok_and(|mut r| r.next().is_none());
    if !(root.join("profiles").is_dir() || root.join("sessions").is_dir() || empty) {
        return Err(format!(
            "{} does not look like a FoxEdge data folder (no profiles/ or sessions/)",
            root.display()
        ));
    }
    Ok(root)
}

fn size_of(path: &Path) -> u64 {
    let Ok(m) = fs::symlink_metadata(path) else {
        return 0;
    };
    if !m.is_dir() || is_link_like(&m) {
        return m.len();
    }
    fs::read_dir(path)
        .map(|r| r.flatten().map(|e| size_of(&e.path())).sum())
        .unwrap_or(0)
}

/// One pass: "" on success, else the reason. A link/junction is removed itself; its target is never entered.
fn remove_once(path: &Path) -> String {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return String::new();
    };
    if is_link_like(&meta) {
        return match fs::remove_file(path).or_else(|_| fs::remove_dir(path)) {
            Ok(()) => String::new(),
            Err(e) => e.to_string(),
        };
    }
    if !meta.is_dir() {
        return match fs::remove_file(path) {
            Ok(()) => String::new(),
            Err(_) => {
                let mut perms = meta.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
                fs::remove_file(path)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default()
            }
        };
    }
    let mut problem = String::new();
    if let Ok(children) = fs::read_dir(path) {
        for child in children.flatten() {
            let sub = remove_once(&child.path());
            if problem.is_empty() {
                problem = sub;
            }
        }
    }
    match fs::remove_dir(path) {
        Ok(()) => String::new(),
        Err(e) if problem.is_empty() => e.to_string(),
        Err(_) => problem,
    }
}

/// Remove `path` (which must sit directly inside `root`) with the bounded retry. (true, "") or (false, reason).
pub fn remove_tree(path: &Path, root: &Path) -> (bool, String) {
    let inside = path
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .is_some_and(|p| {
            root.canonicalize()
                .is_ok_and(|r| p == r || p.starts_with(&r))
        });
    if !inside {
        return (false, "outside the FoxEdge root; refused".into());
    }
    let mut last = remove_once(path);
    for pause in schedule(cfg!(windows)) {
        if last.is_empty() {
            return (true, String::new());
        }
        std::thread::sleep(pause);
        last = remove_once(path);
    }
    if last.is_empty() {
        (true, String::new())
    } else {
        (false, last)
    }
}

fn kill_tree(pid: u32) {
    let _ = if cfg!(windows) {
        Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output()
    } else {
        Command::new("kill").args(["-9", &pid.to_string()]).output()
    };
}

/// Tier 1: stop every FoxEdge session found under `base` (only a pid whose creation time matches the record is touched). Returns how many processes.
pub fn burn(base: &Path) -> usize {
    let mut stopped = 0;
    let Ok(entries) = fs::read_dir(base) else {
        return 0;
    };
    for e in entries.flatten() {
        let path = e.path();
        if !e.file_name().to_string_lossy().starts_with(PREFIX)
            || fs::symlink_metadata(&path).is_ok_and(|m| is_link_like(&m))
        {
            continue;
        }
        let Some(doc) = fs::read_to_string(path.join(SESSION))
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        else {
            continue;
        };
        for name in ["firefox", "arti", "runner"] {
            let (Some(pid), Some(id)) = (
                doc[name]["pid"]
                    .as_u64()
                    .filter(|p| *p > 1 && *p != u64::from(std::process::id())),
                doc[name]["id"].as_str(),
            ) else {
                continue;
            };
            if net::identity(pid as u32) == net::Identity::Known(id.parse().unwrap_or(0)) {
                kill_tree(pid as u32);
                stopped += 1;
            }
        }
    }
    stopped
}

/// Tier 2. `Err` = refused (exit 2). The report lists every failure; `ok` is false on any.
pub fn wipe_all(data_dir: &Path, base: &Path, confirm: bool) -> Result<Value, String> {
    if !confirm {
        return Err("--confirm-wipe is required: this deletes ALL FoxEdge data (persistent profiles, metadata, scratch folders)".into());
    }
    let root = check_data_root(data_dir)?;
    let stopped = burn(base);
    let mut targets: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut persistent = 0;
    for sub in ["profiles", "sessions"] {
        if let Ok(r) = fs::read_dir(root.join(sub)) {
            let mut v: Vec<PathBuf> = r.flatten().map(|e| e.path()).collect();
            v.sort();
            for p in v {
                if sub == "profiles" && p.join("data").join(PERSIST_MARKER).exists() {
                    persistent += 1;
                }
                targets.push((p, root.clone()));
            }
        }
    }
    for name in ["preflight.log", "diagnostics.log", "ui-events.log"] {
        let p = root.join(name);
        if fs::symlink_metadata(&p).is_ok() {
            targets.push((p, root.clone()));
        }
    }
    if let Ok(r) = fs::read_dir(base) {
        let mut v: Vec<PathBuf> = r.flatten().map(|e| e.path()).collect();
        v.sort();
        for p in v {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if TEMP_PREFIXES.iter().any(|t| name.starts_with(t)) {
                targets.push((p, base.to_path_buf()));
            }
        }
    }
    let (mut deleted, mut failed, mut bytes) = (Vec::new(), Vec::new(), 0u64);
    for (path, parent) in targets {
        let size = size_of(&path);
        match remove_tree(&path, &parent) {
            (true, _) => {
                deleted.push(path.display().to_string());
                bytes += size;
            }
            (false, why) => failed.push(json!({"path": path.display().to_string(), "reason": why})),
        }
    }
    Ok(
        json!({"deleted": deleted, "failed": failed, "bytes_freed": bytes, "processes_stopped": stopped,
        "persistent_profiles": persistent, "clipboard": "skipped: clipboard clearing lives in the Python launcher (--clear-clipboard)",
        "zeroization": "best effort: the Rust CLI holds no long-lived secrets; memory is released on exit",
        "ok": failed.is_empty()}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("fe-wipe-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[cfg(unix)]
    fn link(from: &Path, to: &Path) {
        std::os::unix::fs::symlink(from, to).unwrap();
    }
    #[cfg(windows)]
    fn link(target: &Path, at: &Path) {
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(at)
            .arg(target)
            .output()
            .unwrap();
        assert!(status.status.success());
    }

    #[test]
    fn refuses_without_confirmation() {
        let t = scratch("noconfirm");
        fs::create_dir_all(t.join("data").join("profiles").join("p")).unwrap();
        assert!(wipe_all(&t.join("data"), &t.join("tmp"), false).is_err());
        assert!(t.join("data").join("profiles").join("p").exists());
    }

    #[test]
    fn wipes_ours_keeps_everything_else_and_never_enters_a_link() {
        let t = scratch("wipe");
        let data = t.join("data");
        fs::create_dir_all(data.join("profiles").join("p1").join("data")).unwrap();
        fs::write(
            data.join("profiles")
                .join("p1")
                .join("data")
                .join(PERSIST_MARKER),
            "x",
        )
        .unwrap();
        let tmp = t.join("tmp");
        fs::create_dir_all(tmp.join("foxedge-opsec-abc")).unwrap();
        fs::create_dir_all(tmp.join("other-app")).unwrap();
        let canary = t.join("canary");
        fs::create_dir_all(&canary).unwrap();
        fs::write(canary.join("keep.txt"), "keep").unwrap();
        link(&canary, &data.join("profiles").join("evil"));
        link(&canary, &tmp.join("foxedge-opsec-link"));
        let report = wipe_all(&data, &tmp, true).unwrap();
        assert_eq!(report["ok"], json!(true), "{report}");
        assert_eq!(report["persistent_profiles"], json!(1));
        assert_eq!(fs::read_to_string(canary.join("keep.txt")).unwrap(), "keep");
        assert!(
            !data.join("profiles").join("p1").exists() && !tmp.join("foxedge-opsec-abc").exists()
        );
        assert!(tmp.join("other-app").exists() && data.exists());
        assert!(fs::symlink_metadata(data.join("profiles").join("evil")).is_err());
    }

    #[test]
    fn wrong_roots_and_outside_paths_are_refused() {
        assert!(check_data_root(Path::new("relative")).is_err());
        assert!(check_data_root(&std::env::temp_dir()).is_err());
        let t = scratch("roots");
        assert!(check_data_root(&t.join("a").join("..").join("b")).is_err());
        fs::create_dir_all(t.join("stranger").join("documents")).unwrap();
        assert!(check_data_root(&t.join("stranger")).is_err());
        let canary = t.join("canary");
        fs::create_dir_all(&canary).unwrap();
        fs::write(canary.join("keep.txt"), "k").unwrap();
        let (ok, why) = remove_tree(&canary, &t.join("stranger"));
        assert!(!ok && why.contains("outside"));
        assert!(canary.join("keep.txt").exists());
    }

    #[cfg(windows)]
    #[test]
    fn a_locked_file_gives_a_partial_report() {
        use std::fs::OpenOptions;
        use std::os::windows::fs::OpenOptionsExt;
        let t = scratch("locked");
        let data = t.join("data");
        fs::create_dir_all(data.join("profiles").join("p")).unwrap();
        let locked = data.join("profiles").join("p").join("held.bin");
        let _handle = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .share_mode(0)
            .open(&locked)
            .unwrap(); // no sharing: delete must fail
        let report = wipe_all(&data, &t.join("tmp"), true).unwrap();
        assert_eq!(report["ok"], json!(false), "{report}");
        assert!(report["failed"].as_array().is_some_and(|f| !f.is_empty()));
    }

    #[test]
    fn schedules_are_bounded() {
        assert_eq!(schedule(true).len(), 8);
        assert!(schedule(true).iter().all(|d| *d <= Duration::from_secs(2)));
        assert_eq!(schedule(false).len(), 3);
    }
}
