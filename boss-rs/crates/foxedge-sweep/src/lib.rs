//! Safe wipe and sweep of FoxEdge profile folders. 100 % safe Rust.
//!
//! * `wipe` only removes a directory that is ours (a real directory, never a link or reparse point, same owner, carrying the ephemeral marker) and
//!   never one that carries the persistent marker. Inside it, links and junctions are removed AS LINKS: their targets are never entered.
//! * `sweep` additionally never touches a profile whose recorded runner/Firefox/Arti process is still the same process (pid AND creation time),
//!   and leaves anything younger than 60 s alone (a profile is created before its session record is written).
#![forbid(unsafe_code)]

use foxedge_net::Identity;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const PREFIX: &str = "foxedge-opsec-";
pub const MARKER: &str = ".foxedge-opsec-ephemeral";
pub const PERSIST_MARKER: &str = ".foxedge-opsec-persistent";
pub const SESSION: &str = ".foxedge-opsec-session";
pub const GRACE: Duration = Duration::from_secs(60);

/// A symlink, or on Windows any reparse point (junction, mount point, cloud placeholder).
pub fn is_link_like(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return true; // FILE_ATTRIBUTE_REPARSE_POINT
        }
    }
    false
}

#[cfg(unix)]
fn owned_by_me(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == rustix::process::geteuid().as_raw()
}
#[cfg(not(unix))]
fn owned_by_me(_: &fs::Metadata) -> bool {
    true // Windows: the temp directory is per-user; the reparse-point and marker checks carry the safety
}

fn marker_is_file(path: &Path, name: &str) -> bool {
    fs::symlink_metadata(path.join(name)).is_ok_and(|m| m.is_file() && !is_link_like(&m))
}

pub fn is_ours(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    meta.is_dir() && !is_link_like(&meta) && owned_by_me(&meta) && marker_is_file(path, MARKER)
}

pub fn is_persistent(path: &Path) -> bool {
    fs::symlink_metadata(path.join(PERSIST_MARKER)).is_ok()
}

fn remove_tree(dir: &Path) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = fs::symlink_metadata(&path)?;
        if is_link_like(&meta) {
            // Remove the LINK, never what it points at. A directory link (junction / dir symlink on Windows) needs remove_dir.
            fs::remove_file(&path).or_else(|_| fs::remove_dir(&path))?;
        } else if meta.is_dir() {
            remove_tree(&path)?;
        } else {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(&path, perms);
            }
            fs::remove_file(&path)?;
        }
    }
    fs::remove_dir(dir)
}

/// Remove a profile-store folder (no ephemeral marker needed; the CALLER has already validated it). Links inside are removed as links; a link or
/// reparse point AS the root is refused.
pub fn remove_profile_tree(path: &Path) -> std::io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || is_link_like(&meta) {
        return Err(std::io::Error::other(
            "refusing to remove a link or a non-directory",
        ));
    }
    remove_tree(path)
}

/// `true` when the folder is gone afterwards (or never existed). Refuses anything that is not ours and any persistent profile.
pub fn wipe(path: &Path) -> bool {
    if fs::symlink_metadata(path).is_err() {
        return true;
    }
    if is_persistent(path) || !is_ours(path) {
        return false;
    }
    for pause_ms in [0u64, 100, 300, 800] {
        std::thread::sleep(Duration::from_millis(pause_ms));
        let _ = remove_tree(path);
        if fs::symlink_metadata(path).is_err() {
            return true;
        }
    }
    false
}

fn pid_exists_without_identity(pid: u32) -> bool {
    if cfg!(windows) {
        return false; // never signal on Windows; the creation-time path above is the real check
    }
    if cfg!(target_os = "linux") {
        return Path::new("/proc").join(pid.to_string()).exists();
    }
    true // other Unix (macOS): cannot tell, stay conservative
}

/// Why `path` must NOT be swept (a still-running session), or `None` when it is dead or orphaned. `identity` is injectable for tests.
pub fn live_session(
    path: &Path,
    identity: &dyn Fn(u32) -> Identity,
    now: SystemTime,
) -> Option<String> {
    let doc = fs::read_to_string(path.join(SESSION))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(Value::is_object);
    if let Some(doc) = &doc {
        for name in ["runner", "firefox", "arti"] {
            let Some(entry) = doc.get(name).filter(|e| e.is_object()) else {
                continue;
            };
            let Some(pid) = entry
                .get("pid")
                .and_then(Value::as_u64)
                .filter(|p| *p > 1 && *p <= u64::from(u32::MAX))
                .map(|p| p as u32)
            else {
                continue;
            };
            match (entry.get("id").and_then(Value::as_str), identity(pid)) {
                (_, Identity::Gone) => {}
                (_, Identity::Unknown) => {
                    return Some(format!(
                        "{name} pid {pid} may still be running (identity cannot be read)"
                    ));
                }
                (Some(id), Identity::Known(created)) if id == created.to_string() => {
                    return Some(format!("{name} pid {pid} is still running"));
                }
                (Some(_), Identity::Known(_)) => {} // same pid, different creation time: the pid was recycled
                (None, Identity::Known(_)) => {
                    return Some(format!(
                        "{name} pid {pid} is still running (start time unknown)"
                    ));
                }
            }
            if entry.get("id").is_none_or(Value::is_null) && pid_exists_without_identity(pid) {
                return Some(format!(
                    "{name} pid {pid} is still running (start time unknown)"
                ));
            }
        }
    }
    if doc.is_none() {
        let young = fs::symlink_metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age < GRACE);
        if young {
            return Some("created moments ago (no session record yet)".into());
        }
    }
    None
}

#[derive(Debug, Default)]
pub struct Report {
    pub removed: Vec<PathBuf>,
    pub skipped: Vec<(PathBuf, String)>,
}

/// Sweep stale profiles from a crashed run under `base` (the temp directory). Never removes a live session, a persistent profile or anything not ours.
pub fn sweep(base: &Path, identity: &dyn Fn(u32) -> Identity, now: SystemTime) -> Report {
    let mut report = Report::default();
    let mut names: Vec<PathBuf> = fs::read_dir(base)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    names.sort();
    let is_prefixed = |p: &PathBuf| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with(PREFIX))
    };
    let (arti, profiles): (Vec<PathBuf>, Vec<PathBuf>) =
        names.into_iter().filter(|p| is_prefixed(p)).partition(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&format!("{PREFIX}arti-")))
        });
    let mut protected: Vec<PathBuf> = Vec::new();
    for path in profiles {
        if is_persistent(&path) {
            report
                .skipped
                .push((path, "persistent profile: never swept".into()));
            continue;
        }
        if !is_ours(&path) {
            continue;
        }
        if let Some(reason) = live_session(&path, identity, now) {
            if let Some(dir) = fs::read_to_string(path.join(SESSION))
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .and_then(|d| d.get("arti_dir").and_then(Value::as_str).map(PathBuf::from))
            {
                protected.push(fs::canonicalize(&dir).unwrap_or(dir));
            }
            report
                .skipped
                .push((path, format!("live session: {reason}")));
            continue;
        }
        if wipe(&path) {
            report.removed.push(path)
        } else {
            report.skipped.push((path, "could not be wiped".into()))
        }
    }
    for path in arti {
        if !is_ours(&path) {
            continue;
        }
        if protected.contains(&fs::canonicalize(&path).unwrap_or_else(|_| path.clone())) {
            report.skipped.push((path, "used by a live session".into()));
            continue;
        }
        let recent = |p: &Path| {
            fs::symlink_metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| now.duration_since(t).ok())
                .is_some_and(|age| age < GRACE)
        };
        if recent(&path) || recent(&path.join("arti.log")) {
            report
                .skipped
                .push((path, "arti state in use moments ago".into()));
            continue;
        }
        if wipe(&path) {
            report.removed.push(path)
        } else {
            report.skipped.push((path, "could not be wiped".into()))
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::write;

    fn profile(base: &Path, name: &str, marker: &str) -> PathBuf {
        let p = base.join(name);
        fs::create_dir_all(p.join("sub")).unwrap();
        write(p.join(marker), "x").unwrap();
        write(p.join("sub/file"), "data").unwrap();
        p
    }
    fn old() -> SystemTime {
        SystemTime::now() + Duration::from_secs(3600) // everything on disk looks older than the grace period
    }
    fn gone(_: u32) -> Identity {
        Identity::Gone
    }

    #[cfg(unix)]
    #[test]
    fn wipe_removes_links_not_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let canary = tmp.path().join("canary");
        fs::create_dir_all(&canary).unwrap();
        write(canary.join("keep.txt"), "keep").unwrap();
        let p = profile(tmp.path(), "foxedge-opsec-a", MARKER);
        std::os::unix::fs::symlink(&canary, p.join("sub/escape")).unwrap();
        std::os::unix::fs::symlink(canary.join("keep.txt"), p.join("filelink")).unwrap();
        assert!(wipe(&p));
        assert!(!p.exists());
        assert_eq!(fs::read_to_string(canary.join("keep.txt")).unwrap(), "keep");
    }

    #[cfg(windows)]
    #[test]
    fn wipe_removes_junctions_not_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let canary = tmp.path().join("canary");
        fs::create_dir_all(&canary).unwrap();
        write(canary.join("keep.txt"), "keep").unwrap();
        let p = profile(tmp.path(), "foxedge-opsec-a", MARKER);
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(p.join("sub").join("junction"))
            .arg(&canary)
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must work on the runner");
        assert!(wipe(&p));
        assert!(!p.exists());
        assert_eq!(
            fs::read_to_string(canary.join("keep.txt")).unwrap(),
            "keep",
            "junction target must survive"
        );
    }

    #[test]
    fn wipe_refuses_unmarked_persistent_and_symlinked_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let unmarked = tmp.path().join("foxedge-opsec-x");
        fs::create_dir_all(&unmarked).unwrap();
        write(unmarked.join("f"), "x").unwrap();
        assert!(!wipe(&unmarked) && unmarked.join("f").exists());
        let persistent = profile(tmp.path(), "foxedge-opsec-p", PERSIST_MARKER);
        assert!(!wipe(&persistent) && persistent.join("sub/file").exists());
        let both = profile(tmp.path(), "foxedge-opsec-b", MARKER);
        write(both.join(PERSIST_MARKER), "x").unwrap();
        assert!(!wipe(&both), "the persistent marker always wins");
        #[cfg(unix)]
        {
            let real = profile(tmp.path(), "real", MARKER);
            let link = tmp.path().join("foxedge-opsec-link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(!wipe(&link) && real.join("sub/file").exists());
        }
        assert!(wipe(&tmp.path().join("never-existed")));
    }

    #[test]
    fn sweep_removes_dead_and_protects_live_persistent_and_newborn() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let dead = profile(base, "foxedge-opsec-dead", MARKER);
        write(
            dead.join(SESSION),
            r#"{"runner":{"pid":4242,"id":"111"},"firefox":{"pid":4243,"id":"222"}}"#,
        )
        .unwrap();
        let live = profile(base, "foxedge-opsec-live", MARKER);
        write(
            live.join(SESSION),
            r#"{"runner":{"pid":4242,"id":"111"},"firefox":{"pid":5000,"id":"333"}}"#,
        )
        .unwrap();
        let recycled = profile(base, "foxedge-opsec-recycled", MARKER);
        write(
            recycled.join(SESSION),
            r#"{"runner":{"pid":5000,"id":"OLD"}}"#,
        )
        .unwrap();
        let persistent = profile(base, "foxedge-opsec-keep", PERSIST_MARKER);
        let foreign = base.join("foxedge-opsec-foreign");
        fs::create_dir_all(&foreign).unwrap();
        let id = |pid: u32| {
            if pid == 5000 {
                Identity::Known(333)
            } else {
                Identity::Gone
            }
        };
        let report = sweep(base, &id, old());
        assert!(
            !dead.exists() && !recycled.exists(),
            "dead sessions and recycled pids are swept"
        );
        assert!(
            live.exists(),
            "a session whose firefox pid has the same creation time is live"
        );
        assert!(persistent.exists() && foreign.exists());
        assert_eq!(report.removed.len(), 2);
        assert!(
            report
                .skipped
                .iter()
                .any(|(p, why)| p.ends_with("foxedge-opsec-keep") && why.contains("persistent"))
        );
    }

    #[test]
    fn newborn_profiles_without_a_session_record_are_left_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let fresh = profile(tmp.path(), "foxedge-opsec-new", MARKER);
        sweep(tmp.path(), &gone, SystemTime::now());
        assert!(
            fresh.exists(),
            "younger than 60 s: its session record may not be written yet"
        );
        sweep(tmp.path(), &gone, old());
        assert!(!fresh.exists());
    }

    #[test]
    fn unknown_identity_is_treated_as_live() {
        let tmp = tempfile::tempdir().unwrap();
        let p = profile(tmp.path(), "foxedge-opsec-u", MARKER);
        write(p.join(SESSION), r#"{"runner":{"pid":4242,"id":"111"}}"#).unwrap();
        sweep(tmp.path(), &|_| Identity::Unknown, old());
        assert!(p.exists(), "fail closed when the OS will not say");
    }

    #[test]
    fn arti_state_follows_its_live_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let arti = profile(tmp.path(), "foxedge-opsec-arti-1", MARKER);
        let owner = profile(tmp.path(), "foxedge-opsec-owner", MARKER);
        write(
            owner.join(SESSION),
            format!(
                r#"{{"firefox":{{"pid":5000,"id":"333"}},"arti_dir":{}}}"#,
                serde_json::to_string(arti.to_str().unwrap()).unwrap()
            ),
        )
        .unwrap();
        sweep(
            tmp.path(),
            &|pid| {
                if pid == 5000 {
                    Identity::Known(333)
                } else {
                    Identity::Gone
                }
            },
            old(),
        );
        assert!(arti.exists() && owner.exists());
        sweep(tmp.path(), &gone, old());
        assert!(!arti.exists() && !owner.exists());
    }
}
