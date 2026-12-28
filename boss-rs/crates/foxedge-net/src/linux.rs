//! Linux collectors: listener inodes from /proc/net/tcp{,6}, their owning pids from /proc/<pid>/fd, and the process table with start times.
use crate::ownership::{self, Ownership, ProcEntry, ProcId};
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

/// (ppid, starttime) from `/proc/<pid>/stat`; the comm field may contain spaces and parentheses, so split after the LAST `)`.
pub fn parse_stat(line: &str) -> Option<(u32, u64)> {
    let rest = line.rsplit_once(')')?.1;
    let f: Vec<&str> = rest.split_whitespace().collect();
    Some((f.get(1)?.parse().ok()?, f.get(19)?.parse().ok()?))
}

pub fn process_table(proc_root: &Path) -> Vec<ProcEntry> {
    let Ok(dir) = std::fs::read_dir(proc_root) else {
        return Vec::new();
    };
    dir.filter_map(|d| {
        let d = d.ok()?;
        let pid: u32 = d.file_name().to_str()?.parse().ok()?;
        let stat = std::fs::read_to_string(d.path().join("stat")).ok()?;
        let (ppid, start) = parse_stat(&stat)?;
        Some(ProcEntry {
            pid,
            ppid,
            created: Some(start),
        })
    })
    .collect()
}

/// Socket inodes of every LISTEN (state 0A) socket on `port` (IPv4 and IPv6).
pub fn listener_inodes(proc_root: &Path, port: u16) -> BTreeSet<String> {
    let mut inodes = BTreeSet::new();
    for table in ["net/tcp", "net/tcp6"] {
        let Ok(text) = std::fs::read_to_string(proc_root.join(table)) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() > 9
                && p[3] == "0A"
                && p[1]
                    .rsplit(':')
                    .next()
                    .and_then(|h| u16::from_str_radix(h, 16).ok())
                    == Some(port)
            {
                inodes.insert(p[9].to_string());
            }
        }
    }
    inodes
}

/// Pids holding those inodes. An inode nobody we can read holds is reported as pid 0 (a foreign, unreadable owner): fail closed.
pub fn listener_pids(proc_root: &Path, port: u16) -> Vec<u32> {
    let inodes = listener_inodes(proc_root, port);
    let mut owner: HashMap<String, u32> = HashMap::new();
    if let Ok(dir) = std::fs::read_dir(proc_root) {
        for d in dir.flatten() {
            let Some(pid) = d.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(fds) = std::fs::read_dir(d.path().join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(target) = std::fs::read_link(fd.path())
                    && let Some(inode) = target
                        .to_str()
                        .and_then(|t| t.strip_prefix("socket:["))
                        .and_then(|t| t.strip_suffix(']'))
                {
                    owner.insert(inode.to_string(), pid);
                }
            }
        }
    }
    let mut pids: Vec<u32> = inodes
        .iter()
        .map(|i| owner.get(i).copied().unwrap_or(0))
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

pub fn listener_owned_by(root: ProcId, port: u16, proc_root: &Path) -> Ownership {
    let pids = listener_pids(proc_root, port);
    ownership::decide(root, Some(&pids), &process_table(proc_root))
}

/// This process's own identity (for tests and for callers that spawn nothing).
pub fn identity_of(pid: u32, proc_root: &Path) -> Option<ProcId> {
    let (_, start) =
        parse_stat(&std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?)?;
    Some(ProcId {
        pid,
        created: start,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stat_parsing_survives_hostile_comm() {
        let line = "42 (we) ird ) name) S 7 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 100 18446744073709551615";
        assert_eq!(parse_stat(line), Some((7, 987654)));
        assert_eq!(parse_stat("garbage"), None);
    }
    #[test]
    fn real_listener_in_this_process_is_owned_and_a_foreign_pid_is_not() {
        let listener = crate::bind::bind_exclusive_loopback(0).unwrap();
        let port = listener.local_addr().unwrap().port();
        let me = identity_of(std::process::id(), Path::new("/proc")).expect("own identity");
        assert_eq!(
            listener_owned_by(me, port, Path::new("/proc")),
            Ownership::Owned
        );
        // An unrelated sibling process (not an ancestor of ours) must never be reported as the owner of our listener.
        let mut sibling = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep");
        let other = identity_of(sibling.id(), Path::new("/proc")).expect("sibling identity");
        assert_eq!(
            listener_owned_by(other, port, Path::new("/proc")),
            Ownership::NotOwned
        );
        let _ = sibling.kill();
        let _ = sibling.wait();
        // A wrong creation time (a recycled pid) is refused even for our own pid.
        assert_eq!(
            listener_owned_by(
                ProcId {
                    created: me.created + 1,
                    ..me
                },
                port,
                Path::new("/proc")
            ),
            Ownership::NotOwned
        );
        drop(listener);
        assert_eq!(
            listener_owned_by(me, port, Path::new("/proc")),
            Ownership::NotOwned,
            "nobody listens any more"
        );
    }
}
