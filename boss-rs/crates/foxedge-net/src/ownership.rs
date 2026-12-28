//! The ownership decision as a pure function over a process table, so PID-reuse and re-parenting are testable on every platform.
use std::collections::HashSet;

/// A process identity: pid plus its creation time (any monotonic per-OS unit; FILETIME on Windows, clock ticks since boot on Linux).
/// A recycled pid has a different `created`, so pid alone is never trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcId {
    pub pid: u32,
    pub created: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcEntry {
    pub pid: u32,
    pub ppid: u32,
    /// `None` = the creation time could not be read: such a process is never accepted as a descendant (fail closed).
    pub created: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ownership {
    /// Every listener belongs to `root` or to a verified descendant.
    Owned,
    /// Someone else listens, nothing listens, or `root` is not the process we started any more.
    NotOwned,
    /// Cannot be checked here.
    Unknown,
}

/// Descendants of `root`: a child counts only if its parent link points at a process in the tree AND the child was created at or after that parent.
/// A child older than its recorded parent means the parent pid was recycled after the child started (stale link): it is excluded.
pub fn descendants(root: ProcId, table: &[ProcEntry]) -> HashSet<u32> {
    let mut found: HashSet<u32> = HashSet::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for e in table {
            if e.ppid != parent.pid || e.pid == root.pid || found.contains(&e.pid) {
                continue;
            }
            let Some(created) = e.created else { continue };
            if created < parent.created {
                continue;
            }
            found.insert(e.pid);
            frontier.push(ProcId {
                pid: e.pid,
                created,
            });
        }
    }
    found
}

/// `listeners`: the owning pids of every listener on the port (`None` = lookup failed, empty = nobody listens).
pub fn decide(root: ProcId, listeners: Option<&[u32]>, table: &[ProcEntry]) -> Ownership {
    let Some(listeners) = listeners else {
        return Ownership::Unknown;
    };
    if listeners.is_empty() {
        return Ownership::NotOwned;
    }
    match table.iter().find(|e| e.pid == root.pid) {
        Some(e) if e.created == Some(root.created) => {}
        _ => return Ownership::NotOwned, // gone, recycled, or unreadable: not the process we started
    }
    let tree = descendants(root, table);
    if listeners.iter().all(|p| *p == root.pid || tree.contains(p)) {
        Ownership::Owned
    } else {
        Ownership::NotOwned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const ROOT: ProcId = ProcId {
        pid: 100,
        created: 1000,
    };
    fn e(pid: u32, ppid: u32, created: Option<u64>) -> ProcEntry {
        ProcEntry { pid, ppid, created }
    }
    #[test]
    fn root_and_real_descendants_own() {
        let t = [
            e(100, 1, Some(1000)),
            e(101, 100, Some(1001)),
            e(102, 101, Some(1002)),
        ];
        assert_eq!(decide(ROOT, Some(&[100]), &t), Ownership::Owned);
        assert_eq!(
            decide(ROOT, Some(&[102]), &t),
            Ownership::Owned,
            "a shim's grandchild may be the real binder"
        );
        assert_eq!(decide(ROOT, Some(&[100, 102]), &t), Ownership::Owned);
    }
    #[test]
    fn foreign_listener_or_nobody_is_refused() {
        let t = [e(100, 1, Some(1000)), e(200, 1, Some(900))];
        assert_eq!(decide(ROOT, Some(&[200]), &t), Ownership::NotOwned);
        assert_eq!(
            decide(ROOT, Some(&[100, 200]), &t),
            Ownership::NotOwned,
            "ALL listeners must be ours"
        );
        assert_eq!(decide(ROOT, Some(&[]), &t), Ownership::NotOwned);
        assert_eq!(decide(ROOT, None, &t), Ownership::Unknown);
    }
    #[test]
    fn recycled_root_pid_is_not_the_process_we_started() {
        let t = [e(100, 1, Some(5000))]; // pid 100 now belongs to a newer process
        assert_eq!(decide(ROOT, Some(&[100]), &t), Ownership::NotOwned);
        assert_eq!(
            decide(ROOT, Some(&[100]), &[]),
            Ownership::NotOwned,
            "root gone"
        );
        assert_eq!(
            decide(ROOT, Some(&[100]), &[e(100, 1, None)]),
            Ownership::NotOwned,
            "creation time unreadable"
        );
    }
    #[test]
    fn reparented_stale_link_is_excluded() {
        // pid 300 started at 500 (before our root existed) and its recorded parent pid is 100, which was recycled for our root later.
        let t = [e(100, 1, Some(1000)), e(300, 100, Some(500))];
        assert_eq!(decide(ROOT, Some(&[300]), &t), Ownership::NotOwned);
        // a child with unreadable creation time is never trusted
        assert_eq!(
            decide(
                ROOT,
                Some(&[301]),
                &[e(100, 1, Some(1000)), e(301, 100, None)]
            ),
            Ownership::NotOwned
        );
    }
    #[test]
    fn cycles_terminate() {
        let t = [
            e(100, 102, Some(1000)),
            e(101, 100, Some(1001)),
            e(102, 101, Some(1002)),
        ];
        assert_eq!(decide(ROOT, Some(&[102]), &t), Ownership::Owned);
    }
}
