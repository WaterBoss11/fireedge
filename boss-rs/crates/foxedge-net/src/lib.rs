//! Network safety: which process owns a loopback listener, exclusive loopback binds, and the Arti config generator.
//! `unsafe` exists only in `windows.rs` (iphlpapi/ToolHelp32/process-times/registry FFI) and `job.rs` (Job Object FFI), each block with a `// SAFETY:` comment.
#![cfg_attr(not(windows), forbid(unsafe_code))]

pub mod arti;
pub mod bind;
pub mod gpo;
pub mod job;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod ownership;
pub mod tcptable;
#[cfg(windows)]
pub mod windows;

pub use ownership::{Ownership, ProcEntry, ProcId};

/// Live check on this machine: is EVERY TCP listener on `port` held by `root` (or a descendant created after it)?
/// `Unknown` on platforms/lookup failures that cannot be proven (macOS today); callers must treat `Unknown` like a refusal unless they have another proof.
pub fn listener_owned_by(root: ProcId, port: u16) -> Ownership {
    #[cfg(target_os = "linux")]
    {
        linux::listener_owned_by(root, port, std::path::Path::new("/proc"))
    }
    #[cfg(windows)]
    {
        windows::listener_owned_by(root, port)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (root, port);
        Ownership::Unknown
    }
}

/// What the OS says about `pid` right now. `Unknown` is returned wherever absence cannot be told from "not allowed to look" (callers stay conservative).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    Gone,
    Known(u64),
    Unknown,
}

pub fn identity(pid: u32) -> Identity {
    #[cfg(target_os = "linux")]
    {
        let root = std::path::Path::new("/proc");
        match linux::identity_of(pid, root) {
            Some(id) => Identity::Known(id.created),
            None if root.join(pid.to_string()).exists() => Identity::Unknown,
            None => Identity::Gone,
        }
    }
    #[cfg(windows)]
    {
        match windows::identity_of(pid) {
            Some(id) => Identity::Known(id.created),
            None if windows::process_table().iter().any(|e| e.pid == pid) => Identity::Unknown,
            None => Identity::Gone,
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        // No creation time here (macOS has no /proc), but "no such process" is still a certain answer: a dead session is then swept like on
        // Linux. Anything else (alive, or not ours to signal) stays Unknown, which the sweep treats as possibly running (fail closed).
        match i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            Some(p) => match rustix::process::test_kill_process(p) {
                Err(rustix::io::Errno::SRCH) => Identity::Gone,
                _ => Identity::Unknown,
            },
            None => Identity::Unknown,
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        Identity::Unknown
    }
}
