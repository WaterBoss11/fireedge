//! Windows collectors. This module holds the crate's only `unsafe` code: iphlpapi `GetExtendedTcpTable`, ToolHelp32 snapshots and
//! `GetProcessTimes`. Every block states its invariants in a `// SAFETY:` comment.
use crate::ownership::{self, Ownership, ProcEntry, ProcId};
use crate::tcptable::parse_listener_rows;
use std::collections::BTreeSet;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegCloseKey,
    RegOpenKeyExW,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// Pids listening on `port` (IPv4 and IPv6), or `None` if the table cannot be read.
pub fn listener_pids(port: u16) -> Option<Vec<u32>> {
    let mut all = BTreeSet::new();
    for (family, v6) in [(AF_INET as u32, false), (AF_INET6 as u32, true)] {
        let mut size: u32 = 0;
        let mut buffer: Vec<u8> = Vec::new();
        let mut done = false;
        for _ in 0..6 {
            let ptr = if buffer.is_empty() {
                std::ptr::null_mut()
            } else {
                buffer.as_mut_ptr().cast()
            };
            // SAFETY: `ptr` is either null with `size == 0` (the documented size query) or points to `buffer`, a live allocation of at
            // least `size` bytes that the call may write; `size` is a valid, aligned out-pointer for the whole call.
            let result = unsafe {
                GetExtendedTcpTable(ptr, &mut size, 0, family, TCP_TABLE_OWNER_PID_LISTENER, 0)
            };
            if result == 0 {
                buffer.truncate(size as usize);
                done = true;
                break;
            }
            if result != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            buffer = vec![0u8; size as usize];
        }
        if !done {
            return None;
        }
        all.extend(parse_listener_rows(&buffer, port, v6));
    }
    Some(all.into_iter().collect())
}

/// Process creation time as a FILETIME (100 ns ticks since 1601), or `None` when the process cannot be opened (access denied, gone).
pub fn creation_time(pid: u32) -> Option<u64> {
    // SAFETY: plain FFI call with a valid access mask; a null handle means failure and is checked below.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exit, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: `handle` is a live process handle we own; the four out-pointers refer to distinct, valid FILETIME locals.
    let ok = unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) };
    // SAFETY: `handle` came from OpenProcess above and is closed exactly once.
    unsafe { CloseHandle(handle) };
    (ok != 0).then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// Every process with its parent pid and creation time, from a ToolHelp32 snapshot. Empty if the snapshot cannot be taken.
pub fn process_table() -> Vec<ProcEntry> {
    // SAFETY: plain FFI call; the returned handle is checked against INVALID_HANDLE_VALUE below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE || snapshot.is_null() {
        return Vec::new();
    }
    // SAFETY: PROCESSENTRY32W is plain-old-data; all-zero is a valid value, and dwSize is set before first use as the API requires.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut table = Vec::new();
    // SAFETY: `snapshot` is a live snapshot handle and `entry` a valid, correctly sized out-structure.
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) };
    while ok != 0 {
        table.push(ProcEntry {
            pid: entry.th32ProcessID,
            ppid: entry.th32ParentProcessID,
            created: creation_time(entry.th32ProcessID),
        });
        // SAFETY: same handle and structure as above.
        ok = unsafe { Process32NextW(snapshot, &mut entry) };
    }
    // SAFETY: `snapshot` came from CreateToolhelp32Snapshot and is closed exactly once.
    unsafe { CloseHandle(snapshot) };
    table
}

pub fn identity_of(pid: u32) -> Option<ProcId> {
    creation_time(pid).map(|created| ProcId { pid, created })
}

pub fn listener_owned_by(root: ProcId, port: u16) -> Ownership {
    ownership::decide(root, listener_pids(port).as_deref(), &process_table())
}

/// Does `hive` (HKLM or HKCU) hold the key `path`? Only "not found" counts as absent; access denied means it exists. Never reads values, never writes.
pub fn registry_key_exists(hive: &str, path: &str) -> bool {
    let root = if hive == "HKLM" {
        HKEY_LOCAL_MACHINE
    } else {
        HKEY_CURRENT_USER
    };
    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call, `key` is a valid out pointer, and the predefined root handle is always valid.
    let status =
        unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut key) };
    if status == 0 {
        // SAFETY: `key` was just opened successfully and is closed exactly once.
        unsafe { RegCloseKey(key) };
        return true;
    }
    status != 2 // ERROR_FILE_NOT_FOUND is the only "absent"; ERROR_ACCESS_DENIED (5) and anything else is treated as present
}
