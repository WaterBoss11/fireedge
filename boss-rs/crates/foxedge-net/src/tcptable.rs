//! Parser for a `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_LISTENER)` buffer, kept free of OS calls so it is tested on every platform.
//! Rows are NOT filtered by `dwState` (some Windows builds report 0 / odd states here); the table already holds listeners only.
use std::collections::BTreeSet;

/// Owning pids of the listeners on `port`. IPv4 rows are 24 bytes (port at 8, pid at 20); IPv6 rows are 56 bytes (port at 20, pid at 52).
pub fn parse_listener_rows(raw: &[u8], port: u16, v6: bool) -> BTreeSet<u32> {
    let (size, port_at, pid_at) = if v6 {
        (56usize, 20usize, 52usize)
    } else {
        (24, 8, 20)
    };
    let mut pids = BTreeSet::new();
    let word = |at: usize| {
        raw.get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let Some(count) = word(0) else { return pids };
    for i in 0..count as usize {
        let base = 4 + i * size;
        if base + size > raw.len() {
            break;
        }
        if let (Some(p), Some(pid)) = (word(base + port_at), word(base + pid_at))
            && u16::from_be((p & 0xFFFF) as u16) == port
        {
            pids.insert(pid);
        }
    }
    pids
}

#[cfg(test)]
mod tests {
    use super::*;
    fn table(rows: &[(u16, u32)], v6: bool) -> Vec<u8> {
        let size = if v6 { 56 } else { 24 };
        let (port_at, pid_at) = if v6 { (20, 52) } else { (8, 20) };
        let mut raw = (rows.len() as u32).to_le_bytes().to_vec();
        for (port, pid) in rows {
            let mut row = vec![0u8; size];
            row[port_at..port_at + 4].copy_from_slice(&(u32::from(port.to_be())).to_le_bytes());
            row[pid_at..pid_at + 4].copy_from_slice(&pid.to_le_bytes());
            raw.extend(row);
        }
        raw
    }
    #[test]
    fn finds_pids_for_the_port_in_both_families() {
        assert_eq!(
            parse_listener_rows(
                &table(&[(9150, 11), (80, 12), (9150, 13)], false),
                9150,
                false
            ),
            BTreeSet::from([11, 13])
        );
        assert_eq!(
            parse_listener_rows(&table(&[(9150, 21)], true), 9150, true),
            BTreeSet::from([21])
        );
        assert!(parse_listener_rows(&table(&[(9150, 11)], false), 9151, false).is_empty());
    }
    #[test]
    fn truncated_or_empty_buffers_never_panic() {
        assert!(parse_listener_rows(&[], 1, false).is_empty());
        let mut raw = table(&[(9150, 1), (9150, 2)], false);
        raw.truncate(raw.len() - 5);
        assert_eq!(parse_listener_rows(&raw, 9150, false), BTreeSet::from([1]));
        assert!(parse_listener_rows(&u32::MAX.to_le_bytes(), 1, true).is_empty());
    }
}
