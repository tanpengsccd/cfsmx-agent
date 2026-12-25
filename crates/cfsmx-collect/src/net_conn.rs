//! Cross-platform active TCP/UDP socket counter.

/// Snapshot of active TCP and UDP sockets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketCounts {
    /// Active TCP sockets (IPv4 + IPv6).
    pub tcp: u32,
    /// Active UDP sockets (IPv4 + IPv6).
    pub udp: u32,
}

/// Counts data lines in a Linux `/proc/net/{tcp,tcp6,udp,udp6}` table (excluding header).
#[must_use]
pub fn count_proc_net_lines(content: &str) -> u32 {
    content
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .count() as u32
}

/// Collects active TCP and UDP connection counts for the current OS.
#[must_use]
pub fn collect_socket_counts() -> SocketCounts {
    collect_platform_sockets()
}

#[cfg(target_os = "linux")]
fn collect_platform_sockets() -> SocketCounts {
    let tcp4 = std::fs::read_to_string("/proc/net/tcp")
        .map(|s| count_proc_net_lines(&s))
        .unwrap_or(0);
    let tcp6 = std::fs::read_to_string("/proc/net/tcp6")
        .map(|s| count_proc_net_lines(&s))
        .unwrap_or(0);
    let udp4 = std::fs::read_to_string("/proc/net/udp")
        .map(|s| count_proc_net_lines(&s))
        .unwrap_or(0);
    let udp6 = std::fs::read_to_string("/proc/net/udp6")
        .map(|s| count_proc_net_lines(&s))
        .unwrap_or(0);
    SocketCounts {
        tcp: tcp4.saturating_add(tcp6),
        udp: udp4.saturating_add(udp6),
    }
}

#[cfg(target_os = "macos")]
fn collect_platform_sockets() -> SocketCounts {
    let output = std::process::Command::new("netstat").args(["-an"]).output();
    let Ok(out) = output else {
        return SocketCounts::default();
    };
    if !out.status.success() {
        return SocketCounts::default();
    }
    parse_netstat_output(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(target_os = "windows")]
fn collect_platform_sockets() -> SocketCounts {
    let output = std::process::Command::new("netstat")
        .args(["-ano"])
        .output();
    let Ok(out) = output else {
        return SocketCounts::default();
    };
    if !out.status.success() {
        return SocketCounts::default();
    }
    parse_netstat_output(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn collect_platform_sockets() -> SocketCounts {
    SocketCounts::default()
}

/// Parses `netstat` stdout lines on macOS/Windows into TCP and UDP counts.
#[must_use]
pub fn parse_netstat_output(text: &str) -> SocketCounts {
    let mut tcp = 0u32;
    let mut udp = 0u32;
    for line in text.lines() {
        let proto = line
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if proto.starts_with("tcp") {
            tcp = tcp.saturating_add(1);
        } else if proto.starts_with("udp") {
            udp = udp.saturating_add(1);
        }
    }
    SocketCounts { tcp, udp }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_proc_net_table_entries() {
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue\n   0: 0100007F:0035 00000000:0000 0A 00000000:00000000\n   1: 00000000:0016 00000000:0000 0A 00000000:00000000\n";
        assert_eq!(count_proc_net_lines(sample), 2);
    }

    #[test]
    fn counts_netstat_entries() {
        let sample = "Proto Local Address Foreign Address State\n  TCP 127.0.0.1:8080 0.0.0.0:0 LISTENING\n  tcp6 ::1.443 *.* LISTEN\n  UDP 0.0.0.0:53 *:*\n";
        let counts = parse_netstat_output(sample);
        assert_eq!(counts.tcp, 2);
        assert_eq!(counts.udp, 1);
    }
}
