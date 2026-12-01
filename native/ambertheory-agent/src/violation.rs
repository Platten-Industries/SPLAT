// Structured kernel -EPERM violation event representation.
// Deserialized directly from the BPF-LSM ringbuffer.

use serde::{Deserialize, Serialize};

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct RawViolationEvent {
    pub cgroup_id: u64,
    pub ktime_ns: u64,
    pub seq: u64,
    pub pid: u32,
    pub hook: u32,
    pub detail: u32,
    pub comm: [u8; 16],
}

// Mirrors `struct violation_event` in lease_lsm.bpf.c: 8 + 8 + 8 + 4 + 4 + 4 + 16 = 52, padded to
// 56 by the u64s' alignment. The drain casts the ring buffer record straight to this type, so a
// layout that drifted would read the pid out of the hook and never say so. The lease keys already
// fail the build this way; this was the one struct crossing that boundary that did not.
/// Mirrors HOOK_EXPIRED_FLAG in the program: the denial came from an expired lease, not its rules.
pub const HOOK_EXPIRED_FLAG: u32 = 0x100;

/// The highest hook number the program reports, HOOK_ACCEPT. Bound to the program's own enum by a
/// test, because a hook missing from here is one whose per-hook count is never read or deleted.
pub const HIGHEST_HOOK: u32 = 18;

/// The hooks whose refusal a passed deadline can cause, and which then carry HOOK_EXPIRED_FLAG:
/// exec, open, connect and sendmsg. Every other hook decides the same before and after expiry.
const HIGHEST_EXPIRING_HOOK: u32 = 4;

/// Every hook word a denial record can carry.
pub fn reported_hooks() -> impl Iterator<Item = u32> {
    (1..=HIGHEST_HOOK).chain((1..=HIGHEST_EXPIRING_HOOK).map(|hook| hook | HOOK_EXPIRED_FLAG))
}

const _: () = assert!(std::mem::size_of::<RawViolationEvent>() == 56);
const _: () = assert!(std::mem::align_of::<RawViolationEvent>() == 8);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViolationEvent {
    pub cgroup_id: u64,
    pub pid: u32,
    pub hook: u32,
    pub detail: u64,
    pub detail_text: String,
    pub comm: String,
    /// The daemon's wall clock when the record was drained, milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    /// The kernel's monotonic clock at the denial itself, nanoseconds since boot.
    pub ktime_ns: u64,
    /// The denial's number, taken before the record was reserved: a number never seen was dropped.
    pub seq: u64,
}

impl ViolationEvent {
    pub fn from_raw(raw: &RawViolationEvent) -> Self {
        let comm_len = raw.comm.iter().position(|&b| b == 0).unwrap_or(16);
        let comm = String::from_utf8_lossy(&raw.comm[0..comm_len]).to_string();

        // HOOK_EXPIRED_FLAG in the program: refused because the lease's deadline had passed, whatever
        // its rules allowed. The kernel enforces that even while no daemon is alive to reap it.
        let expired_hook = match raw.hook & !HOOK_EXPIRED_FLAG {
            1 => "bprm_check_security",
            2 => "file_open",
            3 => "socket_connect",
            4 => "socket_sendmsg",
            _ => "unknown hook",
        };
        let detail_text = match raw.hook {
            h if h & HOOK_EXPIRED_FLAG != 0 => format!("{expired_hook}: denied because the lease had expired"),
            1 => format!("bprm_check_security: denied execution of unleased binary (inode {})", raw.detail),
            2 => format!("file_open: denied access to protected sensitive file (inode {})", raw.detail),
            // The hook reports 0 for an IPv6 destination, which it denies without an address to name;
            // an IPv4 connect to 0.0.0.0 reports the same word, so the text says both rather than
            // rendering a v6 denial as a v4 address nobody dialled.
            3 if raw.detail == 0 => "socket_connect: denied outbound network connection (IPv6 destination, or IPv4 0.0.0.0)".to_string(),
            3 => format!("socket_connect: denied outbound network connection to unapproved IPv4 {}", be_u32_to_ipv4(raw.detail)),
            // Every named destination the hook could not judge as an IPv4 endpoint arrives as 0.
            4 if raw.detail == 0 => "socket_sendmsg: denied outbound datagram (its destination is not an IPv4 endpoint: IPv6, another address family, or an address too short or unreadable)".to_string(),
            4 => format!("socket_sendmsg: denied outbound datagram to unapproved IPv4 {}", be_u32_to_ipv4(raw.detail)),
            // The task hooks report the target's tgid, so the ledger names whom the lease reached for.
            // The kernel never marks these expired: the rule is the same before and after a deadline.
            5 => format!("ptrace_access_check: denied inspecting a task outside the lease (target pid {})", raw.detail),
            6 => format!("task_kill: denied signalling a task outside the lease (target pid {})", raw.detail),
            7 => format!("task_setscheduler: denied rescheduling a task outside the lease (target pid {})", raw.detail),
            8 => format!("task_setnice: denied renicing a task outside the lease (target pid {})", raw.detail),
            9 => format!("task_setioprio: denied changing the I/O priority of a task outside the lease (target pid {})", raw.detail),
            10 => format!("task_setrlimit: denied changing the limits of a task outside the lease (target pid {})", raw.detail),
            // Filed under the lease involved. `pid` and `comm` are the refused caller, which is a host
            // process when something outside reached in, so the text cannot say which side acted.
            11 => format!("unix_stream_connect: denied an AF_UNIX connection across the lease boundary (peer socket inode {})", raw.detail),
            12 => format!("unix_may_send: denied an AF_UNIX datagram across the lease boundary (peer socket inode {})", raw.detail),
            13 => format!("socket_create: denied an AF_NETLINK socket inside the lease (protocol {})", raw.detail),
            // Every other socket outside AF_UNIX, TCP and UDP. The kernel packs both numbers into
            // the one word, as protocol << 16 | family.
            14 => format!("socket_create: denied a socket of a kind no lease may create (family {}, protocol {})",
                          raw.detail & 0xffff, raw.detail >> 16),
            15 => "userns_create: denied creating a user namespace inside the lease".to_string(),
            // The port arrives as bind() was given it, in network byte order.
            16 => format!("socket_bind: denied binding an IPv4 or IPv6 socket to a port the lease chose (port {})",
                          u16::from_be(raw.detail as u16)),
            17 => format!("socket_listen: denied listening for inbound connections inside the lease ({})", ip_family(raw.detail)),
            18 => format!("socket_accept: denied accepting an inbound connection inside the lease ({})", ip_family(raw.detail)),
            _ => format!("unspecified kernel hook violation (hook {}, detail {})", raw.hook, raw.detail),
        };

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        Self {
            cgroup_id: raw.cgroup_id,
            pid: raw.pid,
            hook: raw.hook,
            detail: raw.detail as u64,
            detail_text,
            comm,
            timestamp_ms: now,
            ktime_ns: raw.ktime_ns,
            seq: raw.seq,
        }
    }
}

/// The socket family the listen and accept hooks report: AF_INET or AF_INET6, the only two they refuse.
fn ip_family(family: u32) -> String {
    match family {
        2 => "IPv4".to_string(),
        10 => "IPv6".to_string(),
        other => format!("family {other}"),
    }
}

/// Renders the raw `sin_addr.s_addr` word the kernel reports back into dotted quad.
///
/// Must mirror [`ipv4_to_be_u32`] exactly: the octets sit in memory order, so they are read with
/// `to_ne_bytes`. Using `to_be_bytes` here reversed them on a little-endian host, and the denial of
/// 127.0.0.1 was recorded as "1.0.0.127" — in the audit ledger, which is the one place a wrong
/// address is worst. 1.1.1.1 hid it, being a byte-palindrome.
pub fn be_u32_to_ipv4(be: u32) -> String {
    let b = be.to_ne_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

pub fn ipv4_to_be_u32(s: &str) -> anyhow::Result<u32> {
    let parts: Vec<u8> = s.split('.')
        .map(|p| p.parse::<u8>())
        .collect::<Result<_, _>>()
        .map_err(|_| anyhow::anyhow!("invalid IPv4 address: {s}"))?;
    if parts.len() != 4 {
        anyhow::bail!("invalid IPv4 address: {s}");
    }
    // No byte swap. The BPF program reads sin_addr.s_addr straight out of the sockaddr, where the
    // address already sits in network order, and keys the map on that raw u32. Reading those bytes
    // on a little-endian host yields 127.0.0.1 as 0x0100007F. The `.to_be()` that used to be here
    // produced 0x7F000001 instead, so the seeded allow-list never matched what the kernel looked up
    // and EVERY destination was refused - including the one the lease existed to permit.
    //
    // Third instance of the same failure in this codebase: userspace and kernel disagreeing about an
    // encoding, with nothing comparing the two. See kernel_dev_from_st_dev in lease.rs for the first.
    Ok(u32::from_ne_bytes([parts[0], parts[1], parts[2], parts[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned to the values the kernel actually reported on 2026-09-03. The daemon denied its own
    /// permitted destination because it seeded 0x7F000001 while the ringbuf reported 0x0100007F for
    /// the same address — the byte order the BPF program keys on.
    #[test]
    fn ipv4_matches_the_raw_sockaddr_byte_order() {
        assert_eq!(ipv4_to_be_u32("127.0.0.1").unwrap(), 16_777_343); // 0x0100007F
        assert_eq!(ipv4_to_be_u32("1.1.1.1").unwrap(), 16_843_009); // 0x01010101
    }

    /// The daemon and the canary must agree; they load the same BPF program, so a divergence here
    /// means one of them silently enforces a different policy than the other.
    #[test]
    fn encoding_is_the_raw_octet_order_not_the_swapped_one() {
        let v = ipv4_to_be_u32("127.0.0.1").unwrap();
        assert_eq!(v.to_ne_bytes(), [127, 0, 0, 1], "octets must survive in memory order");
        assert_ne!(v, 2_130_706_433, "0x7F000001 is the swapped form the kernel never looks up");
    }

    /// The formatter and the parser must be inverses. They were not: a denial of 127.0.0.1 was
    /// written into the ledger as "1.0.0.127".
    #[test]
    fn rendering_round_trips_with_parsing() {
        for addr in ["127.0.0.1", "1.1.1.1", "10.20.30.40", "8.8.8.8"] {
            let raw = ipv4_to_be_u32(addr).unwrap();
            assert_eq!(be_u32_to_ipv4(raw), addr, "{addr} must survive parse then render");
        }
    }

    /// A denial an expired lease caused says so, rather than reading as a rule the lease broke: past
    /// its deadline the kernel refuses everything, including what the lease had allowed.
    #[test]
    fn a_denial_from_an_expired_lease_says_the_lease_expired() {
        let raw = RawViolationEvent {
            cgroup_id: 7,
            ktime_ns: 1,
            seq: 2,
            pid: 3,
            hook: 3 | HOOK_EXPIRED_FLAG,
            detail: 0,
            comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
        };
        let event = ViolationEvent::from_raw(&raw);
        assert!(event.detail_text.contains("socket_connect"), "{}", event.detail_text);
        assert!(event.detail_text.contains("expired"), "{}", event.detail_text);
        assert!(!event.detail_text.contains("0.0.0.0"), "{}", event.detail_text);
    }

    /// A datagram denial is not a connect denial, and reads as itself: the two hooks catch different
    /// syscalls and an operator reading the ledger has to be able to tell which one fired.
    #[test]
    fn a_datagram_denial_names_the_hook_that_made_it() {
        let raw = RawViolationEvent {
            cgroup_id: 7,
            ktime_ns: 1,
            seq: 2,
            pid: 3,
            hook: 4,
            detail: ipv4_to_be_u32("1.1.1.1").unwrap(),
            comm: *b"dig\0\0\0\0\0\0\0\0\0\0\0\0\0",
        };
        let event = ViolationEvent::from_raw(&raw);
        assert!(event.detail_text.contains("socket_sendmsg"), "{}", event.detail_text);
        assert!(event.detail_text.contains("1.1.1.1"), "{}", event.detail_text);
        assert!(!event.detail_text.contains("unspecified"), "{}", event.detail_text);
    }

    /// An IPv6 denial reaches the ring buffer with detail 0, which the old text rendered as a denial
    /// of "0.0.0.0" - an IPv4 address nobody dialled, in the ledger.
    #[test]
    fn a_detail_of_zero_on_the_connect_hook_is_not_rendered_as_an_ipv4_address() {
        let raw = RawViolationEvent {
            cgroup_id: 7,
            ktime_ns: 1_000,
            seq: 9,
            pid: 1,
            hook: 3,
            detail: 0,
            comm: *b"curl\0\0\0\0\0\0\0\0\0\0\0\0",
        };
        let event = ViolationEvent::from_raw(&raw);
        assert!(event.detail_text.contains("IPv6"), "{}", event.detail_text);
        assert!(!event.detail_text.contains("unapproved IPv4 0.0.0.0"), "{}", event.detail_text);
        assert_eq!(event.comm, "curl");
        assert_eq!((event.ktime_ns, event.seq), (1_000, 9), "the kernel's clock and number survive the decode");
    }

    /// Each cross-lease hook reads as itself and names the task it was refused, never as an
    /// unspecified hook or an address: the detail word is a pid for these, not an inode or an IPv4.
    #[test]
    fn a_cross_lease_denial_names_its_hook_and_the_target_pid() {
        let texts: Vec<String> = (5..=10).map(|hook| {
            let raw = RawViolationEvent {
                cgroup_id: 7, ktime_ns: 1, seq: 2, pid: 3, hook, detail: 4242,
                comm: *b"python3\0\0\0\0\0\0\0\0\0",
            };
            ViolationEvent::from_raw(&raw).detail_text
        }).collect();
        for text in &texts {
            assert!(text.contains("outside the lease") && text.contains("target pid 4242"), "{text}");
            assert!(!text.contains("unspecified") && !text.contains("IPv4") && !text.contains("expired"), "{text}");
        }
        assert!(texts[0].starts_with("ptrace_access_check") && texts[1].starts_with("task_kill"), "{texts:?}");
        let distinct: std::collections::BTreeSet<_> = texts.iter().collect();
        assert_eq!(distinct.len(), 6, "{texts:?}");
    }

    /// The local-IPC hooks name themselves and their own detail word: a socket inode or a netlink
    /// protocol, never a target pid, and never which side acted, which the record does not carry.
    #[test]
    fn a_local_ipc_denial_names_its_hook_and_its_own_detail() {
        let text = |hook| ViolationEvent::from_raw(&RawViolationEvent {
            cgroup_id: 7, ktime_ns: 1, seq: 2, pid: 3, hook, detail: 4242,
            comm: *b"python3\0\0\0\0\0\0\0\0\0",
        }).detail_text;
        let (connect, send, netlink) = (text(11), text(12), text(13));
        assert!(connect.starts_with("unix_stream_connect") && connect.contains("peer socket inode 4242"), "{connect}");
        assert!(send.starts_with("unix_may_send") && send.contains("peer socket inode 4242"), "{send}");
        assert!(netlink.starts_with("socket_create") && netlink.contains("protocol 4242"), "{netlink}");
        for text in [&connect, &send, &netlink] {
            assert!(!text.contains("unspecified") && !text.contains("target pid") && !text.contains("expired"), "{text}");
        }
    }

    /// The 2026-11-19 hooks read as themselves, and each decodes its own detail word: a family and
    /// protocol packed together, a port in network order, a family, or nothing.
    #[test]
    fn a_socket_shape_or_namespace_denial_names_its_hook_and_decodes_its_detail() {
        let text = |hook, detail| ViolationEvent::from_raw(&RawViolationEvent {
            cgroup_id: 7, ktime_ns: 1, seq: 2, pid: 3, hook, detail,
            comm: *b"python3\0\0\0\0\0\0\0\0\0",
        }).detail_text;
        // AF_VSOCK is 40; SCTP is protocol 132 on AF_INET.
        let (vsock, sctp) = (text(14, 40), text(14, (132 << 16) | 2));
        assert!(vsock.starts_with("socket_create") && vsock.contains("family 40, protocol 0"), "{vsock}");
        assert!(sctp.contains("family 2, protocol 132"), "{sctp}");
        assert!(text(15, 0).starts_with("userns_create"));
        let bind = text(16, u32::from(8080u16.to_be()));
        assert!(bind.starts_with("socket_bind") && bind.contains("port 8080"), "{bind}");
        let (listen, accept) = (text(17, 2), text(18, 10));
        assert!(listen.starts_with("socket_listen") && listen.contains("IPv4"), "{listen}");
        assert!(accept.starts_with("socket_accept") && accept.contains("IPv6"), "{accept}");
        for hook in 14..=18 {
            let said = text(hook, 2);
            assert!(!said.contains("unspecified") && !said.contains("expired") && !said.contains("target pid"), "{said}");
        }
    }

    /// The daemon reads and deletes a lease's per-hook counts by asking for each hook word in turn,
    /// so the words it asks for must be exactly the ones the program can write. Read from the program.
    #[test]
    fn the_hook_words_the_daemon_asks_for_are_the_ones_the_program_reports() {
        let source = include_str!("bpf/lease_lsm.bpf.c");
        let body = source.split("enum ambertheory_hook {").nth(1).and_then(|rest| rest.split('}').next()).expect("enum ambertheory_hook");
        let value_of = |name: &str| -> u32 {
            let rest = body.split(&format!("{name} =")).nth(1).unwrap_or_else(|| panic!("{name} is not in the enum"));
            rest.trim_start().split(',').next().unwrap().trim().parse().unwrap()
        };
        let names: Vec<&str> = body.split(|c: char| !(c.is_ascii_uppercase() || c == '_'))
            .filter(|word| word.starts_with("HOOK_")).collect();
        let numbered: std::collections::BTreeSet<u32> = names.iter().map(|name| value_of(name)).collect();
        assert_eq!(numbered, (1..=HIGHEST_HOOK).collect(), "{names:?}");

        // The hooks an expired lease is refused on, found where the program sets the flag.
        // Every piece but the last ends in the hook the flag is being set on.
        let pieces: Vec<&str> = source.split("| HOOK_EXPIRED_FLAG").collect();
        let expiring: std::collections::BTreeSet<u32> = pieces[..pieces.len() - 1].iter()
            .map(|before| value_of(before.rsplit(|c: char| !(c.is_ascii_uppercase() || c == '_')).find(|w| !w.is_empty()).unwrap()))
            .collect();
        assert_eq!(expiring, (1..=HIGHEST_EXPIRING_HOOK).collect());

        let asked: Vec<u32> = reported_hooks().collect();
        assert_eq!(asked.len(), (HIGHEST_HOOK + HIGHEST_EXPIRING_HOOK) as usize);
        assert!(asked.contains(&HIGHEST_HOOK) && asked.contains(&(3 | HOOK_EXPIRED_FLAG)) && !asked.contains(&(5 | HOOK_EXPIRED_FLAG)));
    }

    #[test]
    fn rejects_malformed_addresses() {
        assert!(ipv4_to_be_u32("1.2.3").is_err());
        assert!(ipv4_to_be_u32("300.1.1.1").is_err());
    }
}
