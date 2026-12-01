use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::fd::{AsFd, OwnedFd};
use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use clap::Parser;
use libbpf_rs::{MapCore, MapFlags, MapHandle, RingBufferBuilder};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::{broadcast, mpsc};
use tracing::{error, info, warn};

mod admission;
mod admission_collect;
mod auth;
mod ceiling;
mod cgroup;
mod cow;
mod egress_proxy;
mod execution;
mod execution_policy;
mod handshake;
mod identities;
mod jail;
mod lease;
mod deadline;
mod outcome;
mod receipts;
mod pinning;
mod secret_memory;
mod secret_recovery;
mod secrets;
mod violation;
mod workload;
mod workspace;

/// The protocol this daemon speaks: its handshake, and the EXECUTE_TOOL envelope inside it.
///
/// Version 1 carried `arguments` as a single string, which the daemon then split on whitespace.
/// That is not a parse, it is a guess: MCP's run_code shipped `-c '<code>'` and the split handed
/// python the literal `'print(123)'` - a string expression that evaluates, prints nothing and
/// exits 0. Any argument containing a space tore in half. There is no way to repair a v1 request
/// here, because the information needed to split it correctly was destroyed before it was sent.
///
/// Version 2 fixed that, and put the token itself in every request - so a caller handed it to
/// whatever answered on this port, and while this daemon was not listening, anything in the guest
/// could. Version 3 opens each connection with a handshake in which both sides prove they hold the
/// token without sending it: see `open_session`.
const PROTOCOL_VERSION: u64 = 3;

/// Daemon-wide ceilings. A request may ask for less; it can never ask for more.
const MAX_MEMORY_BYTES_CEILING: u64 = 256 * 1024 * 1024;
const MAX_CPU_PERCENT_CEILING: u32 = 50;
const MAX_PIDS_CEILING: u32 = 100;

mod lease_lsm {
    include!(concat!(env!("OUT_DIR"), "/lease_lsm.skel.rs"));
}

use auth::PeerAuth;
use ceiling::Ceiling;
use cgroup::EphemeralCgroup;
use lease::{bytes_of, lease_map_keys, BpfMapSync, LeaseConfig, LeaseManager};
use violation::{RawViolationEvent, ViolationEvent};

/// Drops the calling (forked, pre-exec) process to an unprivileged identity.
///
/// Async-signal-safe: raw libc calls, no allocation and no locks, because this runs in the forked
/// child of a multithreaded process. Returning Err fails the spawn, so a tool whose privilege could
/// not be dropped never executes - the same fail-closed shape as the cgroup join above it.
fn drop_privileges(uid: u32, gid: u32) -> std::io::Result<()> {
    execution::no_new_privileges()?;
    unsafe {
        // A daemon that is not root forks a child that is not root, so the invariant already holds
        // and there is nothing to transition from - setgroups and setresuid would simply return
        // EPERM and refuse every spawn. The property being protected is "the workload is not root",
        // not "the workload is uid 65534".
        if libc::geteuid() != 0 && libc::getuid() != 0 {
            return Ok(());
        }

        // An empty bounding set: no exec can grant this workload a capability, file capabilities
        // included, whether or not no_new_privileges holds. The cross-lease hooks in
        // lease_lsm.bpf.c depend on it - perf_event_open() skips the ptrace check entirely for a
        // CAP_PERFMON caller. Dropping needs CAP_SETPCAP, so it happens before the uid changes.
        // EINVAL past the kernel's last capability is how the loop finds where that is.
        for cap in 0..64 {
            if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) == 0 {
                continue;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINVAL) && cap > 0 {
                break;
            }
            return Err(error);
        }
        if libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }

        // Supplementary groups survive setuid, so a workload could keep group membership the
        // target account never had. Clear them while still privileged enough to do so.
        if libc::setgroups(0, std::ptr::null()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::setresgid(gid, gid, gid) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // setresuid, not setuid: it sets the saved-set-user-id too, so the workload cannot call
        // seteuid(0) and climb back. A plain setuid from root does that as a side effect, but
        // being explicit is the difference between relying on it and stating it.
        if libc::setresuid(uid, uid, uid) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        // Verified here, by the process itself, and a mismatch refuses the exec. The daemon used to
        // read /proc/<pid>/status after the spawn and log if it found root: by then the tool was
        // running, and a tool that had already exited left a pid whose next owner was read instead.
        // All three ids of each kind, so neither a saved id nor a group is left to climb back through.
        let (mut real, mut effective, mut saved) = (0, 0, 0);
        if libc::getresuid(&mut real, &mut effective, &mut saved) != 0 || [real, effective, saved] != [uid; 3] {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
        if libc::getresgid(&mut real, &mut effective, &mut saved) != 0 || [real, effective, saved] != [gid; 3] {
            return Err(std::io::Error::from_raw_os_error(libc::EPERM));
        }
    }
    Ok(())
}

/// What a spawn fails with when the child was not in its lease's cgroup after joining it. An errno
/// nothing else on the way to exec returns, so the refusal can say what happened.
const NOT_IN_LEASE_CGROUP: i32 = libc::ENOTRECOVERABLE;

/// Refuses the exec unless the calling (forked, pre-exec) process is in the cgroup `expected` names,
/// as `/proc/self/cgroup` prints it. Async-signal-safe: raw calls and a buffer on the stack.
///
/// Every hook keys on the cgroup, so a tool outside it is unpoliced. The daemon used to look for the
/// child's pid in cgroup.procs after the spawn and only log when it was absent - and a tool that had
/// already exited is absent too, so the alarm fired on the fastest tools and stopped nothing. Asked
/// here, of the process itself and before it execs, the answer cannot be late or about another pid.
fn confirm_cgroup_membership(expected: &[u8]) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    let mut len = 0;
    unsafe {
        let fd = libc::open(c"/proc/self/cgroup".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        while len < buf.len() {
            let read = libc::read(fd, buf[len..].as_mut_ptr().cast(), buf.len() - len);
            if read < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                libc::close(fd);
                return Err(error);
            }
            if read == 0 {
                break;
            }
            len += read as usize;
        }
        libc::close(fd);
    }
    // "0::<path>" is the unified hierarchy's line; a v1 hierarchy mounted beside it has its own.
    let joined = buf[..len].split(|byte| *byte == b'\n').any(|line| line.strip_prefix(b"0::") == Some(expected));
    if joined { Ok(()) } else { Err(std::io::Error::from_raw_os_error(NOT_IN_LEASE_CGROUP)) }
}

/// Reads a JSON array of strings from a request, distinguishing "absent" from "empty".
///
/// That distinction is the whole point: an absent key means the caller expressed no policy and a
/// default applies, while an empty array means the caller explicitly permitted nothing. Collapsing
/// them would turn "deny everything" into "use the defaults".
fn string_list(v: &serde_json::Value, key: &str) -> Option<Vec<String>> {
    v.get(key)?
        .as_array()
        .and_then(|a| a.iter().map(|e| e.as_str().map(str::to_string)).collect())
}

/// A bound mission's receipt reservation, held from admission until its workload is spawned. Every
/// refusal in between used to `continue` past it, leaving the mission "pending" for the cache's
/// 24-hour retention: a lookup said it might be running, and a retry was refused as already
/// admitted. Dropping this releases it; a successful spawn disarms it, because from then on the
/// workload may have run and its outcome is owed.
struct UnspawnedReservation {
    store: receipts::Store,
    mission: String,
    context: String,
    armed: bool,
}

impl Drop for UnspawnedReservation {
    fn drop(&mut self) {
        if self.armed {
            if let Err(error) = self.store.release(&self.mission, &self.context) {
                warn!("Could not release the receipt reservation of a mission that never started: {error:#}");
            }
        }
    }
}

/// The lease's egress exactly as declared, or why it cannot be held: every address a dotted IPv4
/// quad and every port a whole number from 1 to 65535. Anything else used to vanish without a word.
/// The writer skipped an address that did not parse and a port past 65535, and a port past u32::MAX
/// wrapped into range on the way in (4294967376 became 80), so the lease in the kernel was not the
/// one the caller read back as granted. An absent key is the undeclared check's to refuse.
/// Whether the request states `key` at all. A JSON null is not a statement: the bridge serializes
/// the egress vocabulary a lease does not use as null, and that must read as the key's absence.
fn declared(parsed: &serde_json::Value, key: &str) -> bool {
    parsed.get(key).is_some_and(|value| !value.is_null())
}

/// The three fields that name the lease itself - whose it is, what it runs and where - or the ones
/// the request left out.
///
/// Each used to take a value this daemon chose: a mission called `default`, `/bin/sh` for the command
/// and `/tmp` for the working directory. A caller that omitted one was handed a shell, or a lease
/// filed under a name every other such caller shared, and read its request back as accepted. An
/// empty string is an omission too: it names nothing.
fn lease_identity(parsed: &serde_json::Value) -> std::result::Result<(&str, &str, &str), Vec<&'static str>> {
    fn named<'a>(parsed: &'a serde_json::Value, key: &str) -> Option<&'a str> {
        parsed.get(key).and_then(|v| v.as_str()).filter(|s| !s.is_empty())
    }
    let fields = ["missionId", "command", "workingDirectory"].map(|key| (key, named(parsed, key)));
    match fields {
        [(_, Some(mission)), (_, Some(command)), (_, Some(work_dir))] => Ok((mission, command, work_dir)),
        _ => Err(fields.iter().filter(|(_, value)| value.is_none()).map(|(key, _)| *key).collect()),
    }
}

/// Whether a lease may run in `work_dir` as it stands: an absolute path without `..` that IS the
/// directory it names, or why not. A workspace this daemon is about to make does not exist yet and
/// is judged by `workspace::is_mission_workspace` instead.
///
/// A directory that was not there used to send the tool to `/tmp` without a word. And a name that
/// reaches its directory through a symlink would have the ceiling approve one path while the jail
/// bound another, so the name must already be the directory's own.
fn existing_working_directory(work_dir: &str) -> std::result::Result<(), String> {
    let path = Path::new(work_dir);
    if !path.is_absolute() || path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return Err(format!("workingDirectory {work_dir:?} is not an absolute path without '..'"));
    }
    match std::fs::canonicalize(path) {
        Ok(real) if real != path => Err(format!(
            "workingDirectory {work_dir:?} is not the directory it names (it resolves to {}); name that directory itself",
            real.display()
        )),
        Ok(real) if !real.is_dir() => Err(format!("workingDirectory {work_dir:?} is not a directory")),
        Ok(_) => Ok(()),
        Err(_) => Err(format!(
            "workingDirectory {work_dir:?} does not exist on this guest. A lease runs where it was told to, never somewhere else instead"
        )),
    }
}

/// The lease's hostname rules, empty when it names none. Hostnames and pinned addresses are two
/// ways onto the network and a lease takes one: with both, the proxy's record of where the lease
/// went would be true and incomplete, which is the kind of receipt this path exists to prevent.
fn egress_host_declaration(
    parsed: &serde_json::Value,
    allow_network: bool,
) -> std::result::Result<Vec<egress_proxy::HostRule>, String> {
    if !declared(parsed, "allowedEgressHosts") {
        return Ok(Vec::new());
    }
    if !allow_network {
        return Err("allowedEgressHosts names hosts, but allowNetwork is false".into());
    }
    if declared(parsed, "allowedEgressIps") || declared(parsed, "allowedEgressPorts") {
        return Err("the lease names both allowedEgressHosts and pinned addresses; it may name one".into());
    }
    let entries = string_list(parsed, "allowedEgressHosts")
        .ok_or("allowedEgressHosts must be a list of host rules as strings")?;
    egress_proxy::parse_rules(&entries)
}

fn egress_declaration(parsed: &serde_json::Value) -> std::result::Result<(Vec<String>, Vec<u32>), String> {
    let ips = string_list(parsed, "allowedEgressIps")
        .ok_or("allowedEgressIps must be a list of IPv4 addresses as strings")?;
    if let Some(bad) = ips.iter().find(|ip| violation::ipv4_to_be_u32(ip).is_err()) {
        return Err(format!("allowedEgressIps entry {bad:?} is not a dotted IPv4 address"));
    }
    let mut ports = Vec::new();
    for entry in parsed.get("allowedEgressPorts").and_then(|v| v.as_array()).into_iter().flatten() {
        match entry.as_u64().filter(|port| (1..=65535).contains(port)) {
            Some(port) => ports.push(port as u32),
            None => return Err(format!("allowedEgressPorts entry {entry} is not a port from 1 to 65535")),
        }
    }
    Ok((ips, ports))
}

#[derive(Parser, Debug)]
#[command(author, version, about = "AmberTheory Layer-2 Resident eBPF Daemon")]
struct Args {
    // Loopback by default: this RPC executes leased processes, so it must never be reachable
    // beyond the host<->guest channel. WSL2 localhost-forwarding still reaches a guest 127.0.0.1
    // bind from the Windows host, whereas 0.0.0.0 exposes the containment control plane on the
    // guest's network interfaces - and on the LAN under mirrored-networking mode - as an
    // unauthenticated way to run commands inside the sandbox.
    #[arg(long, default_value = "127.0.0.1:50051")]
    listen: String,

    // The ONE switch that admits the daemon is not enforcing. Without it, a daemon that cannot
    // load its BPF-LSM programs exits instead of serving: a resident process that accepts
    // EXECUTE_TOOL while its hooks are absent is not a degraded sandbox, it is a remote shell that
    // reports containment it does not have.
    #[arg(long, default_value = "false")]
    mock_bpf: bool,

    /// Root-owned 0600 file holding the shared secret every EXECUTE_TOOL must present.
    ///
    /// Created on first run. There is no way to turn authentication off: a daemon that runs
    /// commands as root while treating "opened a loopback socket" as authority is not a sandbox.
    #[arg(long, default_value = "/etc/ambertheory/agent.token")]
    auth_token_file: String,

    /// Root-owned 0600 RSA key the daemon signs each lease's outcome with (roadmap 2.5).
    ///
    /// Created on first run. Unlike the auth token, a key that cannot be established is not fatal:
    /// the daemon goes on containing, its EXIT frames carry no signature, and the host records the
    /// outcome as unsigned. Containment and attribution are different promises, and losing the
    /// second is no reason to stop keeping the first.
    #[arg(long, default_value = outcome::DEFAULT_KEY_PATH)]
    outcome_key_file: String,

    /// Private durable cache for recovering signed bound outcomes after transport loss.
    #[arg(long, default_value = "/var/lib/ambertheory/receipts")]
    receipt_root: String,

    /// Legacy identity for mock execution; enforcing leases use the reserved per-lease pool.
    ///
    /// The daemon needs root to load BPF programs and write the cgroup tree; the WORKLOAD needs
    /// none of that. It used to inherit the daemon's uid 0, so every containment claim rested on
    /// three LSM hooks holding against a root process - with the cgroup controls, host mounts and
    /// every unprotected file still reachable underneath them.
    #[arg(long, default_value_t = 65534)]
    workload_uid: u32,

    /// Legacy mock-execution gid, excluded from the private lease identity pool.
    #[arg(long, default_value_t = 65534)]
    workload_gid: u32,

    /// The operator's ceiling on every lease: a root-owned policy that bounds what any request may
    /// name, whoever holds the token. Absent, or present and untrustworthy, the daemon refuses to
    /// start.
    #[arg(long, default_value = ceiling::DEFAULT_PATH)]
    policy_file: String,

    /// Where a governed mission's workspace is made when its lease asks for one (`ephemeralWorkspace`):
    /// the working directory must lie directly under this root, is created owned by the workload
    /// before the lease runs, and is removed when it ends. Nothing outside this root is ever created.
    #[arg(long, default_value = DEFAULT_MISSIONS_ROOT)]
    missions_root: String,

    /// Opt-in secret broker inside an existing root-owned 0700 directory. Never enabled in mock mode.
    #[arg(long)]
    secret_socket: Option<std::path::PathBuf>,

    /// Operator-reserved UID/GID range shared by ordinary leases and pending secret grants.
    #[arg(long = "lease-uid-start", visible_alias = "secret-uid-start", default_value_t = identities::DEFAULT_LEASE_UID_START)]
    secret_uid_start: u32,
    #[arg(long = "lease-uid-count", visible_alias = "secret-uid-count", default_value_t = identities::LEASE_CAPACITY)]
    secret_uid_count: u32,

    /// First of the 256 loopback ports the per-lease egress proxies listen on.
    #[arg(long = "egress-proxy-port-start", default_value_t = egress_proxy::DEFAULT_PORT_START,
        value_parser = clap::value_parser!(u16).range(1024..=65279))]
    egress_proxy_port_start: u16,

    /// Issue a grant using public binding metadata from this file and secret bytes from stdin.
    #[arg(long, requires = "secret_socket")]
    issue_secret: Option<std::path::PathBuf>,

    /// Experimental: a root-owned program that must approve each installed lease before its workload
    /// is spawned. It is told the cgroup and the exact key bytes this daemon wrote, reads the kernel's
    /// maps for itself, and admits with exit 0. Anything else - a refusal, a crash, a timeout - is a
    /// refusal. Absent, admission is unchanged. See private thesis section 8.4.2.
    #[arg(long)]
    admission_gate: Option<std::path::PathBuf>,

    /// Before each lease's workload is spawned, check inside the daemon that the programs deciding its
    /// hooks are this daemon's own and that the kernel's maps hold exactly the approved lease. `audit`
    /// records the verdict and admits; `enforce` refuses any mismatch and anything it cannot observe,
    /// which includes every approved scratch-execution grant, since the child writes that one. Off
    /// by default until a root run at a milestone has measured it.
    #[arg(long, value_enum, default_value_t = admission::AdmissionValidator::Off)]
    admission_validator: admission::AdmissionValidator,

    /// Thesis 8.4.3 only: make this daemon a consistently wrong writer, so the admission checks can be
    /// compared against it. `dev-encoding` keys inodes with the userspace st_dev (the 2026-09-03
    /// defect); `decoy-exec-map` writes exec grants to a map the enforcing program never reads.
    /// `dev-encoding` re-keys protected inodes too, so on a device whose major is not 0 or whose minor
    /// is 256 or more, those protections fail open. It needs a check that refuses: the gate, or the
    /// native validator enforcing.
    #[arg(long, value_parser = ["dev-encoding", "decoy-exec-map"])]
    research_fault: Option<String>,

    /// Ends every leased workload, then retires every kernel pin set this binary cannot reuse, and
    /// exits. For the step between installing a build whose kernel program changed and starting it:
    /// run it as root with the daemon stopped. That build will not start beside the old program's
    /// pins, and the old hooks have to go on policing their leases until those leases are gone, so
    /// this ends the leases first and unpins second. With nothing to retire it changes nothing.
    #[arg(long)]
    retire_stale_pins: bool,

    /// Probe only: start as though the violation monitor could not be established. The daemon
    /// must then refuse to start; the probe's control is this binary starting without the flag.
    #[arg(long, hide = true)]
    fault_no_violation_monitor: bool,
}

/// A research fault writes policy nobody asked for, and `dev-encoding` can leave protections open, so
/// a daemon running one must also run a check that refuses. Auditing records the damage and runs
/// the work anyway, which is not a check.
fn check_research_fault(args: &Args) -> Result<()> {
    if args.research_fault.is_some()
        && args.admission_gate.is_none()
        && args.admission_validator != admission::AdmissionValidator::Enforce
    {
        bail!("--research-fault needs a refusing admission check: --admission-gate, or --admission-validator enforce");
    }
    Ok(())
}

/// Starts the thread that drains the program's ring buffer into `tx`, for as long as the daemon
/// lives. Err when the buffer cannot be registered or mapped, or the thread cannot start.
fn start_violation_monitor(
    violations: &dyn MapCore,
    tx: broadcast::Sender<ViolationEvent>,
    fault_cannot_start: bool,
) -> Result<()> {
    if fault_cannot_start {
        bail!("--fault-no-violation-monitor was given");
    }
    let mut builder = RingBufferBuilder::new();
    builder
        .add(violations, move |data: &[u8]| {
            if data.len() >= std::mem::size_of::<RawViolationEvent>() {
                let raw = unsafe { &*(data.as_ptr() as *const RawViolationEvent) };
                let event = ViolationEvent::from_raw(raw);
                // The kernel's own stamp and number, not only the text: a denial made while no
                // daemon ran waits in the pinned ring buffer and is drained here after restart,
                // and this line is then the only record of when the kernel decided.
                info!("Kernel -EPERM violation (cgroup {}, hook {:#x}, ktime {} ns, seq {}): {}",
                      event.cgroup_id, event.hook, event.ktime_ns, event.seq, event.detail_text);
                let _ = tx.send(event);
            }
            0
        })
        .context("register the violations ring buffer")?;
    let ring = builder.build().context("map the violations ring buffer")?;
    // The drain must outlive every lease. This loop used to end on the first poll error, so one
    // EINTR - one signal - silently stopped every VIOLATION frame for the rest of the daemon's
    // life while the hooks went on denying: enforcement intact, evidence gone.
    std::thread::Builder::new()
        .name("ambertheory-violations".into())
        .spawn(move || loop {
            match ring.poll(Duration::from_millis(100)) {
                Ok(()) => {}
                Err(e) if e.kind() == libbpf_rs::ErrorKind::Interrupted => {}
                Err(e) => {
                    error!("Ring buffer poll failed: {e}; violations are delayed until it recovers.");
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        })
        .context("start the violation monitor thread")?;
    Ok(())
}

/// Held from the first policy-map write of a lease until its workload's exec has returned, and by
/// the reaper and the ordinary post-exit withdrawal. An admission check that reads the maps while
/// another lease's writes land would certify a state that was never the one the spawn ran under.
/// Error-path withdrawals in Drop handlers cannot take it (they are synchronous); they only remove
/// their own lease's keys, which a check scoped to another cgroup does not read as policy.
static MAP_WRITES: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());


/// Read the research authority's deadline before installation; never derive it from writer state.
fn research_approved_deadline(mission: &str) -> Result<u64> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if mission.is_empty() || mission.len() > 64 || !mission.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        bail!("invalid research mission identity");
    }
    let path = Path::new("/etc/ambertheory-842/approvals").join(format!("{mission}.json"));
    let file = std::fs::OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK).open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 || metadata.len() > 1_048_576 {
        bail!("research approval must be a bounded, root-owned regular file without group/other writes");
    }
    let mut bytes = Vec::new();
    file.take(1_048_577).read_to_end(&mut bytes)?;
    if bytes.len() > 1_048_576 { bail!("research approval exceeds size limit"); }
    let a: serde_json::Value = serde_json::from_slice(&bytes)?;
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    if a["missionId"].as_str() != Some(mission) || a["bootId"].as_str() != Some(boot.trim())
        || a["clock"].as_str() != Some("guest-boottime") {
        bail!("research approval identity or clock mismatch");
    }
    let start = a["approvedAtBootNs"].as_u64().context("missing approval start")?;
    let deadline = a["deadlineBootNs"].as_u64().context("missing approval deadline")?;
    let seconds = a["leaseDurationSeconds"].as_u64().context("missing approval duration")?;
    if !(5..=300).contains(&seconds) || start.checked_add(seconds * 1_000_000_000) != Some(deadline) {
        bail!("inconsistent approval lifetime");
    }
    let now = lease::boot_clock_ns()?;
    if start > now || deadline <= now {
        bail!("approval is not live on the guest clock");
    }
    Ok(deadline)
}

static EGRESS_PROXY_PORT_START: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
static ADMISSION_GATE: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// How long the gate may take. A gate that hangs holds MAP_WRITES, so it cannot be unbounded.
const ADMISSION_GATE_TIMEOUT: Duration = Duration::from_secs(30);

/// The native validator's mode and, unless audit mode could not read the kernel at startup, its
/// collector. Set once, before the listener starts.
static ADMISSION_VALIDATOR: std::sync::OnceLock<(admission::AdmissionValidator, Option<Arc<admission_collect::Collector>>)> =
    std::sync::OnceLock::new();

/// The validator reads under MAP_WRITES, so it is bounded as the gate is. A read that times out ends
/// on its blocking thread after the lock is released, which is harmless: it only reads.
const ADMISSION_VALIDATOR_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs the admission gate over one installed lease. Ok(decision) only on exit 0; the decision is the
/// gate's stdout, kept verbatim for the caller's record.
async fn run_admission_gate(gate: &Path, cgroup_id: u64, cgroup_path: &Path, mission_id: &str,
                            written: &serde_json::Value, deadline_ns: u64) -> Result<String> {
    let mut child = Command::new(gate)
        .arg("--cgroup-id").arg(cgroup_id.to_string())
        .arg("--cgroup-path").arg(cgroup_path)
        .arg("--mission-id").arg(mission_id)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn().with_context(|| format!("start admission gate {}", gate.display()))?;
    let mut stdin = child.stdin.take().context("admission gate stdin")?;
    stdin.write_all(&serde_json::to_vec(written)?).await?;
    drop(stdin);
    let output = tokio::time::timeout(ADMISSION_GATE_TIMEOUT, child.wait_with_output()).await
        .context("admission gate timed out")??;
    let decision = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !output.status.success() {
        bail!("admission gate refused ({}): {}", output.status, decision);
    }
    if lease::boot_clock_ns()? >= deadline_ns {
        bail!("approval expired before admission");
    }
    Ok(decision)
}

/// See `Args::missions_root`. The bridge's `LinuxLeaseSubstrate` names the same default.
const DEFAULT_MISSIONS_ROOT: &str = "/var/lib/ambertheory/missions";

/// What the daemon can actually observe about its own substrate.
///
/// Every field here used to be a hardcoded `true` in the HEALTH_RESPONSE, alongside a fixed kernel
/// string. The Windows health reader consumes these booleans and has no independent way to check
/// them, so the one signal that was supposed to say "containment is live" said it unconditionally.
struct SubstrateHealth {
    bpf_lsm_active: bool,
    cgroup_v2_active: bool,
    overlayfs_supported: bool,
    kernel_version: String,
}

impl SubstrateHealth {
    fn observe(enforcing: bool) -> Self {
        Self {
            // Not "the kernel supports BPF-LSM" but "this daemon has live map handles", which is
            // the only form of the claim a caller can act on.
            bpf_lsm_active: enforcing,
            cgroup_v2_active: Path::new("/sys/fs/cgroup/cgroup.controllers").exists(),
            overlayfs_supported: std::fs::read_to_string("/proc/filesystems")
                .map(|s| s.lines().any(|l| l.split_whitespace().last() == Some("overlay")))
                .unwrap_or(false),
            kernel_version: std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "unknown".to_string()),
        }
    }
}

/// Owned duplicates of the skeleton's lease maps.
///
/// The generated skeleton hands out `MapMut<'obj>`, which borrows the BPF object and so cannot be
/// stored in a struct that outlives it — the four E0106 errors this replaced. `MapHandle` owns a
/// dup'd file descriptor instead, freeing the lease driver from the skeleton's lifetime entirely.
/// No `Mutex` either: every `MapCore` operation takes `&self`, and the kernel serialises map
/// updates itself, so the lock only ever added contention and a poisoning failure mode.
struct LiveBpfSync {
    leased_cgroups: MapHandle,
    protected_inodes: MapHandle,
    allowed_exec_inodes: MapHandle,
    scratch_exec_devs: MapHandle,
    allowed_connect_ipv4: MapHandle,
    /// The program's two counters: the next sequence number, and the denials it could not record.
    counters: MapHandle,
    /// cgroup id -> denials the kernel counted for that lease. What an EXIT frame's claim of a
    /// complete receipt is measured against.
    violation_counts: MapHandle,
    /// (cgroup id, hook) -> the same denials by hook, which is what a receipt can still say of
    /// them once the ring buffer has dropped the records.
    violation_hook_counts: MapHandle,
}

/// Index of the dropped-denials word in the `counters` map; mirrors `COUNTER_DROPPED` in the program.
const COUNTER_DROPPED: u32 = 1;

impl BpfMapSync for LiveBpfSync {
    fn add_lease(&self, lease: &lease::ActiveLease) -> Result<()> {
        if self.scratch_exec_devs.lookup(&lease.cgroup_id.to_ne_bytes(), MapFlags::ANY)?.is_some() {
            bail!("stale scratch execution grant for cgroup {}", lease.cgroup_id);
        }

        let state = lease.kernel_state();
        self.leased_cgroups
            .update(&lease.cgroup_id.to_ne_bytes(), lease::bytes_of(&state), MapFlags::ANY)
            .context("update leased_cgroups")?;

        let keys = lease_map_keys(lease);

        for key in &keys.protected {
            self.protected_inodes
                .update(bytes_of(key), &[1u8], MapFlags::ANY) // <-- Clean, inline 1-byte set value!
                .context("update protected_inodes")?;
        }

        for key in &keys.allowed_exec {
            self.allowed_exec_inodes
                .update(bytes_of(key), &[1u8], MapFlags::ANY)
                .context("update allowed_exec_inodes")?;
        }

        for key in &keys.allowed_ipv4 {
            self.allowed_connect_ipv4
                .update(bytes_of(key), &[1u8], MapFlags::ANY)
                .context("update allowed_connect_ipv4")?;
        }

        Ok(())
    }

    fn remove_lease(&self, lease: &lease::ActiveLease) -> Result<()> {
        let _ = self.scratch_exec_devs.delete(&lease.cgroup_id.to_ne_bytes());
        // Teardown is best-effort by design: a key that is already gone is the desired end state,
        // and a revoke must not abort partway and leave the rest of the lease live in the kernel.
        // Scoped deletes: another lease holding the same resource keeps its own entry. The bare
        // resource key removed the shared one, so revoking A could unprotect a file B still had.
        let keys = lease_map_keys(lease);
        let _ = self.leased_cgroups.delete(&lease.cgroup_id.to_ne_bytes());
        for key in &keys.protected {
            let _ = self.protected_inodes.delete(bytes_of(key));
        }
        for key in &keys.allowed_exec {
            let _ = self.allowed_exec_inodes.delete(bytes_of(key));
        }
        for key in &keys.allowed_ipv4 {
            let _ = self.allowed_connect_ipv4.delete(bytes_of(key));
        }
        Ok(())
    }

    fn scratch_exec_map(&self) -> Result<OwnedFd> {
        self.scratch_exec_devs.as_fd().try_clone_to_owned().context("duplicate scratch execution map")
    }

    fn writer_map_ids(&self) -> serde_json::Value {
        let id = |m: &MapHandle| libbpf_rs::MapInfo::new(m.as_fd()).map(|i| i.info.id).ok();
        serde_json::json!({
            "leasedCgroups": id(&self.leased_cgroups),
            "protected": id(&self.protected_inodes),
            "allowedExec": id(&self.allowed_exec_inodes),
            "scratchExec": id(&self.scratch_exec_devs),
        })
    }

    fn dropped_events(&self) -> u64 {
        // A counter that cannot be read is reported as nothing dropped, and said so: the alternative,
        // failing the lease over a diagnostic, would refuse work the kernel is containing fine.
        match self.counters.lookup(&COUNTER_DROPPED.to_ne_bytes(), MapFlags::ANY) {
            Ok(Some(word)) if word.len() >= 8 => u64::from_ne_bytes(word[..8].try_into().unwrap_or([0; 8])),
            Ok(_) => 0,
            Err(e) => {
                warn!("Could not read the dropped-denials counter: {e}");
                0
            }
        }
    }

    fn violations_for(&self, cgroup_id: u64) -> Option<u64> {
        // A missing key is a lease the kernel has denied nothing to: zero, not unknown. A read that
        // FAILS is unknown, and says so by returning None - the EXIT frame then reports that it
        // could not check its own completeness rather than asserting it.
        match self.violation_counts.lookup(&cgroup_id.to_ne_bytes(), MapFlags::ANY) {
            Ok(Some(word)) if word.len() >= 8 => {
                Some(u64::from_ne_bytes(word[..8].try_into().unwrap_or([0; 8])))
            }
            Ok(Some(_)) => None,
            Ok(None) => Some(0),
            Err(e) => {
                warn!("Could not read the denial count for cgroup {cgroup_id}: {e}");
                None
            }
        }
    }

    fn violations_by_hook(&self, cgroup_id: u64) -> Option<std::collections::BTreeMap<u32, u64>> {
        // One lookup per hook word the program can write. A hash map has no "every key of this
        // cgroup", and a walk of all of it would be other leases' entries nearly throughout.
        let mut by_hook = std::collections::BTreeMap::new();
        for hook in violation::reported_hooks() {
            let key = lease::LeaseHookKey { cgroup_id, hook, _pad: 0 };
            match self.violation_hook_counts.lookup(bytes_of(&key), MapFlags::ANY) {
                Ok(Some(word)) if word.len() >= 8 => {
                    by_hook.insert(hook, u64::from_ne_bytes(word[..8].try_into().unwrap_or([0; 8])));
                }
                Ok(Some(_)) => return None,
                Ok(None) => {}
                Err(e) => {
                    warn!("Could not read the denial count of hook {hook:#x} for cgroup {cgroup_id}: {e}");
                    return None;
                }
            }
        }
        Some(by_hook)
    }

    fn forget_violations(&self, cgroup_id: u64) {
        // Best-effort, like every other teardown here: a key already gone is the end state wanted,
        // and a revoke must not abort partway. Left behind, it would be inherited by whatever the
        // kernel next gives that cgroup id.
        let _ = self.violation_counts.delete(&cgroup_id.to_ne_bytes());
        for hook in violation::reported_hooks() {
            let _ = self.violation_hook_counts.delete(bytes_of(&lease::LeaseHookKey { cgroup_id, hook, _pad: 0 }));
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();
    let _ = EGRESS_PROXY_PORT_START.set(args.egress_proxy_port_start);
    check_research_fault(&args)?;
    if args.admission_validator != admission::AdmissionValidator::Off && args.mock_bpf {
        bail!("--admission-validator needs enforcing BPF; under --mock-bpf there is nothing to validate");
    }

    if let Some(metadata) = &args.issue_secret {
        return secrets::submit(args.secret_socket.as_deref().expect("required by clap"), metadata);
    }
    if args.secret_socket.is_some() && args.mock_bpf {
        bail!("secret delivery requires enforcing BPF; --mock-bpf is incompatible");
    }
    if args.retire_stale_pins {
        // The lock a running daemon holds. Its pins are in use, and are nobody's to retire.
        let _instance_lock = pinning::lock_instance()?;
        if pinning::retire_stale_pins()?.is_empty() {
            info!("No stale pin set under {}: nothing was changed and no lease was ended.", pinning::PIN_BASE);
        }
        return Ok(());
    }

    info!("Starting AmberTheory Resident eBPF Containment Daemon on {}", args.listen);
    if let Some(gate) = &args.admission_gate {
        warn!("Experimental admission gate {} must approve every lease before its workload starts", gate.display());
        let _ = ADMISSION_GATE.set(gate.clone());
    }
    if let Some(fault) = &args.research_fault {
        warn!("RESEARCH FAULT {fault}: this daemon writes policy it was not asked for; for thesis 8.4.3 only");
        if fault == "dev-encoding" {
            lease::RESEARCH_DEV_ENCODING_FAULT.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    let (viol_tx, _viol_rx) = broadcast::channel::<ViolationEvent>(128);
    let mut bpf_sync: Option<Arc<dyn BpfMapSync>> = None;

    let is_root = unsafe { libc::geteuid() } == 0;
    let _instance_lock = if is_root { Some(pinning::lock_instance()?) } else { None };
    if !is_root {
        warn!("Running unprivileged. In-kernel BPF-LSM hooks require CAP_BPF / CAP_SYS_ADMIN.");
    } else if !args.mock_bpf {
        info!("Initializing in-kernel BPF-LSM capability lease skeleton...");
        let open_object = Box::leak(Box::new(MaybeUninit::uninit()));
        match pinning::load(open_object) {
            Ok(skel) => {
                info!("BPF-LSM programs attached successfully.");
                let skel = Box::leak(Box::new(skel));

                // The record of what was refused is half of what a lease is for, so a daemon that
                // cannot read it does not serve. It used to: a monitor that failed to start left
                // the hooks denying and nothing listening, and not one line said so.
                if let Err(e) = start_violation_monitor(&skel.maps.violations, viol_tx.clone(), args.fault_no_violation_monitor) {
                    error!(
                        "Refusing to start: the violation monitor could not be started ({e:#}). The hooks \
                         would go on denying, and no lease could be told what it was refused."
                    );
                    std::process::exit(1);
                }
                info!("BPF ringbuffer violation monitor active.");

                // Dup each map fd out of the skeleton. Any failure here means the daemon
                // cannot enforce leases, so it must not silently fall through to a state
                // where missions run believing they are contained.
                match (
                    MapHandle::try_from(&skel.maps.leased_cgroups),
                    MapHandle::try_from(&skel.maps.protected_inodes),
                    MapHandle::try_from(&skel.maps.allowed_exec_inodes),
                    MapHandle::try_from(&skel.maps.scratch_exec_devs),
                    MapHandle::try_from(&skel.maps.allowed_connect_ipv4),
                    MapHandle::try_from(&skel.maps.counters),
                    MapHandle::try_from(&skel.maps.violation_counts),
                    MapHandle::try_from(&skel.maps.violation_hook_counts),
                ) {
                    (
                        Ok(leased_cgroups),
                        Ok(protected_inodes),
                        Ok(allowed_exec_inodes),
                        Ok(scratch_exec_devs),
                        Ok(allowed_connect_ipv4),
                        Ok(counters),
                        Ok(violation_counts),
                        Ok(violation_hook_counts),
                    ) => {
                        // A map with the real one's layout that no program references: exec grants
                        // written here bind nothing, which is the program/map binding defect 8.4.3
                        // puts in front of the gate.
                        let allowed_exec_inodes = if args.research_fault.as_deref() == Some("decoy-exec-map") {
                            let real = libbpf_rs::MapInfo::new(allowed_exec_inodes.as_fd())?.info;
                            let opts = libbpf_rs::libbpf_sys::bpf_map_create_opts {
                                sz: std::mem::size_of::<libbpf_rs::libbpf_sys::bpf_map_create_opts>() as _,
                                ..Default::default()
                            };
                            MapHandle::create(libbpf_rs::MapType::Hash, Some("ambertheory_decoy_exe"), real.key_size,
                                              real.value_size, real.max_entries, &opts)
                                .context("create the research decoy exec map")?
                        } else {
                            allowed_exec_inodes
                        };
                        // The validator records the ids the writer will write, read here after the
                        // decoy substitution, so a decoy is what it compares the programs against.
                        if args.admission_validator != admission::AdmissionValidator::Off {
                            let id = |m: &MapHandle| libbpf_rs::MapInfo::new(m.as_fd()).map(|i| i.info.id);
                            let built = (|| -> Result<admission_collect::Collector> {
                                let writer = std::collections::BTreeMap::from([
                                    (admission::Role::LeasedCgroups, id(&leased_cgroups)?),
                                    (admission::Role::AllowedExec, id(&allowed_exec_inodes)?),
                                    (admission::Role::ScratchExec, id(&scratch_exec_devs)?),
                                    (admission::Role::Protected, id(&protected_inodes)?),
                                    (admission::Role::AllowedIpv4, id(&allowed_connect_ipv4)?),
                                ]);
                                let collector = admission_collect::Collector::new(skel, writer)?;
                                for finding in collector.startup_findings()? {
                                    warn!("Admission validator: every lease meets this until it is fixed: {finding}");
                                }
                                Ok(collector)
                            })();
                            let collector = match built {
                                Ok(collector) => Some(Arc::new(collector)),
                                Err(e) if args.admission_validator == admission::AdmissionValidator::Enforce => {
                                    return Err(e.context("the enforcing admission validator cannot read this kernel"));
                                }
                                Err(e) => {
                                    warn!("Admission validator unavailable; each audit verdict will say so: {e:#}");
                                    None
                                }
                            };
                            let _ = ADMISSION_VALIDATOR.set((args.admission_validator, collector));
                            info!("Native admission validator: {}", args.admission_validator.as_str());
                        }
                        bpf_sync = Some(Arc::new(LiveBpfSync {
                            leased_cgroups,
                            protected_inodes,
                            allowed_exec_inodes,
                            scratch_exec_devs,
                            allowed_connect_ipv4,
                            counters,
                            violation_counts,
                            violation_hook_counts,
                        }));
                        info!("Lease maps bound; kernel enforcement is live.");
                    }
                    _ => error!(
                        "Could not duplicate the BPF lease map descriptors. Leases will NOT \
                         be enforced in-kernel; refusing to report containment."
                    ),
                }
            }
            Err(e) => warn!("Failed to establish pinned BPF-LSM enforcement: {e:#}"),
        }
    }

    // FAIL CLOSED. A failed pin validation may leave old hooks alive, but this daemon has no
    // verified policy handles and must not admit new workloads. --mock-bpf explicitly opts out.
    if bpf_sync.is_none() && !args.mock_bpf {
        error!(
            "Refusing to start: BPF-LSM enforcement could not be verified{}. Check the kernel and pin-set error above; --mock-bpf explicitly runs without containment.",
            if is_root { "" } else { " (not running as root)" }
        );
        std::process::exit(1);
    }

    // Establish who is allowed to talk to this daemon before it starts listening. Same posture as
    // the enforcement gate above: if the credential cannot be established, do not serve.
    let peer_auth = match PeerAuth::load_or_create(Path::new(&args.auth_token_file)) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            error!(
                "Refusing to start: could not establish the peer authentication token at {}: {e:#}",
                args.auth_token_file
            );
            std::process::exit(1);
        }
    };

    // The key each lease's outcome is signed with. Best-effort on purpose - see outcome.rs - so a
    // guest that cannot hold a key still contains, and says its outcomes are unsigned rather than
    // refusing to run them.
    let outcome_signer: Option<Arc<outcome::OutcomeSigner>> =
        outcome::OutcomeSigner::load_or_create(Path::new(&args.outcome_key_file)).map(Arc::new);
    let receipt_store = match receipts::Store::open(Path::new(&args.receipt_root)) {
        Ok(store) => Some(store),
        Err(error) => { error!("Bound execution unavailable: receipt cache: {error:#}"); None }
    };

    // Compared against the absolute working directory of every lease that asks for a workspace, so a
    // relative root would match nothing and every such lease would be refused with a misleading reason.
    if !Path::new(&args.missions_root).is_absolute() {
        bail!("--missions-root must be an absolute path; got {:?}", args.missions_root);
    }
    let missions_root: Arc<str> = Arc::from(args.missions_root.trim_end_matches('/'));

    // The ceiling, before anything is served, and nothing is served without one. It is the one
    // thing that makes a stolen token worth less than the daemon's whole authority. A daemon that
    // found none used to warn and serve, and the token alone then decided what a lease could name;
    // the operator chose on 2026-11-19 that it does not start, in any mode.
    let lease_ceiling: Arc<Ceiling> = match Ceiling::load(Path::new(&args.policy_file)) {
        Ok(Some(mut c)) => {
            // Where the bridge sends every lease. A ceiling that names its own directories keeps them.
            c.default_working_directories(&[Path::new(missions_root.as_ref()), Path::new("/tmp")]);
            info!(
                "Lease ceiling loaded from {}{}",
                args.policy_file,
                if c.bounds_egress() { "" } else { " (egress not bounded by it)" }
            );
            Arc::new(c)
        }
        Ok(None) => {
            error!(
                "Refusing to start: there is no lease ceiling at {}. Without one the token alone would \
                 decide what a lease may name. `ambertheory-mcp provision --apply` writes it.",
                args.policy_file
            );
            std::process::exit(1);
        }
        Err(e) => {
            error!("Refusing to start: the lease ceiling at {} cannot be trusted: {e:#}", args.policy_file);
            std::process::exit(1);
        }
    };

    if args.workload_uid == 0 || args.workload_gid == 0 {
        error!(
            "Refusing to start: --workload-uid/--workload-gid resolve to root ({}/{}). A leased \
             tool that runs as root is not leased.",
            args.workload_uid, args.workload_gid
        );
        std::process::exit(1);
    }

    let workload_ids = WorkloadIdentity { uid: args.workload_uid, gid: args.workload_gid };

    // Pins keep policy alive after a crash, but userspace deadlines are gone. Drain orphans before
    // serving again. The pin loader already drained enforcing leases before clearing stale maps;
    // this also covers a mock daemon's leftovers.
    match EphemeralCgroup::reap_orphans(Path::new(cgroup::BASE_PATH)) {
        Ok(drained) if drained.is_empty() => {}
        Ok(drained) => warn!(
            "Ended {} orphaned lease(s) a previous daemon left running: {drained:?}",
            drained.len()
        ),
        Err(e) => {
            error!("Refusing to start: an orphaned lease cgroup could not be drained: {e:#}");
            std::process::exit(1);
        }
    }
    cow::reap_leftovers(Path::new(cow::SCRATCH_BASE))?;
    // The skeletons of their jails go the same way; only empty directories and links are removed.
    match jail::reap_leftover_roots(Path::new(jail::ROOTS_BASE)) {
        Ok(0) => {}
        Ok(n) => warn!("Removed {n} jail skeleton(s) a previous daemon left under {}", jail::ROOTS_BASE),
        Err(e) => warn!("Could not sweep {}: {e:#}", jail::ROOTS_BASE),
    }

    let lease_manager = LeaseManager::new(bpf_sync);

    // Recovery precedes reuse: a dead daemon may have left private workspaces owned by this range.
    // Mock mode never claims this boundary, and a full pool never falls back to the legacy UID.
    let identities = if is_root && lease_manager.is_enforcing() {
        Some(identities::IdentityPool::reserved(
            args.secret_uid_start, args.secret_uid_count, args.workload_uid, args.workload_gid)?)
    } else { None };
    let workspace_recovery = identities.as_ref().map(|_|
        secret_recovery::Registry::recover(Path::new(missions_root.as_ref()))).transpose()?;

    let secret_broker = if let Some(path) = &args.secret_socket {
        if !is_root || !lease_manager.is_enforcing() {
            bail!("secret delivery requires a root daemon with enforcing BPF");
        }
        let broker = secrets::Broker::new(identities.as_ref().expect("enforcing identity pool").clone())
            .with_recovery(workspace_recovery.as_ref().expect("enforcing workspace recovery").clone());
        let listener = secrets::bind(path)?;
        tokio::spawn(secrets::serve(listener, broker.clone()));
        Some(broker)
    } else { None };

    // systemd stops this daemon with SIGTERM, and the workloads it leased are not in its own cgroup,
    // so they would outlive the stop. End them with their pinned policy still installed, then exit
    // cleanly; the unit restarts only on failure.
    tokio::spawn(async move {
        let mut terminate = signal(SignalKind::terminate()).expect("install the SIGTERM handler");
        let mut interrupt = signal(SignalKind::interrupt()).expect("install the SIGINT handler");
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
        match EphemeralCgroup::reap_orphans(Path::new(cgroup::BASE_PATH)) {
            Ok(drained) if drained.is_empty() => info!("Stopping; no lease was running."),
            Ok(drained) => warn!("Stopping; ended {} leased workload(s) still running: {drained:?}", drained.len()),
            Err(e) => error!("Stopping, but a leased workload could not be drained; its pinned policy remains: {e:#}"),
        }
        std::process::exit(0);
    });

    // Background expiration reaper
    let reaper_mgr = lease_manager.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            // Each expired lease drains in a task of its own; see reap_expired for why none of
            // them holds MAP_WRITES while it does.
            reaper_mgr.reap_expired(&MAP_WRITES, EphemeralCgroup::kill_tree);
        }
    });

    let addr: SocketAddr = args.listen.parse().context("parse listen address")?;
    let listener = TcpListener::bind(addr).await.context("bind TCP listener")?;
    info!("AmberTheory eBPF daemon listening and ready for requests at {addr}");

    // One session holds at most one lease, so the session limit is the lease capacity: the number
    // of cgroups the kernel map holds and of private UIDs the pool reserved.
    let sessions = Arc::new(tokio::sync::Semaphore::new(identities::LEASE_CAPACITY as usize));
    // A connection draws on that limit only once it has proved it holds the token. Until then it
    // is one of the pending, which have a budget of their own that cannot be held (handshake.rs).
    let pending = handshake::Pending::new(handshake::CAPACITY);

    loop {
        match listener.accept().await {
            Ok((socket, peer)) => {
                let place = pending.admit();
                let sessions_for_client = sessions.clone();
                info!("Accepted connection from {peer}");
                let mgr = lease_manager.clone();
                let viol_tx_clone = viol_tx.clone();
                let auth = peer_auth.clone();
                let ceiling_for_client = lease_ceiling.clone();
                let missions_root_for_client = missions_root.clone();
                let signer_for_client = outcome_signer.clone();
                let receipts_for_client = receipt_store.clone();
                let broker_for_client = secret_broker.clone();
                let identities_for_client = identities.clone();
                let recovery_for_client = workspace_recovery.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(socket, place, sessions_for_client, mgr, viol_tx_clone, auth, workload_ids, ceiling_for_client, missions_root_for_client, signer_for_client, receipts_for_client, broker_for_client, identities_for_client, recovery_for_client).await {
                        error!("Client session error: {e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("Accept failed: {e}");
                // Out of descriptors, accept fails at once and would be retried at once: a loop
                // that only logs. The pause lets the sessions that hold them finish.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// The unprivileged identity a leased tool is dropped to before it execs.
#[derive(Clone, Copy)]
struct WorkloadIdentity {
    uid: u32,
    gid: u32,
}

/// The largest request frame this daemon will hold in memory, not counting the newline.
///
/// `read_line` grows a String until it meets one, and this loop ran it BEFORE the auth check - so
/// anything that could open the socket could make a root process allocate without bound simply by
/// never sending a newline. 1 MiB is orders of magnitude above the largest real envelope (a lease
/// with its argv and its path lists) and far below anything this host would notice.
const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Reads one newline-delimited frame into `line`, refusing one that would grow past
/// [`MAX_FRAME_BYTES`]. Returns the number of bytes read; 0 means the peer is done.
///
/// The cap is read through `take`, so an oversized frame is never accumulated: the reader stops one
/// byte past the limit and that byte is what proves the frame was too long. A frame of exactly the
/// limit still parses, because the extra byte it stops on is the delimiter.
async fn read_frame(reader: &mut (impl AsyncBufRead + Unpin), line: &mut String) -> Result<usize> {
    read_frame_within(reader, line, MAX_FRAME_BYTES).await
}

/// The largest first frame. A HELLO is some hundred bytes, and a connection that has not yet proved
/// it holds the token is not owed the megabyte a request may take.
const MAX_HELLO_BYTES: usize = 4096;

async fn read_frame_within(reader: &mut (impl AsyncBufRead + Unpin), line: &mut String, limit: usize) -> Result<usize> {
    line.clear();
    let read = reader.take(limit as u64 + 1).read_line(line).await?;
    if read > limit && !line.ends_with('\n') {
        bail!("a request frame may not exceed {limit} bytes");
    }

    Ok(read)
}

/// The most of a tool's output one STDOUT or STDERR frame carries.
///
/// The pumps used to `read_line` into a String, which grows until it meets a newline - so a tool that
/// printed one long line, or no newline at all, grew a root process's memory by the size of its output
/// before a byte of it was forwarded. A line longer than this arrives as several frames, which the
/// bridge concatenates; nothing in the protocol promised one frame per line.
const MAX_OUTPUT_CHUNK_BYTES: usize = 64 * 1024;

/// Forwards one of the child's output streams as `kind` frames of at most [`MAX_OUTPUT_CHUNK_BYTES`]
/// each, never holding more than that in memory.
///
/// Frames carry text, so a chunk boundary must not fall inside a multi-byte character: the tail of an
/// incomplete one waits for the next read. A sequence that is not UTF-8 at all is replaced, as it
/// always was, rather than held for a completion that never comes.
async fn pump_output(reader: impl AsyncRead + Unpin, kind: &'static str, tx: mpsc::Sender<serde_json::Value>) {
    let mut reader = BufReader::new(reader);
    let mut buf: Vec<u8> = Vec::with_capacity(MAX_OUTPUT_CHUNK_BYTES);
    loop {
        // Room left after any held-back tail, so a frame never exceeds the cap even by that tail.
        let room = (MAX_OUTPUT_CHUNK_BYTES - buf.len()) as u64;
        match (&mut reader).take(room).read_until(b'\n', &mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }

        let held_back = match std::str::from_utf8(&buf) {
            Ok(_) => 0,
            // error_len() is None only for a sequence cut short by the end of the buffer.
            Err(e) if e.error_len().is_none() => buf.len() - e.valid_up_to(),
            Err(_) => 0,
        };
        let emit = buf.len() - held_back;
        if emit > 0 {
            let text = String::from_utf8_lossy(&buf[..emit]).into_owned();
            if tx.send(serde_json::json!({ "type": kind, "data": text })).await.is_err() {
                return;
            }
            buf.drain(..emit);
        }
    }

    if !buf.is_empty() {
        let text = String::from_utf8_lossy(&buf).into_owned();
        let _ = tx.send(serde_json::json!({ "type": kind, "data": text })).await;
    }
}

/// One VIOLATION frame, as the bridge reads it. `timestampMs` is this daemon's clock at the moment the
/// event was drained from the ring buffer; the kernel record carries no time of its own.
fn violation_frame(v: &ViolationEvent) -> serde_json::Value {
    serde_json::json!({
        "type": "VIOLATION",
        "cgroupId": v.cgroup_id,
        "pid": v.pid,
        "hook": v.hook,
        "detail": v.detail,
        "detailText": v.detail_text,
        "comm": v.comm,
        "timestampMs": v.timestamp_ms,
        "ktimeNs": v.ktime_ns,
        "seq": v.seq
    })
}

fn step_violation_frame(v: &ViolationEvent, secret_step: bool) -> serde_json::Value {
    let mut frame = violation_frame(v);
    if secret_step {
        // A process can put its input into its own name; audit frames must not echo that channel.
        frame["comm"] = serde_json::Value::String("[withheld]".into());
    }
    frame
}

/// Opens protocol 3's session: reads the caller's HELLO and answers it with this daemon's proof that it
/// holds the token, or refuses and returns None. Nothing else is read from a connection before this.
async fn open_session(
    reader: &mut (impl AsyncBufRead + Unpin),
    writer: &mut (impl AsyncWrite + Unpin),
    line: &mut String,
    peer_auth: &PeerAuth,
) -> Result<Option<auth::Session>> {
    let refusal = match read_frame_within(reader, line, MAX_HELLO_BYTES).await {
        Ok(0) => return Ok(None),
        Ok(_) => match hello_nonce(line.trim()) {
            Ok((client_nonce, prove_frames)) => {
                let session = auth::Session { client_nonce, server_nonce: auth::random_bytes()?, prove_frames };
                let mut challenge = serde_json::json!({
                    "type": "CHALLENGE",
                    "protocolVersion": PROTOCOL_VERSION,
                    "serverNonce": auth::hex(&session.server_nonce),
                    "serverProof": auth::hex(&peer_auth.daemon_proof(&session.client_nonce, &session.server_nonce, prove_frames)),
                });
                if prove_frames {
                    // Said in the frame AND bound into the proof above by its label: a relay that
                    // dropped this field would leave a proof the caller checks under the other label
                    // and refuses, rather than a connection that quietly went unproven.
                    challenge["framesProven"] = serde_json::Value::Bool(true);
                }
                writer.write_all(format!("{challenge}\n").as_bytes()).await?;
                return Ok(Some(session));
            }
            Err(reason) => reason,
        },
        Err(e) => format!("{e} before the handshake; protocol {PROTOCOL_VERSION} opens with a HELLO"),
    };

    warn!("Refused a connection at its handshake: {refusal}");
    let err_resp = serde_json::json!({
        "type": "STDERR",
        "data": format!("AmberTheory refused the request: {refusal}.\n")
    });
    let _ = writer.write_all(format!("{err_resp}\n").as_bytes()).await;
    Ok(None)
}

/// The client nonce from a protocol 3 HELLO, and whether the caller asked for this daemon's frames
/// to be proven - or why the frame is not a HELLO. A caller that does not ask is one older than the
/// field, and is answered unwrapped; the field is how a bridge and a daemon of different ages agree.
fn hello_nonce(frame: &str) -> std::result::Result<([u8; auth::NONCE_BYTES], bool), String> {
    let hello: serde_json::Value =
        serde_json::from_str(frame).map_err(|e| format!("the first frame is not JSON ({e})"))?;

    // A protocol 2 caller opens with a request carrying the token in the clear. By the time it is read
    // here it has been sent; refusing it is what makes sending it pointless.
    if hello.get("type").and_then(|t| t.as_str()) != Some("HELLO") {
        return Err(format!(
            "this daemon speaks protocol {PROTOCOL_VERSION}, which opens with a HELLO and never carries the \
             token itself. A caller that sends the token with its request speaks protocol 2 and must be updated"
        ));
    }

    let version = hello.get("protocolVersion").and_then(|v| v.as_u64()).unwrap_or(0);
    if version != PROTOCOL_VERSION {
        return Err(format!(
            "protocol version {version} is not supported; this daemon speaks version {PROTOCOL_VERSION}"
        ));
    }

    let client_nonce = hello
        .get("clientNonce")
        .and_then(|n| n.as_str())
        .and_then(auth::from_hex)
        .ok_or_else(|| format!("a HELLO carries its clientNonce as {} hex digits", auth::NONCE_BYTES * 2))?;
    let prove_frames = hello.get("proveFrames").and_then(|p| p.as_bool()).unwrap_or(false);
    Ok((client_nonce, prove_frames))
}

/// Every frame this daemon sends on one connection after the CHALLENGE, proven when the caller asked.
///
/// Protocol 3 proved every request and none of the answers: VIOLATION, STDOUT and EXIT reached the
/// bridge, and through it the ledger, on the strength of the handshake alone. On loopback that was
/// defensible; before anything leaves the host it has to be symmetric. A caller that sent
/// `proveFrames` in its HELLO is answered with each frame wrapped as
/// `{"type":"PROVEN","proof":<hex>,"frame":<the frame, as a string>}`, proven over both nonces, the
/// frame's number on this connection and its exact bytes - the request proof's shape, in the other
/// direction. One that did not ask is answered as before, so a bridge older than the daemon keeps
/// working, and reports the frames as unproven rather than believing them proven.
struct FrameSink<W> {
    writer: W,
    proving: Option<(Arc<PeerAuth>, [u8; auth::NONCE_BYTES], [u8; auth::NONCE_BYTES])>,
    sequence: u64,
}

impl<W: AsyncWrite + Unpin> FrameSink<W> {
    fn new(writer: W, session: &auth::Session, peer_auth: &Arc<PeerAuth>) -> Self {
        Self {
            writer,
            proving: session
                .prove_frames
                .then(|| (peer_auth.clone(), session.client_nonce, session.server_nonce)),
            sequence: 0,
        }
    }

    /// One frame on its own line, wrapped and proven when this connection asked for it.
    async fn send(&mut self, frame: &serde_json::Value) -> std::io::Result<()> {
        let line = match &self.proving {
            Some((peer_auth, client_nonce, server_nonce)) => {
                // Proven over the frame's bytes exactly as they travel, carried as a string, so the
                // bridge checks the proof over those bytes before it parses any of them.
                let bytes = frame.to_string();
                let proof = peer_auth.frame_proof(client_nonce, server_nonce, self.sequence, bytes.as_bytes());
                self.sequence += 1;
                serde_json::json!({ "type": "PROVEN", "proof": auth::hex(&proof), "frame": bytes }).to_string()
            }
            None => frame.to_string(),
        };
        tokio::time::timeout(Duration::from_secs(5), self.writer.write_all(format!("{line}\n").as_bytes()))
            .await.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "frame write timed out"))?
    }
}

/// Sends, in order, the frames a request gathered while it held MAP_WRITES, now that it does not.
async fn send_held<W: AsyncWrite + Unpin>(out: &mut FrameSink<W>, held: &mut Vec<serde_json::Value>) -> std::io::Result<()> {
    for frame in held.drain(..) {
        out.send(&frame).await?;
    }
    Ok(())
}

/// The request inside an AUTHENTICATED frame, once its proof holds for this session and for its place
/// on it - or why it does not.
fn authenticated_request(
    frame: &str,
    session: &auth::Session,
    peer_auth: &PeerAuth,
    sequence: u64,
) -> std::result::Result<serde_json::Value, String> {
    let envelope: serde_json::Value =
        serde_json::from_str(frame).map_err(|e| format!("a frame is not JSON ({e})"))?;
    if envelope.get("type").and_then(|t| t.as_str()) != Some("AUTHENTICATED") {
        return Err("after the handshake, every request travels in an AUTHENTICATED frame".to_string());
    }

    let request = envelope
        .get("request")
        .and_then(|r| r.as_str())
        .ok_or_else(|| "an AUTHENTICATED frame carries its request as a string".to_string())?;
    let proof = envelope
        .get("proof")
        .and_then(|p| p.as_str())
        .and_then(auth::from_hex)
        .ok_or_else(|| format!("an AUTHENTICATED frame carries its proof as {} hex digits", auth::NONCE_BYTES * 2))?;

    // Over the request's bytes exactly as they arrived, before any of them is parsed.
    if !peer_auth.verifies(&session.client_nonce, &session.server_nonce, sequence, request.as_bytes(), &proof) {
        return Err("the request's proof does not match this daemon's token".to_string());
    }

    serde_json::from_str(request).map_err(|e| format!("its request is not valid JSON ({e})"))
}

async fn handle_client(
    socket: TcpStream,
    mut place: handshake::Place,
    sessions: Arc<tokio::sync::Semaphore>,
    lease_mgr: LeaseManager,
    viol_tx: broadcast::Sender<ViolationEvent>,
    peer_auth: Arc<PeerAuth>,
    workload: WorkloadIdentity,
    lease_ceiling: Arc<Ceiling>,
    missions_root: Arc<str>,
    outcome_signer: Option<Arc<outcome::OutcomeSigner>>,
    receipt_store: Option<receipts::Store>,
    secret_broker: Option<secrets::Broker>,
    identities: Option<identities::IdentityPool>,
    workspace_recovery: Option<secret_recovery::Registry>,
) -> Result<()> {
    let (reader, mut writer) = socket.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();

    // Protocol 3: the caller's HELLO, and this daemon's proof that it holds the token, before anything
    // else is read. Protocol 2 put the token itself in every request, so a caller handed it to whatever
    // answered on this port - and while this daemon was not listening, anything in the guest could.
    let opened = tokio::select! {
        // Looked at first, so a connection that has lost its place is not read any further.
        biased;
        // More unproven connections arrived than this daemon holds, and this was the oldest.
        _ = place.turned_away() => return Ok(()),
        opened = tokio::time::timeout(Duration::from_secs(10),
            open_session(&mut buf_reader, &mut writer, &mut line, &peer_auth)) => opened,
    };
    let Some(session) = opened.context("handshake timed out")?? else {
        return Ok(());
    };
    // From here every frame this daemon sends goes through the sink, which proves each one when the
    // caller asked - refusals included, because a refusal is a frame the caller acts on.
    let mut out = FrameSink::new(writer, &session, &peer_auth);
    // Proved, so a session now, counted against the lease capacity and no longer among the pending.
    let Ok(_session_slot) = sessions.try_acquire_owned() else {
        warn!("Refused a session: all {} this daemon holds are in use", identities::LEASE_CAPACITY);
        let _ = out.send(&serde_json::json!({
            "type": "STDERR",
            "data": "AmberTheory refused the session: this daemon is at its session capacity.\n"
        })).await;
        return Ok(());
    };
    drop(place);
    let _secret_session = match &secret_broker {
        Some(broker) if session.prove_frames => Some(broker.register(&session)?),
        _ => None,
    };
    let mut sequence: u64 = 0;

    loop {
        match tokio::time::timeout(Duration::from_secs(30), read_frame(&mut buf_reader, &mut line))
            .await.context("idle session timed out")? {
            Ok(0) => break, // Peer closed.
            Ok(_) => {}
            Err(e) => {
                // Say so, then hang up. The rest of an oversized frame is still in the stream, and
                // reading on from the middle of it would turn one refused request into a series of
                // accepted ones assembled out of its tail. A legitimate caller reconnects.
                warn!("Closing connection: {e}");
                let err_resp = serde_json::json!({
                    "type": "STDERR",
                    "data": format!("AmberTheory refused the request: {e}.\n")
                });
                let _ = out.send(&err_resp).await;
                break;
            }
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            line.clear();
            continue;
        }

        // Every frame after the handshake is one request and its proof. One that does not prove itself
        // ends the connection: nothing in it can be believed, including where the next frame begins.
        let parsed: serde_json::Value = match authenticated_request(trimmed, &session, &peer_auth, sequence) {
            Ok(request) => request,
            Err(reason) => {
                warn!("Closing connection: {reason}");
                let err_resp = serde_json::json!({
                    "type": "STDERR",
                    "data": format!("AmberTheory refused the request: {reason}.\n")
                });
                let _ = out.send(&err_resp).await;
                break;
            }
        };
        sequence += 1;

        let req_type = parsed.get("type").and_then(|v| v.as_str()).unwrap_or("");

        match req_type {
            "HEALTH_CHECK" => {
                // Answered only inside a session, like everything else: it carries the kernel version,
                // the live lease count and `enforcing`, which tells a stranger exactly when this daemon
                // will run work it cannot contain.

                let health = SubstrateHealth::observe(lease_mgr.is_enforcing());
                let resp = serde_json::json!({
                    "type": "HEALTH_RESPONSE",
                    "bpfLsmActive": health.bpf_lsm_active,
                    "cgroupV2Active": health.cgroup_v2_active,
                    "overlayFsSupported": health.overlayfs_supported,
                    "kernelVersion": health.kernel_version,
                    // Named separately from the three booleans because it is the one a caller must
                    // gate on: false means this daemon will run work it cannot contain.
                    "enforcing": lease_mgr.is_enforcing(),
                    "activeLeaseCount": lease_mgr.get_active_count(),
                    // Always true now: this daemon does not start without a ceiling. Kept because
                    // the bridge reads it, and a daemon older than that rule may still say false.
                    "ceiling": true,
                    // Whether a lease here can reach the network by hostname at all.
                    "egressHosts": lease_ceiling.names_egress_hosts(),
                    "explicitEnvironment": true,
                    "secretStdinSupported": secret_broker.is_some() && lease_mgr.is_enforcing(),
                    "boundReceiptLookup": receipt_store.is_some() && outcome_signer.is_some() && lease_mgr.is_enforcing()
                });
                out.send(&resp).await?;
            }

            "RECEIPT_LOOKUP" => {
                // Lookup authenticates a fresh session and requires the original exact binding.
                // Missing/expired evidence never authorizes executing the mission again.
                let response = match (&receipt_store, parsed["missionId"].as_str(),
                    parsed["executionContext"].as_str(), parsed["executionPolicySha256"].as_str()) {
                    (Some(store), Some(mission), Some(context), Some(policy)) if session.prove_frames =>
                        store.lookup(mission, context, policy)?,
                    _ => serde_json::json!({"type":"RECEIPT_RESPONSE", "status":"unavailable"}),
                };
                out.send(&response).await?;
            }

            "EXECUTE_TOOL" | "EXECUTE_POLICY" | "EXECUTE_AGENT" | "EXECUTE_BOUND" => {
                // The session proved the caller before a single field of this was read. It names a
                // command for a root daemon to run, and until the caller is known none of it is a
                // request, only an offer.

                // One contract, checked before anything else is read. A caller that does not name
                // a version is a v1 caller whose arguments cannot be reconstructed.
                let protocol_version = parsed.get("protocolVersion").and_then(|v| v.as_u64()).unwrap_or(1);
                if protocol_version != PROTOCOL_VERSION {
                    warn!("Rejected an EXECUTE_TOOL at protocol version {protocol_version}");
                    let err_chunk = serde_json::json!({
                        "type": "STDERR",
                        "data": format!(
                            "AmberTheory refused the request: protocol version {protocol_version} is not supported. \
                             This daemon speaks version {PROTOCOL_VERSION}, which requires an explicit argv array.\n")
                    });
                    out.send(&err_chunk).await?;
                    let exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                    out.send(&exit_chunk).await?;
                    line.clear();
                    continue;
                }

                // argv verbatim. Absent is distinct from empty: empty means "no arguments", which
                // is a legitimate request, while absent means the caller did not speak v2.
                let argv: Vec<String> = match string_list(&parsed, "argv") {
                    Some(arguments) => arguments,
                    _ => {
                        warn!("Rejected an EXECUTE_TOOL with no argv array");
                        let err_chunk = serde_json::json!({
                            "type": "STDERR",
                            "data": "AmberTheory refused the request: argv must be an array of strings. \
                                     A pre-quoted argument string cannot be split back into arguments.\n"
                        });
                        out.send(&err_chunk).await?;
                        let exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                        out.send(&exit_chunk).await?;
                        line.clear();
                        continue;
                    }
                };
                // Named, never defaulted, and before the receipt cache hears a mission's name.
                let (mission_id, command, work_dir) = match lease_identity(&parsed) {
                    Ok(named) => named,
                    Err(missing) => {
                        warn!("Rejected an EXECUTE_TOOL that names no {}", missing.join(", "));
                        let err_chunk = serde_json::json!({
                            "type": "STDERR",
                            "data": format!(
                                "AmberTheory refused the request: this lease declares no {}. A missing field is \
                                 not a default here - the daemon will not decide what a lease runs, where, \
                                 or under whose name.\n",
                                missing.join(", nor ")
                            )
                        });
                        out.send(&err_chunk).await?;
                        out.send(&serde_json::json!({ "type": "EXIT", "exitCode": -1 })).await?;
                        line.clear();
                        continue;
                    }
                };
                let duration_sec = parsed.get("leaseDurationSeconds").and_then(|v| v.as_u64()).unwrap_or(30) as u32;
                let ephemeral_workspace = parsed.get("ephemeralWorkspace").and_then(|v| v.as_bool()).unwrap_or(false);
                let execution_context = match outcome::validate_context(&parsed, lease_mgr.is_enforcing(), outcome_signer.is_some()) {
                    Ok(context) => context,
                    Err(error) => {
                        out.send(&serde_json::json!({"type":"STDERR", "data":format!("AmberTheory refused execution context: {error}.\n")})).await?;
                        out.send(&serde_json::json!({"type":"EXIT", "exitCode":-1})).await?;
                        continue;
                    }
                };

                // Parse and compile before provisioning anything; legacy requests cannot silently
                // discard a policy, and a development daemon cannot claim this additional boundary.
                let execution_policy = match execution_policy::from_request(&parsed, lease_mgr.is_enforcing()) {
                    Ok(policy) => policy.map(Arc::new),
                    Err(error) => {
                        out.send(&serde_json::json!({"type":"STDERR", "data":format!("AmberTheory refused executionPolicy: {error}.\n")})).await?;
                        out.send(&serde_json::json!({"type":"EXIT", "exitCode":-1})).await?;
                        continue;
                    }
                };

                let environment = match execution::environment(&parsed) {
                    Ok(environment) => environment,
                    Err(_) => {
                        out.send(&serde_json::json!({"type":"STDERR", "data":"AmberTheory refused the declared environment.\n"})).await?;
                        out.send(&serde_json::json!({"type":"EXIT", "exitCode":-1})).await?;
                        continue;
                    }
                };
                let mut reservation = None;
                if let Some(context) = execution_context {
                    let reserved = receipt_store.as_ref().context("receipt cache unavailable")
                        .and_then(|store| store.reserve(mission_id, context,
                            execution_policy.as_ref().map_or("none", |p| p.sha256.as_str())));
                    if let Err(error) = reserved {
                        out.send(&serde_json::json!({"type":"STDERR", "data":format!("AmberTheory refused bound admission: {error}.\n")})).await?;
                        out.send(&serde_json::json!({"type":"EXIT", "exitCode":-1})).await?;
                        continue;
                    }
                    reservation = receipt_store.clone().map(|store| UnspawnedReservation {
                        store, mission: mission_id.to_string(), context: context.to_string(), armed: true,
                    });
                }
                // Arguments may contain caller data; the service journal is not a transcript.
                info!("Executing tool for mission {mission_id}");

                // 0. Refuse policy this daemon cannot enforce.
                //
                // A field parsed into the lease and then never acted on is worse than an absent
                // feature: the caller reads its request back as accepted. Both of these were in
                // exactly that state - readOnlyFs was parsed into LeaseConfig and consulted by
                // nothing, and overlayFs was sent by the bridge on every compiled template and
                // consumed by nothing at all. The supported matrix lives in SUPPORTED_POLICY.md;
                // anything outside it is refused here rather than accepted and dropped.
                let mut unsupported: Vec<&str> = Vec::new();

                // readOnlyFs is real now: every jailed workload has a read-only root, and the flag
                // makes its working directory read-only too. What cannot honour it is a daemon that
                // jails nothing - the openly non-enforcing dev path - and that one still refuses.
                let read_only_fs = parsed.get("readOnlyFs").and_then(|v| v.as_bool()).unwrap_or(false);
                if read_only_fs && !lease_mgr.is_enforcing() {
                    unsupported.push(
                        "readOnlyFs: this daemon is not enforcing, so no mount namespace is established \
                         for the workload and a read-only root cannot be imposed on it",
                    );
                }

                // The mission id names a cgroup and a jail root. A path separator or a '..' in it
                // would name something else.
                if !mission_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') {
                    unsupported.push("missionId: only letters, digits, '-', '_' and '.' can name a lease");
                }

                // A workspace this daemon makes is made only directly under its missions root, and
                // its name is one safe path component: a lease that asks for one anywhere else asks
                // this daemon to create a directory it did not decide to, and is refused.
                if ephemeral_workspace && !workspace::is_mission_workspace(&missions_root, work_dir) {
                    unsupported.push(
                        "ephemeralWorkspace: a workspace is made only directly under this daemon's \
                         missions root, named by one path component",
                    );
                }

                let enable_cow = parsed
                    .get("overlayFs")
                    .and_then(|v| v.get("enableCow"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if enable_cow && !lease_mgr.is_enforcing() {
                    unsupported.push(
                        "overlayFs.enableCow: this daemon is not enforcing, so no workload mount namespace is established",
                    );
                }
                let scratch_exec_value = parsed.get("overlayFs").and_then(|v| v.get("allowScratchExec"));
                let allow_scratch_exec = scratch_exec_value.and_then(|v| v.as_bool()).unwrap_or(false);
                if scratch_exec_value.is_some_and(|v| !v.is_boolean()) {
                    unsupported.push("overlayFs.allowScratchExec: must be a boolean");
                }
                if allow_scratch_exec && !enable_cow {
                    unsupported.push("overlayFs.allowScratchExec: requires overlayFs.enableCow");
                }
                if enable_cow && !Path::new(work_dir).is_dir() && !ephemeral_workspace {
                    unsupported.push("overlayFs.enableCow: workingDirectory must exist; no fallback lowerdir is permitted");
                }

                if !unsupported.is_empty() {
                    error!("Refusing to execute for mission {mission_id}: unsupported policy requested");
                    let err_chunk = serde_json::json!({
                        "type": "STDERR",
                        "data": format!(
                            "AmberTheory refused the request: this daemon does not enforce {}. \
                             Accepting it would report a containment it does not provide.\n",
                            unsupported.join("; ")
                        )
                    });
                    out.send(&err_chunk).await?;
                    let exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                    out.send(&exit_chunk).await?;
                    line.clear();
                    continue;
                }

                // 0.3 The working directory is the one the request names, or the request is refused.
                // One this daemon is about to make was judged above and does not exist yet.
                if !ephemeral_workspace {
                    if let Err(reason) = existing_working_directory(work_dir) {
                        error!("Refusing to execute for mission {mission_id}: {reason}");
                        out.send(&serde_json::json!({ "type": "STDERR", "data": format!("AmberTheory refused the request: {reason}.\n") })).await?;
                        out.send(&serde_json::json!({ "type": "EXIT", "exitCode": -1 })).await?;
                        line.clear();
                        continue;
                    }
                }

                // 0.4 Every dimension of the lease must be DECLARED, never inherited.
                //
                // An absent key used to take a default this daemon chose: 127.0.0.1 and ports 80 and
                // 443 for egress, and /bin/sh, /bin/ping and /usr/bin/curl for exec. So a caller that
                // forgot a field - or never had one - was handed a lease wider than anything it asked
                // for, and the kernel then enforced that faithfully. Nobody had decided; a default
                // had. An EMPTY list is still honoured as "nothing permitted", because that is a
                // decision. What is refused is the missing key, which is the absence of one.
                let allow_network = parsed.get("allowNetwork").and_then(|v| v.as_bool()).unwrap_or(false);
                let mut undeclared: Vec<&str> = Vec::new();
                if string_list(&parsed, "allowedExecPaths").is_none() {
                    undeclared.push("allowedExecPaths");
                }
                // A lease that names hosts has declared its egress; the pinned lists are then
                // refused below if present, not demanded here.
                let names_hosts = declared(&parsed, "allowedEgressHosts");
                if allow_network && !names_hosts {
                    if string_list(&parsed, "allowedEgressIps").is_none() {
                        undeclared.push("allowedEgressIps");
                    }
                    if parsed.get("allowedEgressPorts").and_then(|v| v.as_array()).is_none() {
                        undeclared.push("allowedEgressPorts");
                    }
                }

                if !undeclared.is_empty() {
                    error!("Refusing to execute for mission {mission_id}: undeclared lease policy");
                    let err_chunk = serde_json::json!({
                        "type": "STDERR",
                        "data": format!(
                            "AmberTheory refused the request: this lease declares no {}. A missing field is \
                             not a default here - the daemon will not decide what a lease permits.\n",
                            undeclared.join(", nor ")
                        )
                    });
                    out.send(&err_chunk).await?;
                    let exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                    out.send(&exit_chunk).await?;
                    line.clear();
                    continue;
                }

                // 0.45 The ceiling. Everything the request names has now been declared; whether the
                // operator allows it on this host is a separate question, answered in the guest
                // where a stolen token cannot reach around it.
                let exec_list = string_list(&parsed, "allowedExecPaths").unwrap_or_default();
                // With the network off nothing below reaches the kernel, so nothing is parsed.
                let egress_host_rules = match egress_host_declaration(&parsed, allow_network) {
                    Ok(rules) => rules,
                    Err(reason) => {
                        error!("Refusing to execute for mission {mission_id}: malformed egress host declaration");
                        out.send(&serde_json::json!({ "type": "STDERR", "data": format!("AmberTheory refused the request: {reason}.\n") })).await?;
                        out.send(&serde_json::json!({ "type": "EXIT", "exitCode": -1 })).await?;
                        line.clear();
                        continue;
                    }
                };
                let (egress_ip_list, egress_port_list) = if allow_network && !names_hosts {
                    match egress_declaration(&parsed) {
                        Ok(declared) => declared,
                        Err(reason) => {
                            error!("Refusing to execute for mission {mission_id}: malformed egress declaration");
                            let err_chunk = serde_json::json!({
                                "type": "STDERR",
                                "data": format!(
                                    "AmberTheory refused the request: {reason}. An entry the kernel cannot \
                                     enforce is refused, not dropped.\n"
                                )
                            });
                            out.send(&err_chunk).await?;
                            out.send(&serde_json::json!({ "type": "EXIT", "exitCode": -1 })).await?;
                            line.clear();
                            continue;
                        }
                    }
                } else {
                    (Vec::new(), Vec::new())
                };
                {
                    let c = &lease_ceiling;
                    let ask = ceiling::Ask {
                        exec_paths: &exec_list,
                        allow_network: allow_network,
                        egress_ips: &egress_ip_list,
                        egress_ports: &egress_port_list,
                    };
                    if let Err(reason) = c.check(&ask)
                        .and_then(|_| c.check_scratch_exec(allow_scratch_exec))
                        .and_then(|_| c.check_working_directory(Path::new(work_dir)))
                    {
                        error!("Refusing to execute for mission {mission_id}: outside the lease ceiling: {reason}");
                        let err_chunk = serde_json::json!({
                            "type": "STDERR",
                            "data": format!(
                                "AmberTheory refused the request: outside this host's lease ceiling: {reason}. The ceiling \
                                 is the operator's, in the guest, and the token does not raise it.\n"
                            )
                        });
                        out.send(&err_chunk).await?;
                        let exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                        out.send(&exit_chunk).await?;
                        line.clear();
                        continue;
                    }
                }
                let duration_sec = lease_ceiling.clamp_duration(duration_sec);

                // 0.47 Hostname egress. Only the ceiling names hosts: the token alone must not be
                // able to open the network by name.
                let lease_proxy = if egress_host_rules.is_empty() {
                    None
                } else {
                    if let Err(reason) = lease_ceiling.check_hosts(&egress_host_rules) {
                        error!("Refusing to execute for mission {mission_id}: outside the egress host ceiling: {reason}");
                        let reason = format!("outside this host's lease ceiling: {reason}");
                        out.send(&serde_json::json!({ "type": "STDERR", "data": format!("AmberTheory refused the request: {reason}.\n") })).await?;
                        out.send(&serde_json::json!({ "type": "EXIT", "exitCode": -1 })).await?;
                        line.clear();
                        continue;
                    }
                    // Listening before the cgroup exists, so the port the lease's map entry names
                    // is one this daemon already holds. Dropped, and so closed, at every refusal
                    // below and when the connection's handler returns.
                    let start = EGRESS_PROXY_PORT_START.get().copied().unwrap_or(egress_proxy::DEFAULT_PORT_START);
                    match egress_proxy::LeaseProxy::start(start, identities::LEASE_CAPACITY as u16, egress_host_rules.clone()).await {
                        Ok(proxy) => Some(proxy),
                        Err(e) => {
                            error!("Refusing to execute for mission {mission_id}: {e:#}");
                            let reason = format!("the lease's egress proxy could not start ({e})");
                            out.send(&serde_json::json!({ "type": "STDERR", "data": format!("AmberTheory refused the request: {reason}.\n") })).await?;
                            out.send(&serde_json::json!({ "type": "EXIT", "exitCode": -1 })).await?;
                            line.clear();
                            continue;
                        }
                    }
                };
                // The kernel's whole view of this lease's network: one loopback port, its own.
                let (egress_ip_list, egress_port_list) = match &lease_proxy {
                    Some(proxy) => (vec!["127.0.0.1".to_string()], vec![u32::from(proxy.port())]),
                    None => (egress_ip_list, egress_port_list),
                };
                // Set by the daemon, never taken from the request: execution::environment refuses
                // a proxy variable a caller names, because that one could point anywhere.
                let mut environment = environment;
                if let Some(proxy) = &lease_proxy {
                    for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
                        environment.insert(name.to_string(), proxy.url());
                    }
                }

                // Refuse invalid research authority before acquiring a secret, UID, workspace or cgroup.
                let approved_deadline_boot_ns = if ADMISSION_GATE.get().is_some() {
                    match research_approved_deadline(mission_id) {
                        Ok(deadline) => Some(deadline),
                        Err(error) => {
                            out.send(&serde_json::json!({"type":"STDERR", "data":format!("AmberTheory refused research approval: {error}.\n")})).await?;
                            out.send(&serde_json::json!({"type":"EXIT", "exitCode":-1})).await?;
                            line.clear();
                            continue;
                        }
                    }
                } else { None };

                let mut step_secret = if parsed.get("secretGrant").is_some() {
                    let acquired = match &secret_broker {
                        Some(broker) if session.prove_frames && lease_mgr.is_enforcing() =>
                            broker.take(&session, &parsed, Instant::now()),
                        _ => Err(anyhow::anyhow!("secret delivery is unavailable")),
                    };
                    match acquired {
                        Ok(secret) => Some(secret),
                        Err(_) => {
                            out.send(&serde_json::json!({"type":"STDERR", "data":"AmberTheory refused the secret grant.\n"})).await?;
                            out.send(&serde_json::json!({"type":"EXIT", "exitCode":-1})).await?;
                            continue;
                        }
                    }
                } else { None };
                let secret_step = step_secret.is_some();
                let mut ordinary_workload = if !secret_step {
                    if let Some(pool) = &identities {
                        match pool.acquire() {
                            Ok(identity) => Some(workload::Workload::new(identity,
                                workspace_recovery.as_ref().expect("enforcing workspace recovery").clone())),
                            Err(_) => {
                                out.send(&serde_json::json!({"type":"STDERR", "data":"AmberTheory refused execution: private lease identity capacity is unavailable.\n"})).await?;
                                out.send(&serde_json::json!({"type":"EXIT", "exitCode":-1})).await?;
                                continue;
                            }
                        }
                    } else { None }
                } else { None };
                let private_uid = step_secret.as_ref().map(|secret| secret.identity.id())
                    .or_else(|| ordinary_workload.as_ref().map(|ordinary| ordinary.identity.id()));
                let workload = private_uid.map_or(workload, |uid| WorkloadIdentity { uid, gid: uid });

                // 0.47 The mission's workspace, made here where root can make one and the workload
                // cannot: owned by the workload, mode 0700, removed when the lease ends. Made after the
                // ceiling admitted the lease and before the cgroup exists, so a refused lease leaves
                // no directory and a made directory always has a lease to be removed with.
                let workspace_created = if ephemeral_workspace {
                    match workspace::create(Path::new(work_dir), workload.uid, workload.gid) {
                        Ok(created) => created,
                        Err(e) => {
                            error!("Refusing to execute for mission {mission_id}: the workspace could not be made: {e:#}");
                            let err_chunk = serde_json::json!({
                                "type": "STDERR",
                                "data": format!("AmberTheory refused to execute: the mission's workspace could not be made ({e}).\n")
                            });
                            out.send(&err_chunk).await?;
                            let exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                            out.send(&exit_chunk).await?;
                            line.clear();
                            continue;
                        }
                    }
                } else {
                    false
                };

                // Recorded so that a daemon that dies with the lease can still remove the directory.
                // A record that cannot be written - a full disk - refuses the lease like any other
                // failure here; it used to end the connection without a word to the caller.
                let recorded = if !workspace_created {
                    Ok(())
                } else if let Some(secret) = &mut step_secret {
                    secret.register_workspace(Path::new(work_dir))
                } else if let Some(ordinary) = &mut ordinary_workload {
                    ordinary.register_workspace(Path::new(work_dir))
                } else {
                    Ok(())
                };
                if let Err(e) = recorded {
                    error!("Refusing to execute for mission {mission_id}: the workspace could not be recorded: {e:#}");
                    // Removed here, so that the EXIT below can say so, and forgotten by its guard.
                    let workspace_removed = match &mut step_secret {
                        Some(secret) => {
                            secret.workspace = None;
                            workspace::remove(Path::new(work_dir))
                        }
                        None => workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir)),
                    };
                    out.send(&serde_json::json!({
                        "type": "STDERR",
                        // The whole chain: the cause is the last link, and a full disk is one.
                        "data": format!("AmberTheory refused to execute: the mission's workspace could not be recorded for recovery ({e:#}).\n")
                    })).await?;
                    out.send(&serde_json::json!({ "type": "EXIT", "exitCode": -1, "workspaceRemoved": workspace_removed })).await?;
                    line.clear();
                    continue;
                }

                // 0.5 Resolve the clamps.
                //
                // The cgroup used to be provisioned from three constants here while the request's
                // own limits were parsed thirty lines below and then never applied to any
                // controller, so a caller asking for 64 MiB received 256 and was told it had been
                // accepted. Clamps come from the caller but only downwards: a lease is a grant, not
                // a negotiation, and letting a request raise its own ceiling makes the clamp
                // advisory.
                let cgroup_limits = {
                    let l = parsed.get("limits");
                    let get_u64 = |k: &str, ceiling: u64| {
                        l.and_then(|v| v.get(k))
                            .and_then(|v| v.as_u64())
                            .map(|n| n.min(ceiling))
                            .unwrap_or(ceiling)
                    };
                    // The daemon's constants, lowered further by the ceiling where it sets a limit.
                    let (memory_cap, cpu_cap, pids_cap) = (
                        lease_ceiling.memory_ceiling(MAX_MEMORY_BYTES_CEILING),
                        lease_ceiling.cpu_ceiling(MAX_CPU_PERCENT_CEILING),
                        lease_ceiling.pids_ceiling(MAX_PIDS_CEILING),
                    );
                    cgroup::CgroupLimits {
                        max_memory_bytes: get_u64("maxMemoryBytes", memory_cap),
                        max_cpu_percent: get_u64("maxCpuPercent", cpu_cap as u64) as u32,
                        max_pids: get_u64("maxPids", pids_cap as u64) as u32,
                    }
                };

                // 1. Provision Ephemeral Cgroup.
                //
                // When the daemon is enforcing, a cgroup we could not create is a cgroup we cannot
                // police, so the request is refused rather than run in the host's own cgroup. The
                // previous fallback logged a warning and executed anyway under a fabricated
                // cgroup_id of 1 - uncontained, while the caller was told the tool had run.
                // create() now also refuses when a controller did not take its clamp, so
                // "provisioned" and "clamped" are one outcome rather than two.
                let (cg, cgroup_is_real) = match EphemeralCgroup::create(mission_id, cgroup_limits) {
                    Ok(c) => (c, true),
                    Err(e) if lease_mgr.is_enforcing() => {
                        error!("Refusing to execute for mission {mission_id}: cgroup creation failed: {e}");
                        // A workspace made for a mission that never ran is removed with the refusal,
                        // and the EXIT frame says so: the caller's teardown reads it, not the daemon's
                        // log. Three refused missions left theirs behind on 2026-09-24.
                        let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));
                        let err_chunk = serde_json::json!({
                            "type": "STDERR",
                            "data": format!("AmberTheory refused to execute: no lease could be provisioned ({e}).\n")
                        });
                        out.send(&err_chunk).await?;
                        let mut exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                        if workspace_created {
                            exit_chunk["workspaceRemoved"] = serde_json::json!(workspace_removed);
                        }
                        out.send(&exit_chunk).await?;
                        line.clear();
                        continue;
                    }
                    Err(e) => {
                        // Not enforcing anyway (mock / unprivileged): the daemon has already said so
                        // at startup, so running uncontained here is honest rather than misleading.
                        warn!("Could not create cgroup: {e}. Not enforcing; running in standard process namespace.");
                        (
                            EphemeralCgroup {
                                path: std::path::PathBuf::from("/tmp"),
                                cgroup_id: 1,
                                effective: cgroup_limits,
                            },
                            false,
                        )
                    }
                };

                let lease_cfg = LeaseConfig {
                    approved_deadline_boot_ns,
                    mission_id: mission_id.to_string(),
                    working_directory: work_dir.to_string(),
                    allow_network,
                    // The caller's declared policy is the lease. These were hardcoded, so a governed
                    // template could name its one approved destination and the kernel would never
                    // hear about it - the 1:1:1 rule held on the Windows side and evaporated here.
                    // Empty only where the switch is off and the keys were therefore not required:
                    // an absent key with the network on was refused above.
                    allowed_egress_ips: egress_ip_list.clone(),
                    allowed_egress_ports: egress_port_list.clone(),
                    allowed_egress_hosts: egress_host_rules.iter().map(ToString::to_string).collect(),
                    // Honoured by the jail: the working directory is bound read-only.
                    read_only_fs,
                    // Union, never replacement: a caller may add protected paths but must not be
                    // able to unprotect the ones this daemon always guards.
                    protected_paths: {
                        let mut paths = vec!["/etc/shadow".to_string(), "/etc/sudoers".to_string()];
                        // The ceiling's always-protected paths, before the caller's.
                        for always in lease_ceiling.protected_paths() {
                            if !paths.contains(always) {
                                paths.push(always.clone());
                            }
                        }
                        for extra in string_list(&parsed, "protectedPaths").unwrap_or_default() {
                            if !paths.contains(&extra) {
                                paths.push(extra);
                            }
                        }
                        paths
                    },
                    // The controller's list, and nothing else. The daemon used to append the requested
                    // command to its own allow-list and add /bin/sh, /bin/ping and /usr/bin/curl to
                    // every lease regardless of need - so a caller wrote its own policy, and every
                    // mission could reach a shell whether or not it asked. An explicit list from an
                    // authenticated controller is a policy; a list the daemon assembled from the
                    // request is a restatement of the request. Absent is refused above, not defaulted.
                    allowed_exec_paths: string_list(&parsed, "allowedExecPaths").unwrap_or_default(),
                    lease_duration_seconds: duration_sec,
                    // Resolved above, before the cgroup existed, and already read back out of the
                    // controllers - so this records what the kernel holds, not what was requested.
                    limits: lease::LeaseLimits {
                        max_memory_bytes: cg.effective.max_memory_bytes,
                        max_cpu_percent: cg.effective.max_cpu_percent,
                        max_pids: cg.effective.max_pids,
                    },
                };

                // A lease whose exec policy excludes the command it was created to run is
                // incoherent: the kernel would refuse the exec and the caller would read a bare
                // "Operation not permitted" as a daemon fault. Say so here instead.
                if !lease_cfg.allowed_exec_paths.iter().any(|p| p == command) {
                    error!("Refusing to execute for mission {mission_id}: '{command}' is not in this lease's allowedExecPaths");
                    let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));
                    let err_chunk = serde_json::json!({
                        "type": "STDERR",
                        "data": format!(
                            "AmberTheory refused to execute: '{command}' is not in this lease's allowedExecPaths.\n")
                    });
                    out.send(&err_chunk).await?;
                    let mut exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                    if workspace_created {
                        exit_chunk["workspaceRemoved"] = serde_json::json!(workspace_removed);
                    }
                    out.send(&exit_chunk).await?;
                    line.clear();
                    continue;
                }

                // A lease that could not be installed is a refusal, not a warning. register_lease
                // rolls back its own partial map writes and returns Err, so there is no state in
                // which the cgroup is policed while some of its protections are missing.
                // Dropped once this request's spawn has returned, or before any refusal is sent.
                let map_writes = MAP_WRITES.lock().await;
                // What this request has to say while it holds the lock, sent once it does not. A
                // frame written under MAP_WRITES waits on the caller's socket for up to its five
                // seconds, and for that long no other lease could be admitted or withdrawn: one
                // caller that stopped reading held up every other.
                let mut held_frames: Vec<serde_json::Value> = Vec::new();
                let installed = if enable_cow {
                    cow::validate_policy(Path::new(work_dir), &lease_cfg.protected_paths, &lease_cfg.allowed_exec_paths)
                } else {
                    Ok(())
                }.and_then(|()| lease_mgr.register_lease(cg.cgroup_id, cg.path.clone(), &lease_cfg));
                if let Err(e) = installed {
                    drop(map_writes);
                    error!("Refusing to execute for mission {mission_id}: {e:#}");
                    let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));
                    let err_chunk = serde_json::json!({
                        "type": "STDERR",
                        "data": format!("AmberTheory refused to execute: the capability lease could not be installed ({e}).\n")
                    });
                    out.send(&err_chunk).await?;
                    let mut exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                    if workspace_created {
                        exit_chunk["workspaceRemoved"] = serde_json::json!(workspace_removed);
                    }
                    out.send(&exit_chunk).await?;
                    line.clear();
                    continue;
                }

                // Bind the installed policy and read-back clamps, including the execution filter,
                // into the signed receipt. This is not a signature over an uninstalled request.
                let effective_policy_sha256 = {
                    use sha2::{Digest, Sha256};
                    let installed = installed.as_ref().expect("successful installation checked above");
                    format!("{:x}", Sha256::digest(serde_json::to_vec(&serde_json::json!({
                        "lease": lease_cfg, "executionPolicySha256": execution_policy.as_ref().map(|p| &p.sha256),
                        "overlay": enable_cow, "scratchExec": allow_scratch_exec,
                        "execInodes": installed.allowed_exec_inodes.iter().map(|i| (i.dev, i.ino)).collect::<Vec<_>>(),
                        "protectedInodes": installed.protected_inodes.iter().map(|i| (i.dev, i.ino)).collect::<Vec<_>>(),
                        "endpoints": installed.allowed_endpoints.iter().map(|e| (e.addr, e.port)).collect::<Vec<_>>()
                    }))?))
                };

                // 2. Spawn Subprocess
                //
                // The jail's root, built here in the parent where allocation is allowed. A real
                // cgroup means a root daemon, and a root daemon jails every workload: there is no
                // configuration in which a leased tool runs with the host's root as its own. A root
                // that cannot be prepared refuses the request, as a cgroup that cannot be does.
                let jail_plan = if cgroup_is_real {
                    match jail::JailPlan::prepare(
                        Path::new(jail::ROOTS_BASE),
                        mission_id,
                        Path::new(work_dir),
                        read_only_fs,
                        enable_cow,
                        Path::new("/"),
                    ).and_then(|mut plan| {
                        if private_uid.is_some() { plan.set_workload_identity(workload.uid, workload.gid)?; }
                        if allow_scratch_exec {
                            plan.authorize_scratch_exec(lease_mgr.scratch_exec_map()?, cg.cgroup_id)?;
                        }
                        Ok(plan)
                    }) {
                        Ok(plan) => Some(Arc::new(plan)),
                        Err(e) => {
                            error!("Refusing to execute for mission {mission_id}: the jail root could not be prepared: {e:#}");
                            lease_mgr.revoke_lease(cg.cgroup_id);
                            drop(map_writes);
                            let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));
                            let err_chunk = serde_json::json!({
                                "type": "STDERR",
                                "data": format!("AmberTheory refused to execute: the workload's root could not be prepared ({e}).\n")
                            });
                            out.send(&err_chunk).await?;
                            let mut exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                            if workspace_created {
                                exit_chunk["workspaceRemoved"] = serde_json::json!(workspace_removed);
                            }
                            out.send(&exit_chunk).await?;
                            line.clear();
                            continue;
                        }
                    }
                } else {
                    None
                };

                // What was installed, read back and told to the caller before the tool's first byte:
                // the cgroup and the clamps its controllers took, whether the lease is policed at
                // all, the jail, the workspace, and the uid the tool will run as. The bridge writes
                // these into the mission's record as what the guest held, not what was asked.
                let mut lease_frame = serde_json::json!({
                    "type": "LEASE",
                    "missionId": mission_id,
                    "cgroupId": cg.cgroup_id,
                    "cgroupPath": cg.path.display().to_string(),
                    // The digest the signed receipt will carry, stated before the tool runs, so a
                    // verifier can pin it from admission instead of trusting the receipt it checks.
                    "effectivePolicySha256": effective_policy_sha256.as_str(),
                    "enforcing": cgroup_is_real && lease_mgr.is_enforcing(),
                    "limitsReadBack": cgroup_is_real,
                    "limits": {
                        "maxMemoryBytes": cg.effective.max_memory_bytes,
                        "maxCpuPercent": cg.effective.max_cpu_percent,
                        "maxPids": cg.effective.max_pids,
                    },
                    "jailed": jail_plan.is_some(),
                    "readOnlyFs": read_only_fs && jail_plan.is_some(),
                    "workspace": work_dir,
                    "workspaceCreated": workspace_created,
                    "workloadUid": workload.uid,
                    "environmentMode": "explicit",
                    "secretStdin": secret_step,
                    "processOutput": if secret_step { "discarded" } else { "streamed" },
                });
                // Present only for a lease with a proxy, so every other LEASE frame is unchanged.
                if let Some(proxy) = &lease_proxy {
                    lease_frame["egressHosts"] = serde_json::json!(lease_cfg.allowed_egress_hosts);
                    lease_frame["egressProxyPort"] = serde_json::json!(proxy.port());
                }
                if let Some(secret) = &mut step_secret {
                    secret.arm_cleanup(&cg, lease_mgr.clone(), jail_plan.clone());
                }
                if let Some(ordinary) = &mut ordinary_workload {
                    ordinary.arm_cleanup(&cg, lease_mgr.clone(), jail_plan.clone());
                }
                held_frames.push(lease_frame.clone());

                let mut cmd = Command::new(command);
                cmd.args(&argv);
                cmd.env_clear().envs(&environment).kill_on_drop(true);
                cmd.stdin(step_secret.as_mut().and_then(|secret| secret.stdin.take())
                    .map(Stdio::from).unwrap_or_else(Stdio::null));
                if jail_plan.is_none() {
                    // Jailed, the child changes directory itself after pivot_root; std's chdir would
                    // land in the old root, which is detached by then.
                    cmd.current_dir(work_dir);
                }
                cmd.stdout(if secret_step { Stdio::null() } else { Stdio::piped() });
                cmd.stderr(if secret_step { Stdio::null() } else { Stdio::piped() });

                // Join the leased cgroup BETWEEN fork and exec.
                //
                // Attaching after spawn() returns is too late: bprm_check_security fires during the
                // exec, when the process is still in the daemon's own cgroup, so `is_leased` was
                // false and the exec allow-list never applied to the tool itself. It also left a
                // window in which the tool ran wholly unleased. Doing it in pre_exec closes both.
                //
                // pre_exec runs in the forked child of a multithreaded process, so it must be
                // async-signal-safe: no allocation, no locks. The path is turned into a CString in
                // the parent, and writing "0" to cgroup.procs means "the calling process", which
                // avoids formatting a pid here. Returning Err fails the spawn, so a tool that
                // cannot be placed in its lease never executes.
                //
                // The privilege drop happens in the SAME closure, immediately after the join and
                // before the exec, because the two orderings conflict: writing cgroup.procs needs
                // root, and the workload must not have it. Command::uid/gid cannot express that -
                // std applies them before pre_exec runs, so the join would fail as nobody.
                // Order within the drop matters too: setgroups first (it needs privilege), then
                // gid, then uid, because setuid is the step that makes the rest impossible.
                let (wl_uid, wl_gid) = (workload.uid, workload.gid);
                if cgroup_is_real {
                    let procs = cg.path.join("cgroup.procs");
                    let plan_for_child = jail_plan.clone();
                    let policy_for_child = execution_policy.clone();
                    match (std::ffi::CString::new(procs.as_os_str().as_bytes()), cg.kernel_path()) {
                        (Ok(procs_c), Some(lease_cgroup)) => unsafe {
                            cmd.pre_exec(move || {
                                let fd = libc::open(procs_c.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                                if fd < 0 {
                                    return Err(std::io::Error::last_os_error());
                                }
                                let joined = libc::write(fd, b"0\n".as_ptr().cast(), 2);
                                libc::close(fd);
                                if joined < 0 {
                                    return Err(std::io::Error::last_os_error());
                                }
                                // Read through the host's /proc, before the jail replaces it.
                                confirm_cgroup_membership(&lease_cgroup)?;

                                // Between the join and the drop: the mounts need root, and the
                                // workload must not have it. The cgroup.procs path above was the
                                // host's; after this the host's tree is not there to name.
                                if let Some(plan) = &plan_for_child {
                                    jail::enter(plan)?;
                                }

                                if secret_step { execution::isolate_secret_ipc()?; } else { execution::isolate_ipc()?; }

                                // SIGCONT may cross UID boundaries within one session. A private
                                // session closes that exception while descendants keep job control.
                                if libc::setsid() < 0 { return Err(std::io::Error::last_os_error()); }
                                drop_privileges(wl_uid, wl_gid)?;
                                // Before the seccomp policy, which need not admit close_range.
                                execution::stdio_only_across_exec()?;
                                if let Some(policy) = &policy_for_child { policy.apply()?; }
                                Ok(())
                            });
                        },
                        _ => {
                            error!("Refusing to execute for mission {mission_id}: the lease cgroup path {} cannot be named to the workload", cg.path.display());
                            lease_mgr.revoke_lease(cg.cgroup_id);
                            drop(map_writes);
                            send_held(&mut out, &mut held_frames).await?;
                            let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));
                            let err_chunk = serde_json::json!({
                                "type": "STDERR",
                                "data": "AmberTheory refused to execute: the lease cgroup path could not be used.\n"
                            });
                            out.send(&err_chunk).await?;
                            let mut exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                            if workspace_created {
                                exit_chunk["workspaceRemoved"] = serde_json::json!(workspace_removed);
                            }
                            out.send(&exit_chunk).await?;
                            line.clear();
                            continue;
                        }
                    }
                }

                // Even without a cgroup - the openly non-enforcing dev path - the workload still
                // drops privilege. There is no configuration in which a leased tool runs as root.
                if !cgroup_is_real {
                    unsafe {
                        cmd.pre_exec(move || drop_privileges(wl_uid, wl_gid));
                    }
                }

                // The gate runs after the parent's last map write and before the fork, under
                // MAP_WRITES, so the state it reads is the state the exec meets - except a scratch
                // grant, which the child writes after its overlay mount, during spawn, where no check
                // here can see it. It is handed the writer's own key bytes so that a byte-readback gate
                // and a semantic gate see identical input; what each does with them is the experiment.
                if let Some(gate) = ADMISSION_GATE.get() {
                    let lease = installed.as_ref().expect("successful installation checked above");
                    let keys = lease_map_keys(lease);
                    let written = serde_json::json!({
                        "leasedCgroup": {"key": auth::hex(&lease.cgroup_id.to_ne_bytes()),
                                         "value": auth::hex(bytes_of(&lease.kernel_state()))},
                        "allowedExec": keys.allowed_exec.iter().map(|k| auth::hex(bytes_of(k))).collect::<Vec<_>>(),
                        "protected": keys.protected.iter().map(|k| auth::hex(bytes_of(k))).collect::<Vec<_>>(),
                        "allowedIpv4": keys.allowed_ipv4.iter().map(|k| auth::hex(bytes_of(k))).collect::<Vec<_>>(),
                        "scratchExec": allow_scratch_exec,
                        "allowedExecPaths": &lease_cfg.allowed_exec_paths,
                        "writerMapIds": lease_mgr.writer_map_ids(),
                    });
                    match run_admission_gate(gate, cg.cgroup_id, &cg.path, mission_id, &written, lease.deadline_ns).await {
                        Ok(decision) => {
                            held_frames.push(serde_json::json!({"type":"ADMISSION", "admitted": true, "decision": decision}));
                        }
                        Err(e) => {
                            error!("Refusing to execute for mission {mission_id}: {e:#}");
                            lease_mgr.revoke_lease(cg.cgroup_id);
                            drop(map_writes);
                            send_held(&mut out, &mut held_frames).await?;
                            let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));
                            out.send(&serde_json::json!({"type":"ADMISSION", "admitted": false, "decision": format!("{e:#}")})).await?;
                            out.send(&serde_json::json!({"type":"STDERR", "data":"AmberTheory refused admission: the installed lease did not pass the admission gate.\n"})).await?;
                            let mut exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                            if workspace_created {
                                exit_chunk["workspaceRemoved"] = serde_json::json!(workspace_removed);
                            }
                            out.send(&exit_chunk).await?;
                            line.clear();
                            continue;
                        }
                    }
                }

                // The native validator, after the gate: an injecting gate variant (thesis 8.4.2) still
                // meets it, and the gate's frame stays the first ADMISSION frame the harness reads.
                let mut admission_summary = None;
                if let Some((mode, collector)) = ADMISSION_VALIDATOR.get() {
                    let outcome = match collector {
                        Some(collector) if cgroup_is_real => {
                            let approval = admission::Approval {
                                cgroup_id: cg.cgroup_id,
                                exec_paths: lease_cfg.allowed_exec_paths.clone(),
                                protected_paths: lease_cfg.protected_paths.clone(),
                                allow_network: lease_cfg.allow_network,
                                egress_ips: lease_cfg.allowed_egress_ips.clone(),
                                egress_ports: lease_cfg.allowed_egress_ports.clone(),
                                duration_seconds: lease_cfg.lease_duration_seconds,
                                scratch_exec: allow_scratch_exec,
                                cow_workdir: enable_cow.then(|| std::path::PathBuf::from(work_dir)),
                                private_uid: private_uid.is_some(),
                            };
                            let collector = Arc::clone(collector);
                            let cgroup_path = cg.path.clone();
                            let check = tokio::task::spawn_blocking(move || collector.validate(&approval, &cgroup_path));
                            match tokio::time::timeout(ADMISSION_VALIDATOR_TIMEOUT, check).await {
                                Ok(Ok(outcome)) => outcome,
                                Ok(Err(e)) => admission::Outcome::indeterminate(format!("the validator failed: {e}")),
                                Err(_) => admission::Outcome::indeterminate("the validator timed out"),
                            }
                        }
                        Some(_) => admission::Outcome::indeterminate("the lease is not installed in a kernel cgroup"),
                        None => admission::Outcome::indeterminate("the validator could not read the kernel at startup"),
                    };
                    let frame = outcome.frame(*mode, &pinning::source_hash());
                    if *mode == admission::AdmissionValidator::Enforce && !outcome.report.verdict.admitted() {
                        error!("Refusing to execute for mission {mission_id}: native admission {}: {}",
                               outcome.report.verdict.label(), outcome.report.verdict.summary());
                        lease_mgr.revoke_lease(cg.cgroup_id);
                        drop(map_writes);
                        send_held(&mut out, &mut held_frames).await?;
                        let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));
                        out.send(&frame).await?;
                        out.send(&serde_json::json!({"type":"STDERR", "data":"AmberTheory refused admission: the native admission validator could not confirm the installed lease is the approved one.\n"})).await?;
                        let mut exit_chunk = serde_json::json!({ "type": "EXIT", "exitCode": -1 });
                        if workspace_created {
                            exit_chunk["workspaceRemoved"] = serde_json::json!(workspace_removed);
                        }
                        exit_chunk["admission"] = outcome.exit_summary();
                        out.send(&exit_chunk).await?;
                        line.clear();
                        continue;
                    }
                    held_frames.push(frame);
                    admission_summary = Some(outcome.exit_summary());
                }

                // Subscribe BEFORE spawning. An exec refused by the LSM fails inside the child, so
                // spawn() returns EPERM and the request ends here - if the subscription only began
                // after a successful spawn, the kernel's own violation for that refusal would never
                // reach the caller, who then cannot tell "the lease refused this" from "no such
                // binary". That is exactly what the first root run showed.
                let target_cgid = cg.cgroup_id;
                let mut viol_rx = viol_tx.subscribe();
                // The program's drop counter is global; what this lease can honestly report is how
                // far it moved while the lease ran.
                let dropped_before = lease_mgr.dropped_events();

                let mut child = match cmd.spawn() {
                    Ok(c) => {
                        // From here the workload may have run, so its outcome is owed, not released.
                        if let Some(held) = reservation.as_mut() { held.armed = false; }
                        c
                    }
                    Err(e) => {
                        // Nothing execed, so nothing is left for a later map write to change.
                        drop(map_writes);
                        send_held(&mut out, &mut held_frames).await?;
                        if lease_mgr.is_enforcing() && e.raw_os_error() == Some(libc::EPERM) {
                            // Give the ringbuf a moment to deliver the matching violation rather
                            // than inferring one from errno - the kernel's event or nothing.
                            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
                            while tokio::time::Instant::now() < deadline {
                                match tokio::time::timeout(Duration::from_millis(60), viol_rx.recv()).await {
                                    Ok(Ok(v)) if v.cgroup_id == target_cgid => {
                                        out.send(&step_violation_frame(&v, secret_step)).await?;
                                        break;
                                    }
                                    Ok(Ok(_)) => continue,
                                    // Overtaken by a burst, not closed: the event may still be behind it.
                                    Ok(Err(broadcast::error::RecvError::Lagged(_))) => continue,
                                    _ => break,
                                }
                            }
                        }

                        let reason = if e.raw_os_error() == Some(NOT_IN_LEASE_CGROUP) {
                            error!("Mission {mission_id}: the workload was not in its lease's cgroup after joining it, and was not started");
                            "AmberTheory refused to execute: the workload could not be confirmed inside its lease's cgroup, so it was never started.\n".to_string()
                        } else if jail_plan.is_some() && e.raw_os_error() == Some(jail::WORKDIR_CHANGED) {
                            error!("Mission {mission_id}: {work_dir} no longer names the directory this lease was approved for; nothing was started");
                            format!("AmberTheory refused to execute: {work_dir} no longer names the directory this lease was approved for, so nothing was started.\n")
                        } else {
                            format!("Failed to spawn process '{command}': {e}\n")
                        };
                        out.send(&serde_json::json!({ "type": "STDERR", "data": reason })).await?;

                        let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));
                        let exit_chunk = serde_json::json!({
                            "type": "EXIT",
                            "exitCode": -1,
                            "workspaceRemoved": workspace_removed
                        });
                        out.send(&exit_chunk).await?;
                        line.clear();
                        continue;
                    }
                };
                // The exec has returned; later writes no longer change what this workload was admitted under.
                drop(map_writes);

                // The LEASE and ADMISSION frames, still ahead of the tool's first byte: the pumps have
                // not started. A caller that is already gone ends the lease through pump_error below,
                // as one that leaves mid-run does.
                let mut pump_error: Option<std::io::Error> = send_held(&mut out, &mut held_frames).await.err();
                if let (None, Some(policy)) = (&pump_error, &execution_policy) {
                    // spawn succeeds only after the pre-exec restriction calls and exec succeed.
                    // Prepared policy in a LEASE frame would otherwise overstate installation.
                    pump_error = out.send(&serde_json::json!({"type":"POLICY_APPLIED", "sha256":policy.sha256,
                        "landlockAbi":policy.landlock_abi, "syscallFilter":"seccomp-cbpf-v1"})).await.err();
                }

                // Nothing is verified from out here. The child confirmed its own cgroup and its own
                // ids before it execed, and a spawn that returned means both held.
                if let Some(secret) = &mut step_secret { secret.identity.mark_spawned(); }
                if let Some(ordinary) = &mut ordinary_workload { ordinary.identity.mark_spawned(); }

                let stdout = child.stdout.take();
                let stderr = child.stderr.take();

                let (tx, mut rx) = mpsc::channel::<serde_json::Value>(64);

                // The violation forwarder must end when the child does. It previously looped on a
                // broadcast receiver that never closes while holding a clone of `tx`, so the pump
                // below never saw the channel close: EXIT was never sent, the lease was never
                // revoked at exit (only later by the expiry reaper), and every EXECUTE_TOOL hung
                // until the client gave up. Requests that produced no output looked like silence.
                let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<()>();
                let tx_viol = tx.clone();
                // What the caller was actually told, counted as it is told. The EXIT frame compares
                // this with the kernel's own tally for the same cgroup, so a receipt that is short
                // says so instead of reading as a lease that was never denied anything.
                let forwarded = Arc::new(AtomicU64::new(0));
                let forwarded_in_task = forwarded.clone();
                let lease_mgr_for_drain = lease_mgr.clone();
                let violation_forwarder = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = &mut done_rx => {
                                // The ringbuf is polled on a ~100ms tick, so a denial that killed the
                                // child can still be in flight as it exits.
                                //
                                // This used to be a flat 250ms sleep and one drain, which is a guess
                                // about someone else's scheduler: on 2026-09-25, on a machine also
                                // running a cargo build, the guess lost and a datagram the kernel had
                                // refused never reached its session. Now the wait has an answer to
                                // wait FOR - the kernel's count for this cgroup - and ends the moment
                                // the caller has been told that many. The deadline is the fallback,
                                // not the mechanism, and a daemon with no live program (no count to
                                // ask for) keeps the old behaviour of draining what is there.
                                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                                loop {
                                    loop {
                                        match viol_rx.try_recv() {
                                            Ok(v) if v.cgroup_id == target_cgid => {
                                                forwarded_in_task.fetch_add(1, Ordering::Relaxed);
                                                let _ = tx_viol.send(step_violation_frame(&v, secret_step)).await;
                                            }
                                            Ok(_) => {}
                                            Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                                            Err(_) => break,
                                        }
                                    }

                                    let told = forwarded_in_task.load(Ordering::Relaxed);
                                    match lease_mgr_for_drain.violations_for(target_cgid) {
                                        Some(counted) if told >= counted => break,
                                        None => break,
                                        _ => {}
                                    }

                                    if tokio::time::Instant::now() >= deadline {
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                }
                                break;
                            }
                            recv = viol_rx.recv() => match recv {
                                Ok(v) => {
                                    if v.cgroup_id == target_cgid {
                                        forwarded_in_task.fetch_add(1, Ordering::Relaxed);
                                        let _ = tx_viol.send(step_violation_frame(&v, secret_step)).await;
                                    }
                                }
                                // A burst across every lease overran this subscriber's slot of the
                                // broadcast channel. The events it missed are gone, and that is said;
                                // the stream is not over. Treating it as closed ended this forwarder
                                // before, and every later denial of this lease was lost to the caller
                                // while the kernel went on denying.
                                Err(broadcast::error::RecvError::Lagged(missed)) => warn!(
                                    "Violation forwarder for cgroup {target_cgid} lagged; {missed} event(s) across all leases were not inspected"
                                ),
                                Err(broadcast::error::RecvError::Closed) => break,
                            },
                        }
                    }
                });

                if let Some(out) = stdout {
                    tokio::spawn(pump_output(out, "STDOUT", tx.clone()));
                }

                if let Some(err) = stderr {
                    tokio::spawn(pump_output(err, "STDERR", tx.clone()));
                }

                drop(tx);

                // Reap the child concurrently with pumping, and use its exit to release the
                // violation forwarder. Waiting after the pump would deadlock: the pump cannot end
                // until every sender is dropped, and the forwarder does not drop its sender until
                // it learns the child is gone.
                let waiter = tokio::spawn(async move {
                    let status = child.wait().await;
                    let _ = done_tx.send(());
                    status
                });

                // Pump stream chunks to client.
                //
                // A write failure here means the client is gone. `?` used to propagate straight out
                // of handle_client, leaving the tool running against a socket nobody reads until
                // the expiry reaper came round - and that reaper then unpoliced it rather than
                // killing it. A lost client ends the lease, in the same order expiry uses: kill
                // inside the installed policy, then withdraw the policy.
                let mut watch_client = true;
                let mut cancellation_accepted = false;
                while pump_error.is_none() {
                    tokio::select! {
                        // Silent ordinary steps need EOF detection too. Leave ordinary pipelined
                        // bytes queued for the next request without repeatedly polling a ready buffer.
                        // Secret sessions still refuse pipelining to keep grant ownership unambiguous.
                        incoming = buf_reader.fill_buf(), if watch_client => {
                            match incoming {
                                Ok(bytes) if !bytes.is_empty() && execution_context.is_some() => {
                                    // Only this authenticated session may cancel this mission. Keep
                                    // its policy installed until cgroup.events confirms every descendant left.
                                    let mut control = String::new();
                                    let result = tokio::time::timeout(Duration::from_secs(2), read_frame(&mut buf_reader, &mut control)).await;
                                    let valid = match result {
                                        Ok(Ok(n)) if n > 0 => authenticated_request(control.trim(), &session, &peer_auth, sequence)
                                            .is_ok_and(|v| v["type"] == "CANCEL" && v["missionId"] == mission_id),
                                        _ => false,
                                    };
                                    if !valid {
                                        pump_error = Some(std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid lease cancellation"));
                                        break;
                                    }
                                    sequence += 1;
                                    cg.kill_all().context("drain canceled workload while its policy remains installed")?;
                                    cancellation_accepted = true;
                                    watch_client = false;
                                }
                                Ok(bytes) if !bytes.is_empty() && !secret_step => watch_client = false,
                                Ok(_) => {
                                    pump_error = Some(std::io::Error::new(std::io::ErrorKind::ConnectionAborted,
                                        "lease connection ended or secret request pipelined"));
                                    break;
                                }
                                Err(error) => { pump_error = Some(error); break; }
                            }
                        }
                        message = rx.recv() => match message {
                            Some(msg) => if let Err(e) = out.send(&msg).await {
                                pump_error = Some(e);
                                break;
                            },
                            None => break,
                        }
                    }
                }

                if pump_error.is_some() {
                    if cgroup_is_real && cg.kill_all().is_err() {
                        error!("Disconnected lease could not be drained; retaining policy for the expiry reaper");
                        return Err(anyhow::anyhow!("disconnected workload could not be drained"));
                    }
                    // Release blocked output producers, then follow the same signed completion
                    // path as a connected caller. Transport loss must not discard drain evidence.
                    drop(rx);
                }

                let status = waiter.await.context("join child reaper")??;
                violation_forwarder.await.context("join violation forwarder before signing its counters")?;
                let exit_code = status.code().unwrap_or(-1);
                if cgroup_is_real {
                    cg.kill_all().context("drain workload before removing overlay scratch")?;
                }
                // After the drain: nothing of the lease is left to open a connection the record
                // would miss. This also closes the listener and whatever it still carried.
                let egress_record = lease_proxy.map(egress_proxy::LeaseProxy::finish);
                // Command retains the pre_exec closure's Arc after spawn. Release both owners
                // only after draining descendants, before reporting EXIT and scratch teardown.
                drop(cmd);
                drop(jail_plan);
                if let Some(secret) = &mut step_secret { secret.finish()?; }
                if let Some(ordinary) = &mut ordinary_workload { ordinary.finish()?; }

                // The cgroup is already drained. Guarded cleanup must not revisit a pathname
                // that a later request may reuse after the original workspace was removed.
                let workspace_removed = workspace_created && workload::remove_workspace(ordinary_workload.as_mut(), Path::new(work_dir));

                // The lease's own denial count, read from the kernel after the forwarder has
                // finished, and the number of frames the caller was actually sent. Read in this
                // order so `counted` can never be lower than `reported` through timing alone.
                let violations_reported = forwarded.load(Ordering::Relaxed);
                let violations_counted = lease_mgr.violations_for(target_cgid);
                let violations_by_hook = lease_mgr.violations_by_hook(target_cgid);
                let violations_dropped = lease_mgr.dropped_events().saturating_sub(dropped_before);

                let mut exit_chunk = serde_json::json!({
                    "type": "EXIT",
                    "exitCode": exit_code,
                    // Denials the kernel refused but could not record while this lease ran, across
                    // every lease on the host. Zero is the normal case; anything else means the
                    // VIOLATION frames above are incomplete, which the caller must be told.
                    "violationsDropped": violations_dropped,
                    // How many VIOLATION frames this lease was sent.
                    "violationsReported": violations_reported
                });
                if secret_step {
                    exit_chunk["secretStdinClosed"] = serde_json::Value::Bool(true);
                }

                // What the kernel counted for this cgroup, and whether the caller was told all of
                // it. Absent on a daemon with no live program: it denied nothing because it denies
                // nothing, and reporting a confident zero there would be the same lie in reverse.
                //
                // `violationsComplete` is the field a run record should carry. A receipt that says
                // "two denials, and that is all of them" is evidence; one that says "two denials"
                // and cannot say whether there was a third is not, and until now every receipt was
                // the second kind without admitting it.
                if let Some(counted) = violations_counted {
                    exit_chunk["violationsCounted"] = serde_json::Value::from(counted);
                    let complete = violations_reported >= counted && violations_dropped == 0;
                    exit_chunk["violationsComplete"] = serde_json::Value::Bool(complete);
                    if !complete {
                        warn!(
                            "Mission {mission_id}: the kernel counted {counted} denial(s) for cgroup \
                             {target_cgid}, {violations_reported} reached the caller, and {violations_dropped} \
                             were dropped by the ring buffer. The receipt for this lease is incomplete and says so."
                        );
                    }
                }
                // The same count by hook, keyed by the hook word a VIOLATION frame carries. It comes
                // from the kernel's map and not from the frames, so it is whole when they are not:
                // a receipt cut short by a flood still says what was refused, and how often.
                // Unsigned, like effectivePolicySha256: the signed text stays the v2 sequence.
                if let Some(by_hook) = violations_by_hook {
                    exit_chunk["violationsByHook"] = by_hook.into_iter()
                        .map(|(hook, denials)| (hook.to_string(), serde_json::Value::from(denials)))
                        .collect::<serde_json::Map<_, _>>().into();
                }
                if workspace_created {
                    exit_chunk["workspaceRemoved"] = serde_json::Value::Bool(workspace_removed);
                }
                // Unsigned, like effectivePolicySha256: the signed text stays the v2 sequence.
                if let Some(summary) = admission_summary {
                    exit_chunk["admission"] = summary;
                }

                // Roadmap 2.5: the guest signs what it just reported, so the record cannot claim
                // more than the guest said. The signed text travels verbatim rather than being
                // rebuilt from the fields above - three implementations have to agree on the exact
                // bytes, and "rebuild the canonical form" is where that agreement goes wrong. The
                // public key rides along so a bundle verifies without a second call to this host.
                if let Some(record) = &egress_record {
                    exit_chunk["egressHosts"] = serde_json::json!(record.hosts);
                    exit_chunk["egressRefused"] = serde_json::json!(record.refused);
                    // Unsigned: reasons are for the operator to read, the count above is the claim.
                    exit_chunk["egressRefusals"] = serde_json::json!(record.refusals);
                }

                if let Some(signer) = outcome_signer.as_ref() {
                    let mut canonical = outcome::canonical_outcome(
                        &mission_id,
                        cg.cgroup_id,
                        lease_mgr.is_enforcing(),
                        workload.uid,
                        exit_code,
                        violations_counted,
                        violations_reported,
                        violations_dropped,
                        if workspace_created { Some(work_dir) } else { None },
                        if workspace_created { Some(workspace_removed) } else { None },
                    );
                    if let Some(context) = execution_context {
                        let policy_hash = execution_policy.as_ref().map_or("none", |p| p.sha256.as_str());
                        canonical = outcome::bound_outcome(&canonical, policy_hash, context,
                            &effective_policy_sha256, cgroup_is_real, cancellation_accepted);
                        exit_chunk["executionPolicySha256"] = serde_json::json!(policy_hash);
                        exit_chunk["executionContext"] = serde_json::json!(context);
                        exit_chunk["effectivePolicySha256"] = serde_json::json!(effective_policy_sha256);
                        exit_chunk["workloadDrained"] = serde_json::json!(cgroup_is_real);
                        exit_chunk["cancellationAccepted"] = serde_json::json!(cancellation_accepted);
                    }
                    if let Some(record) = &egress_record {
                        outcome::egress_fields(&mut canonical, &record.hosts, record.refused);
                    }
                    exit_chunk["outcomeCanonical"] = serde_json::Value::from(canonical.clone());
                    exit_chunk["outcomeSignature"] = serde_json::Value::from(signer.sign(&canonical));
                    exit_chunk["outcomeKeyId"] = serde_json::Value::from(signer.key_id());
                    exit_chunk["outcomePublicKey"] = serde_json::Value::from(signer.public_key_base64());
                    if let Some(secret) = &step_secret {
                        let receipt = secret.receipt(parsed["stepId"].as_str().expect("validated secret step"), &canonical);
                        exit_chunk["secretOutcomeSignature"] = serde_json::Value::from(signer.sign(&receipt));
                        exit_chunk["secretOutcomeCanonical"] = serde_json::Value::from(receipt);
                    }
                }

                // 3. Atomically revoke lease upon exit
                let map_writes = MAP_WRITES.lock().await;
                lease_mgr.revoke_lease(cg.cgroup_id);
                drop(map_writes);
                if let Some(context) = execution_context {
                    receipt_store.as_ref().context("receipt cache unavailable")?
                        .finish(mission_id, context, &lease_frame, &exit_chunk)?;
                }
                if let Some(error) = pump_error {
                    return Err(anyhow::Error::from(error).context("client disconnected; terminal outcome retained"));
                }
                out.send(&exit_chunk).await?;
                info!("Completed tool execution for mission {mission_id} (exit code {exit_code})");
            }

            _ => {
                // Answered, not just logged: a caller that sent something this daemon does not
                // know used to hear nothing at all, and waited out its own deadline to learn so.
                warn!("Unknown request type: {req_type}");
                let err_resp = serde_json::json!({
                    "type": "STDERR",
                    "data": format!("AmberTheory refused the request: '{req_type}' is not a request this daemon knows.\n")
                });
                out.send(&err_resp).await?;
            }
        }

        line.clear();
    }

    Ok(())
}
#[cfg(test)]
mod admission_flag_tests {
    use super::{admission::AdmissionValidator, check_research_fault, Args};
    use clap::Parser;

    fn with_fault(extra: &[&str]) -> Args {
        let argv = ["ambertheory-agent", "--research-fault", "dev-encoding"].iter().chain(extra);
        Args::try_parse_from(argv).expect("valid flags")
    }

    #[test]
    fn a_research_fault_requires_a_check_that_refuses() {
        assert!(check_research_fault(&with_fault(&["--admission-gate", "/opt/gate"])).is_ok());
        assert!(check_research_fault(&with_fault(&["--admission-validator", "enforce"])).is_ok());
        assert!(check_research_fault(&with_fault(&["--admission-validator", "audit"])).is_err());
        assert!(check_research_fault(&with_fault(&[])).is_err());
    }

    #[test]
    fn the_admission_validator_is_off_by_default() {
        let args = Args::try_parse_from(["ambertheory-agent"]).expect("no flags");
        assert_eq!(args.admission_validator, AdmissionValidator::Off);
        assert!(check_research_fault(&args).is_ok());
    }
}

#[cfg(test)]
mod egress_declaration_tests {
    use super::egress_declaration;
    use serde_json::json;

    #[test]
    fn a_well_formed_declaration_is_returned_as_declared() {
        let (ips, ports) = egress_declaration(&json!({
            "allowedEgressIps": ["93.184.216.34", "127.0.0.1"], "allowedEgressPorts": [443, 80]})).unwrap();
        assert_eq!(ips, ["93.184.216.34", "127.0.0.1"]);
        assert_eq!(ports, [443, 80]);
    }

    /// Each of these used to be dropped or rewritten in silence, leaving a lease that was not the one
    /// the caller asked for. 4294967376 is 2^32 + 80: it used to arrive as port 80.
    #[test]
    fn every_entry_the_kernel_cannot_enforce_is_refused_by_name() {
        for (ips, ports, named) in [
            (json!(["example.com"]), json!([443]), "\"example.com\""),
            (json!(["::1"]), json!([443]), "\"::1\""),
            (json!(["10.0.0"]), json!([443]), "\"10.0.0\""),
            (json!(["10.0.0.1"]), json!([4294967376u64]), "4294967376"),
            (json!(["10.0.0.1"]), json!([70000]), "70000"),
            (json!(["10.0.0.1"]), json!([0]), "entry 0"),
            (json!(["10.0.0.1"]), json!(["80"]), "\"80\""),
            (json!(["10.0.0.1"]), json!([-1]), "-1"),
            (json!(["10.0.0.1"]), json!([1.5]), "1.5"),
        ] {
            let reason = egress_declaration(&json!({"allowedEgressIps": ips, "allowedEgressPorts": ports}))
                .expect_err("must refuse");
            assert!(reason.contains(named), "{reason}");
        }
        assert!(egress_declaration(&json!({"allowedEgressIps": [7], "allowedEgressPorts": [80]})).is_err());
    }

    #[test]
    fn a_lease_names_hosts_or_pinned_addresses_and_never_both() {
        use super::egress_host_declaration as hosts;
        assert_eq!(hosts(&json!({}), true), Ok(vec![]), "an absent key names nothing");
        assert_eq!(hosts(&json!({"allowedEgressHosts": null, "allowedEgressIps": ["1.1.1.1"]}), true), Ok(vec![]),
            "null is absence: every pinned-address lease from the bridge carries it");
        assert!(hosts(&json!({"allowedEgressHosts": ["pypi.org"], "allowedEgressIps": null, "allowedEgressPorts": null}), true).is_ok());
        assert_eq!(hosts(&json!({"allowedEgressHosts": []}), true), Ok(vec![]));
        let rules = hosts(&json!({"allowedEgressHosts": ["pypi.org", "*.pythonhosted.org:8443"]}), true).unwrap();
        assert_eq!(rules.iter().map(ToString::to_string).collect::<Vec<_>>(), ["pypi.org:443", "*.pythonhosted.org:8443"]);

        for (request, named) in [
            (json!({"allowedEgressHosts": ["pypi.org"], "allowedEgressIps": []}), "may name one"),
            (json!({"allowedEgressHosts": ["pypi.org"], "allowedEgressPorts": [443]}), "may name one"),
            (json!({"allowedEgressHosts": "pypi.org"}), "must be a list"),
            (json!({"allowedEgressHosts": ["pypi.org", 7]}), "must be a list"),
            (json!({"allowedEgressHosts": ["1.2.3.4"]}), "\"1.2.3.4\""),
            (json!({"allowedEgressHosts": ["PyPI.org"]}), "\"PyPI.org\""),
        ] {
            let reason = hosts(&request, true).expect_err("must refuse");
            assert!(reason.contains(named), "{reason}");
        }
        let off = hosts(&json!({"allowedEgressHosts": ["pypi.org"]}), false).unwrap_err();
        assert!(off.contains("allowNetwork is false"), "{off}");
    }
}

#[cfg(test)]
mod lease_request_tests {
    use super::{existing_working_directory, lease_identity};
    use serde_json::json;

    /// K6. The control is the first assertion: a request that names all three is read as written.
    #[test]
    fn a_request_names_its_mission_command_and_directory_or_is_told_which_it_left_out() {
        let named = json!({"missionId": "m-1", "command": "/usr/bin/id", "workingDirectory": "/srv/work"});
        assert_eq!(lease_identity(&named), Ok(("m-1", "/usr/bin/id", "/srv/work")));

        for (request, missing) in [
            (json!({"command": "/usr/bin/id", "workingDirectory": "/tmp"}), vec!["missionId"]),
            (json!({"missionId": "m-1", "workingDirectory": "/tmp"}), vec!["command"]),
            (json!({"missionId": "m-1", "command": "/usr/bin/id"}), vec!["workingDirectory"]),
            (json!({}), vec!["missionId", "command", "workingDirectory"]),
            // Present and not a name: an empty string, a number and a null name nothing either.
            (json!({"missionId": "", "command": 7, "workingDirectory": null}), vec!["missionId", "command", "workingDirectory"]),
        ] {
            assert_eq!(lease_identity(&request), Err(missing), "{request}");
        }
    }

    /// K6 and K4. A directory that is not there is refused, where it used to become /tmp; and a name
    /// that reaches a directory through a symlink is refused, since the ceiling would judge the name
    /// and the jail would bind what it points at.
    #[test]
    fn a_working_directory_is_the_directory_it_names_or_the_lease_is_refused() {
        let base = std::env::temp_dir().canonicalize().unwrap().join(format!("ambertheory_workdir_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::fs::write(base.join("file"), "").unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        let at = |name: &str| base.join(name).to_string_lossy().into_owned();

        assert_eq!(existing_working_directory(&at("real")), Ok(()), "the control");
        assert_eq!(existing_working_directory(&(at("real") + "/")), Ok(()), "a trailing slash names the same directory");
        for (dir, reason) in [
            (at("link"), "resolves to"),
            (at("link/"), "resolves to"),
            (at("missing"), "does not exist"),
            (at("file"), "not a directory"),
            (at("real/../real"), "'..'"),
            ("relative/path".to_string(), "absolute"),
        ] {
            let refusal = existing_working_directory(&dir).expect_err(&dir);
            assert!(refusal.contains(reason), "{refusal}");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }
}

#[cfg(test)]
mod frame_tests {
    use super::{read_frame, MAX_FRAME_BYTES};
    use anyhow::Result;
    use std::io::Cursor;
    use tokio::io::BufReader;

    async fn read_one(input: Vec<u8>) -> Result<(usize, String)> {
        let mut reader = BufReader::new(Cursor::new(input));
        let mut line = String::new();
        let read = read_frame(&mut reader, &mut line).await?;
        Ok((read, line))
    }

    /// The limit is the frame, not the frame plus its delimiter: one of exactly this size is legal.
    #[tokio::test]
    async fn a_frame_at_the_limit_is_read_whole() {
        let payload = "a".repeat(MAX_FRAME_BYTES);
        let (read, line) = read_one(format!("{payload}\n").into_bytes()).await.unwrap();

        assert_eq!(read, MAX_FRAME_BYTES + 1);
        assert_eq!(line.trim_end(), payload);
    }

    /// One byte more is refused, and the refusal happens before the rest can be buffered: the ten
    /// megabytes trailing this frame are never read, which is the property the auth check needed.
    #[tokio::test]
    async fn a_frame_over_the_limit_is_refused_before_it_grows() {
        let mut input = "a".repeat(MAX_FRAME_BYTES + 1).into_bytes();
        input.extend(std::iter::repeat(b'a').take(10 * 1024 * 1024));
        input.push(b'\n');

        let err = read_one(input).await.unwrap_err();

        assert!(err.to_string().contains("may not exceed"), "{err}");
    }

    /// A peer that closes without sending a newline ends the loop rather than holding the frame.
    #[tokio::test]
    async fn end_of_stream_reads_nothing() {
        let (read, line) = read_one(Vec::new()).await.unwrap();

        assert_eq!(read, 0);
        assert!(line.is_empty());
    }
}

#[cfg(test)]
mod output_tests {
    use super::{pump_output, MAX_OUTPUT_CHUNK_BYTES};
    use std::io::Cursor;
    use tokio::sync::mpsc;

    async fn frames_for(input: Vec<u8>) -> Vec<String> {
        let (tx, mut rx) = mpsc::channel(8);
        let pump = tokio::spawn(pump_output(Cursor::new(input), "STDOUT", tx));
        let mut out = Vec::new();
        while let Some(frame) = rx.recv().await {
            assert_eq!(frame["type"], "STDOUT");
            out.push(frame["data"].as_str().unwrap().to_string());
        }
        pump.await.unwrap();
        out
    }

    #[tokio::test]
    async fn a_line_arrives_as_one_frame() {
        assert_eq!(frames_for(b"hello\nworld\n".to_vec()).await, vec!["hello\n", "world\n"]);
    }

    /// The whole point of the cap: a tool's single long line no longer sits in a root process's
    /// memory in full before the first byte of it is forwarded.
    #[tokio::test]
    async fn a_line_longer_than_the_cap_is_split_and_reassembles_intact() {
        let line = "x".repeat(MAX_OUTPUT_CHUNK_BYTES * 3 + 17) + "\n";
        let frames = frames_for(line.clone().into_bytes()).await;
        assert!(frames.len() >= 4, "{} frames", frames.len());
        assert!(frames.iter().all(|f| f.len() <= MAX_OUTPUT_CHUNK_BYTES));
        assert_eq!(frames.concat(), line);
    }

    #[tokio::test]
    async fn a_multibyte_character_cut_by_the_cap_is_not_torn() {
        // 'é' is two bytes; its first byte lands exactly at the cap.
        let mut input = "a".repeat(MAX_OUTPUT_CHUNK_BYTES - 1).into_bytes();
        input.extend_from_slice("é".as_bytes());
        input.extend_from_slice(b"z\n");
        let frames = frames_for(input.clone()).await;
        assert_eq!(frames.concat(), String::from_utf8(input).unwrap());
        assert!(frames.iter().all(|f| !f.contains('\u{FFFD}')), "a character was torn: {frames:?}");
    }

    #[tokio::test]
    async fn output_with_no_trailing_newline_is_still_delivered() {
        assert_eq!(frames_for(b"no newline".to_vec()).await, vec!["no newline"]);
    }

    #[tokio::test]
    async fn bytes_that_are_not_utf8_are_replaced_rather_than_held_forever() {
        let frames = frames_for(b"ok\xff\xfe\n".to_vec()).await;
        assert_eq!(frames.len(), 1);
        assert!(frames[0].starts_with("ok") && frames[0].ends_with('\n'));
    }
}

#[cfg(test)]
mod session_tests {
    use super::{authenticated_request, hello_nonce, open_session, PROTOCOL_VERSION};
    use crate::auth::{self, PeerAuth};
    use tokio::io::BufReader;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// The point of protocol 3: a caller learns this daemon holds the token before it sends a request.
    #[tokio::test]
    async fn a_hello_is_answered_with_a_proof_of_the_token() {
        let auth = PeerAuth::from_token(TOKEN);
        let client_nonce = [7u8; auth::NONCE_BYTES];
        let hello = serde_json::json!({
            "type": "HELLO",
            "protocolVersion": PROTOCOL_VERSION,
            "clientNonce": auth::hex(&client_nonce),
        });
        let input = format!("{hello}\n");
        let mut reader = BufReader::new(input.as_bytes());
        let mut written: Vec<u8> = Vec::new();
        let mut line = String::new();

        let session = open_session(&mut reader, &mut written, &mut line, &auth)
            .await
            .unwrap()
            .expect("a HELLO opens a session");

        let challenge: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert_eq!(challenge["type"], "CHALLENGE");
        assert_eq!(challenge["serverNonce"].as_str(), Some(auth::hex(&session.server_nonce).as_str()));
        assert_eq!(
            challenge["serverProof"].as_str(),
            Some(auth::hex(&auth.daemon_proof(&client_nonce, &session.server_nonce, false)).as_str())
        );
        // A caller that did not ask for proven frames is a bridge older than the field: answered as
        // before, and told nothing it would not understand.
        assert!(!session.prove_frames);
        assert!(challenge.get("framesProven").is_none());
    }

    /// A HELLO that asks for proven frames is answered under the frames label, and says so.
    #[tokio::test]
    async fn a_hello_that_asks_for_proven_frames_is_answered_under_the_frames_label() {
        let auth = PeerAuth::from_token(TOKEN);
        let client_nonce = [9u8; auth::NONCE_BYTES];
        let hello = serde_json::json!({
            "type": "HELLO",
            "protocolVersion": PROTOCOL_VERSION,
            "clientNonce": auth::hex(&client_nonce),
            "proveFrames": true,
        });
        let input = format!("{hello}\n");
        let mut reader = BufReader::new(input.as_bytes());
        let mut written: Vec<u8> = Vec::new();
        let mut line = String::new();

        let session = open_session(&mut reader, &mut written, &mut line, &auth)
            .await
            .unwrap()
            .expect("a HELLO opens a session");

        let challenge: serde_json::Value = serde_json::from_slice(&written).unwrap();
        assert!(session.prove_frames);
        assert_eq!(challenge["framesProven"], true);
        assert_eq!(
            challenge["serverProof"].as_str(),
            Some(auth::hex(&auth.daemon_proof(&client_nonce, &session.server_nonce, true)).as_str()),
            "the agreement is bound into the proof, not only stated beside it"
        );
    }

    /// The sink wraps and numbers every frame on a connection that asked, and none on one that did not.
    #[tokio::test]
    async fn frames_are_proven_for_their_place_only_on_a_connection_that_asked() {
        let auth = std::sync::Arc::new(PeerAuth::from_token(TOKEN));
        let asked = auth::Session { client_nonce: [1; auth::NONCE_BYTES], server_nonce: [2; auth::NONCE_BYTES], prove_frames: true };
        let mut written: Vec<u8> = Vec::new();
        let mut sink = super::FrameSink::new(&mut written, &asked, &auth);
        let first = serde_json::json!({ "type": "STDOUT", "data": "hello\n" });
        let second = serde_json::json!({ "type": "EXIT", "exitCode": 0 });
        sink.send(&first).await.unwrap();
        sink.send(&second).await.unwrap();

        let lines: Vec<serde_json::Value> = String::from_utf8(written.clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        for (i, (line, frame)) in lines.iter().zip([&first, &second]).enumerate() {
            assert_eq!(line["type"], "PROVEN");
            let inner = line["frame"].as_str().expect("the frame travels as a string");
            assert_eq!(inner, frame.to_string(), "the frame's bytes are exactly what was proven");
            assert_eq!(
                line["proof"].as_str(),
                Some(auth::hex(&auth.frame_proof(&asked.client_nonce, &asked.server_nonce, i as u64, inner.as_bytes())).as_str()),
                "frame {i} is proven for its place"
            );
        }

        let did_not_ask = auth::Session { client_nonce: [1; auth::NONCE_BYTES], server_nonce: [2; auth::NONCE_BYTES], prove_frames: false };
        let mut plain: Vec<u8> = Vec::new();
        let mut sink = super::FrameSink::new(&mut plain, &did_not_ask, &auth);
        sink.send(&second).await.unwrap();
        assert_eq!(String::from_utf8(plain).unwrap(), format!("{second}\n"), "an older caller is answered as before");
    }

    /// A protocol 2 caller opens with its token in the clear. It is refused, and no session opens.
    #[tokio::test]
    async fn a_protocol_2_request_opens_no_session() {
        let auth = PeerAuth::from_token(TOKEN);
        let input = format!("{}\n", serde_json::json!({ "type": "HEALTH_CHECK", "authToken": TOKEN }));
        let mut reader = BufReader::new(input.as_bytes());
        let mut written: Vec<u8> = Vec::new();
        let mut line = String::new();

        assert!(open_session(&mut reader, &mut written, &mut line, &auth).await.unwrap().is_none());
        let refusal = String::from_utf8(written).unwrap();
        assert!(refusal.contains("protocol 3"), "{refusal}");
        assert!(!refusal.contains(TOKEN), "a refusal must not echo what it refused");

        let old = serde_json::json!({ "type": "HELLO", "protocolVersion": 2, "clientNonce": "00".repeat(32) });
        assert!(hello_nonce(&old.to_string()).is_err());
    }

    /// K10. A connection that has proved nothing is read up to a HELLO's size and no further. The
    /// control is every test above: a HELLO opens a session.
    #[tokio::test]
    async fn a_first_frame_larger_than_a_hello_is_refused_and_is_not_buffered() {
        let auth = PeerAuth::from_token(TOKEN);
        let mut input = "a".repeat(super::MAX_HELLO_BYTES + 1).into_bytes();
        input.extend(std::iter::repeat(b'a').take(super::MAX_FRAME_BYTES));
        input.push(b'\n');
        let mut reader = BufReader::new(&input[..]);
        let mut written: Vec<u8> = Vec::new();
        let mut line = String::new();

        assert!(open_session(&mut reader, &mut written, &mut line, &auth).await.unwrap().is_none());
        assert!(line.len() <= super::MAX_HELLO_BYTES + 1, "{} bytes were held for an unproven caller", line.len());
        let refusal = String::from_utf8(written).unwrap();
        assert!(refusal.contains("may not exceed") && refusal.contains("HELLO"), "{refusal}");
    }

    /// After the handshake a request stands or falls by its proof.
    #[test]
    fn a_request_is_believed_only_with_its_proof() {
        let auth = PeerAuth::from_token(TOKEN);
        let session = auth::Session { client_nonce: [1; auth::NONCE_BYTES], server_nonce: [2; auth::NONCE_BYTES], prove_frames: false };
        let request = r#"{"type":"HEALTH_CHECK"}"#;
        let frame = |proof: &[u8]| {
            serde_json::json!({ "type": "AUTHENTICATED", "proof": auth::hex(proof), "request": request }).to_string()
        };
        let proof = auth.request_proof(&session.client_nonce, &session.server_nonce, 0, request.as_bytes());

        let parsed = authenticated_request(&frame(&proof), &session, &auth, 0).unwrap();
        assert_eq!(parsed["type"], "HEALTH_CHECK");

        let replayed = authenticated_request(&frame(&proof), &session, &auth, 1).unwrap_err();
        assert!(replayed.contains("proof"), "{replayed}");
        assert!(authenticated_request(request, &session, &auth, 0).is_err(), "a bare request is not believed");
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::os::unix::process::CommandExt as _;

    /// The containment property depends on the cgroup join landing BEFORE the exec, which is the
    /// whole reason it moved into `pre_exec`. tokio's `pre_exec` delegates straight to std's, so
    /// exercising it here tests the same mechanism the daemon uses, without needing root.
    #[test]
    fn pre_exec_side_effect_lands_before_the_child_execs() {
        let path = std::env::temp_dir().join(format!("ambertheory_pre_exec_{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let c = CString::new(path.to_str().unwrap()).unwrap();

        let mut cmd = std::process::Command::new("/bin/true");
        unsafe {
            cmd.pre_exec(move || {
                let fd = libc::open(
                    c.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                    0o600 as libc::c_int,
                );
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let written = libc::write(fd, b"0\n".as_ptr().cast(), 2);
                libc::close(fd);
                if written < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let status = cmd.status().expect("spawn /bin/true");
        assert!(status.success(), "child should have run");
        assert_eq!(
            std::fs::read_to_string(&path).expect("pre_exec wrote the file"),
            "0\n",
            "pre_exec must have written before the exec replaced the image"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// K7. The child asks which cgroup it is in before it execs, and one that is not in its lease's
    /// never runs. The control is the first spawn: named its own cgroup, the same child does run.
    #[test]
    fn a_child_that_is_not_in_its_lease_cgroup_never_execs() {
        let listing = std::fs::read("/proc/self/cgroup").expect("read /proc/self/cgroup");
        let own = listing
            .split(|byte| *byte == b'\n')
            .find_map(|line| line.strip_prefix(b"0::"))
            .expect("the unified hierarchy's line")
            .to_vec();
        let spawn = |expected: Vec<u8>| {
            let mut cmd = std::process::Command::new("/bin/true");
            unsafe {
                cmd.pre_exec(move || super::confirm_cgroup_membership(&expected));
            }
            cmd.status()
        };

        assert!(spawn(own.clone()).expect("the control spawns").success());

        let mut another = own.clone();
        another.extend_from_slice(b"/mission_another");
        let mut shorter = own.clone();
        shorter.pop();
        for elsewhere in [another, shorter, Vec::new()] {
            let refused = spawn(elsewhere).expect_err("a child outside its lease's cgroup must not exec");
            assert_eq!(refused.raw_os_error(), Some(super::NOT_IN_LEASE_CGROUP), "{refused}");
        }
    }

    /// Failing the join must fail the spawn. If this ever regresses, a tool that could not be placed
    /// in its lease would run anyway - the fail-open shape this whole change exists to remove.
    #[test]
    fn pre_exec_failure_prevents_the_child_from_running() {
        let mut cmd = std::process::Command::new("/bin/true");
        unsafe {
            cmd.pre_exec(|| Err(std::io::Error::from_raw_os_error(libc::EPERM)));
        }
        assert!(
            cmd.status().is_err(),
            "a failed cgroup join must abort the spawn, never execute uncontained"
        );
    }
}
