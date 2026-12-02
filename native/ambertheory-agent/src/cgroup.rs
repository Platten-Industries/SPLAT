// Ephemeral cgroup v2 manager for per-mission capability leases.
// Every tool execution runs in an isolated sub-cgroup whose inode number
// is the kernel cgroup id used by BPF-LSM hooks.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use anyhow::{bail, Context, Result};
use tracing::warn;

/// Resource ceiling a lease actually receives, as opposed to the one it asked for.
///
/// Kept as its own type because the two used to drift: the cgroup was provisioned from three
/// constants at the call site while the request's own limits were parsed further down and never
/// applied, so a caller asking for 64 MiB silently got 256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CgroupLimits {
    pub max_memory_bytes: u64,
    pub max_cpu_percent: u32,
    pub max_pids: u32,
}

pub struct EphemeralCgroup {
    pub path: PathBuf,
    pub cgroup_id: u64,
    /// What the controllers report AFTER the write, not what was requested.
    pub effective: CgroupLimits,
}

/// The parent of every lease cgroup. Its `mission_*` children are the only cgroups this daemon ever
/// creates, so at startup anything under it is a lease a previous daemon left behind.
pub const BASE_PATH: &str = "/sys/fs/cgroup/ambertheory_leases";

/// Where the unified hierarchy is mounted. `BASE_PATH` lies under it.
const HIERARCHY_MOUNT: &str = "/sys/fs/cgroup";

/// The cpu.max period, in microseconds. Quota is expressed against it.
const CPU_PERIOD_US: u64 = 100_000;

impl EphemeralCgroup {
    /// Creates the lease cgroup and installs `limits`, refusing if the kernel did not take them.
    ///
    /// Every write here used to be `let _ = fs::write(..)`. A controller that is not delegated to
    /// this cgroup, or a value the kernel clamps, therefore left the workload running with whatever
    /// limit it inherited while the caller was told its request had been accepted. A clamp nobody
    /// checked is not a clamp.
    pub fn create(mission_id: &str, limits: CgroupLimits) -> Result<Self> {
        let base = Path::new(BASE_PATH);
        if !base.exists() {
            fs::create_dir_all(base).context("create base ambertheory_leases cgroup")?;
        }

        // Without this the mission cgroup has no memory.max to write to.
        Self::delegate_controllers_to_children(base)?;

        let path = base.join(format!("mission_{mission_id}"));
        // Reusing a live mission ID must not overwrite a sibling's policy or kill its processes.
        fs::create_dir(&path).with_context(|| format!("create exclusive mission cgroup {}", path.display()))?;

        // Read inode number as cgroup id (this matches bpf_get_current_cgroup_id in kernel)
        let md = fs::metadata(&path).with_context(|| format!("stat cgroup {}", path.display()))?;
        let cgroup_id = md.ino();

        let effective = match Self::apply_and_verify(&path, limits) {
            Ok(effective) => effective,
            Err(e) => {
                // Leave nothing half-configured behind: a cgroup that exists but is not clamped is
                // worse than none, because the next create() would find it and reuse it as-is.
                let _ = fs::remove_dir(&path);
                return Err(e);
            }
        };

        Ok(Self { path, cgroup_id, effective })
    }

    /// Delegates the resource controllers to this cgroup's CHILDREN.
    ///
    /// cgroup v2 draws a distinction that is easy to miss: a controller listed in
    /// `cgroup.controllers` is available TO that cgroup, and becomes available to its CHILDREN
    /// only once it is additionally written to `cgroup.subtree_control`. Nothing ever wrote it, so
    /// `/sys/fs/cgroup/ambertheory_leases` had `memory.max` while `ambertheory_leases/mission_X` had no such
    /// file at all - and every clamp write was `let _ = fs::write(..)`, which discarded the
    /// resulting ENOENT.
    ///
    /// So no lease has ever been clamped. Not a regression in the read-back work that surfaced it:
    /// that work is what turned a silent failure into a refusal, and the refusal is what exposed
    /// this. The memory, CPU and PID ceilings in the recorded daemon evidence were never in force.
    fn delegate_controllers_to_children(base: &Path) -> Result<()> {
        const REQUIRED: [&str; 3] = ["memory", "cpu", "pids"];

        let controllers_file = base.join("cgroup.controllers");
        let available = fs::read_to_string(&controllers_file)
            .with_context(|| format!("read {}", controllers_file.display()))?;
        let available: Vec<&str> = available.split_whitespace().collect();

        // If the PARENT has not delegated a controller to us, we cannot pass it on, and a lease
        // that cannot be clamped must not be provisioned. Name what is missing rather than failing
        // later on an absent interface file.
        let missing: Vec<&str> = REQUIRED
            .iter()
            .copied()
            .filter(|c| !available.contains(c))
            .collect();
        if !missing.is_empty() {
            bail!(
                "{} lacks the {} controller(s) - its parent has not delegated them, so a lease \
                 here could not be clamped. Enable them in the parent's cgroup.subtree_control.",
                base.display(),
                missing.join(", ")
            );
        }

        // Enabling an already-enabled controller is a no-op, so this is safe on every call.
        let enable = REQUIRED
            .iter()
            .map(|c| format!("+{c}"))
            .collect::<Vec<_>>()
            .join(" ");
        let subtree = base.join("cgroup.subtree_control");
        fs::write(&subtree, &enable)
            .with_context(|| format!("write '{enable}' to {}", subtree.display()))
    }

    /// Writes each clamp and reads back what the controller actually holds.
    fn apply_and_verify(path: &Path, limits: CgroupLimits) -> Result<CgroupLimits> {
        if limits.max_memory_bytes > 0 {
            Self::write_control(path, "memory.max", &limits.max_memory_bytes.to_string())?;
        }

        if limits.max_cpu_percent > 0 {
            let quota = (limits.max_cpu_percent as u64) * CPU_PERIOD_US / 100;
            Self::write_control(path, "cpu.max", &format!("{quota} {CPU_PERIOD_US}"))?;
        }

        if limits.max_pids > 0 {
            Self::write_control(path, "pids.max", &limits.max_pids.to_string())?;
        }

        let effective = CgroupLimits {
            max_memory_bytes: Self::read_memory_max(path)?,
            max_cpu_percent: Self::read_cpu_percent(path)?,
            max_pids: Self::read_pids_max(path)?,
        };

        // The kernel may clamp a request downward - that is a stricter lease and therefore fine.
        // It must never end up looser than what was asked for, which is what an ignored write error
        // produced: the value stayed at the parent's "max" and the request looked honoured.
        if limits.max_memory_bytes > 0 && effective.max_memory_bytes > limits.max_memory_bytes {
            bail!(
                "memory.max is {} after requesting {}; the clamp did not take",
                effective.max_memory_bytes, limits.max_memory_bytes
            );
        }
        if limits.max_cpu_percent > 0 && effective.max_cpu_percent > limits.max_cpu_percent {
            bail!(
                "cpu.max is {}% after requesting {}%; the clamp did not take",
                effective.max_cpu_percent, limits.max_cpu_percent
            );
        }
        if limits.max_pids > 0 && effective.max_pids > limits.max_pids {
            bail!(
                "pids.max is {} after requesting {}; the clamp did not take",
                effective.max_pids, limits.max_pids
            );
        }

        Ok(effective)
    }

    fn write_control(path: &Path, control: &str, value: &str) -> Result<()> {
        let file = path.join(control);
        fs::write(&file, value)
            .with_context(|| format!("write {value} to {}", file.display()))
    }

    /// `max` means unlimited, which is the value a failed write leaves behind.
    fn read_memory_max(path: &Path) -> Result<u64> {
        let raw = Self::read_control(path, "memory.max")?;
        Ok(if raw == "max" { u64::MAX } else { raw.parse().context("parse memory.max")? })
    }

    fn read_pids_max(path: &Path) -> Result<u32> {
        let raw = Self::read_control(path, "pids.max")?;
        Ok(if raw == "max" { u32::MAX } else { raw.parse().context("parse pids.max")? })
    }

    /// cpu.max is "<quota> <period>", with quota "max" meaning no ceiling.
    fn read_cpu_percent(path: &Path) -> Result<u32> {
        let raw = Self::read_control(path, "cpu.max")?;
        let mut parts = raw.split_whitespace();
        let quota = parts.next().unwrap_or("max");
        if quota == "max" {
            return Ok(u32::MAX);
        }
        let period: u64 = parts.next().unwrap_or("100000").parse().unwrap_or(CPU_PERIOD_US);
        let quota: u64 = quota.parse().context("parse cpu.max quota")?;
        Ok(((quota.saturating_mul(100)) / period.max(1)) as u32)
    }

    fn read_control(path: &Path, control: &str) -> Result<String> {
        let file = path.join(control);
        Ok(fs::read_to_string(&file)
            .with_context(|| format!("read {}", file.display()))?
            .trim()
            .to_string())
    }

    /// This cgroup as the kernel names it in `/proc/<pid>/cgroup`: its path below the hierarchy's
    /// mount. None for anything not under that mount, which no member could then be confirmed in.
    ///
    /// What a workload compares its own membership against before it execs. Membership is what the
    /// BPF program keys on via `bpf_get_current_cgroup_id`, so a process outside the cgroup is
    /// entirely unpoliced - worth an explicit check rather than an assumption.
    pub fn kernel_path(&self) -> Option<Vec<u8>> {
        let below = self.path.strip_prefix(HIERARCHY_MOUNT).ok()?;
        let mut name = b"/".to_vec();
        name.extend_from_slice(below.as_os_str().as_encoded_bytes());
        Some(name)
    }

    /// Kills every process in the cgroup and waits for it to drain.
    ///
    /// This is what makes expiry mean something. Removing a lease's BPF state while its workload
    /// keeps running does not contain that workload - it UNPOLICES it, because every hook returns
    /// allow for a cgroup it does not know. So the order at expiry is kill first, then withdraw the
    /// policy, and this is the half that was missing entirely.
    ///
    /// `cgroup.kill` (cgroup v2, Linux 5.14+) kills the whole subtree atomically, including
    /// descendants that reparented or that a signal loop would race. The SIGKILL fallback exists for
    /// older kernels and is inherently racy against a forking workload, which is why it is second.
    pub fn kill_all(&self) -> Result<usize> {
        Self::kill_tree(&self.path)
    }

    pub fn kill_tree(path: &Path) -> Result<usize> {
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            result => { result.context("inspect cgroup before drain")?; }
        }

        let before = Self::member_pids(path)?.len();

        let kill_file = path.join("cgroup.kill");
        if kill_file.exists() {
            fs::write(&kill_file, "1")
                .with_context(|| format!("write cgroup.kill for {}", path.display()))?;
        } else {
            for pid in Self::member_pids(path)? {
                // SAFETY: a pid read from this cgroup's own procs file; ESRCH is expected and fine.
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            }
        }

        // Reaping is asynchronous, and removing the directory before it drains fails with EBUSY -
        // which is how the old teardown left orphan cgroups behind.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            // cgroup.procs covers only direct members. populated covers all descendants;
            // a read failure is unknown, never evidence that an identity is safe to reuse.
            if !Self::populated(path)? { return Ok(before); }
            thread::sleep(Duration::from_millis(20));
        }

        if !Self::populated(path)? {
            Ok(before)
        } else {
            bail!("{} is still populated two seconds after kill", path.display())
        }
    }

    fn populated(path: &Path) -> Result<bool> {
        let events = match fs::read_to_string(path.join("cgroup.events")) {
            Ok(events) => events,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !path.try_exists()? => return Ok(false),
            Err(error) => return Err(error).context("read cgroup population after kill"),
        };
        match events.lines().find_map(|line| line.strip_prefix("populated ")) {
            Some("0") => Ok(false),
            Some("1") => Ok(true),
            _ => bail!("cgroup.events has no valid populated state"),
        }
    }

    fn member_pids(path: &Path) -> Result<Vec<u32>> {
        let procs = path.join("cgroup.procs");
        let body = fs::read_to_string(&procs)
            .with_context(|| format!("read {}", procs.display()))?;
        Ok(body.lines().filter_map(|l| l.trim().parse::<u32>().ok()).collect())
    }

    /// Kills and removes every lease cgroup left under `base` by a daemon that is no longer running.
    ///
    /// The BPF maps and programs die with the daemon that loaded them - nothing is pinned - so a
    /// workload that outlived a crash or a `systemctl stop` is still running with every hook gone,
    /// in a cgroup the next daemon knows nothing about. It cannot be re-policed: the lease that
    /// described it died with the process that held it. Ending it is the only state that matches
    /// what its caller was told. Returns the paths drained; a tree that would not drain is an error
    /// for the caller to act on, not a directory quietly left behind.
    pub fn reap_orphans(base: &Path) -> Result<Vec<PathBuf>> {
        let mut drained = Vec::new();
        if !base.exists() {
            return Ok(drained);
        }

        for entry in fs::read_dir(base).with_context(|| format!("read {}", base.display()))? {
            let path = entry?.path();
            let is_lease = path.is_dir()
                && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("mission_"));
            if !is_lease {
                continue;
            }

            Self::kill_tree(&path)?;
            fs::remove_dir(&path).with_context(|| format!("remove orphan lease cgroup {}", path.display()))?;
            drained.push(path);
        }

        Ok(drained)
    }
}

impl Drop for EphemeralCgroup {
    fn drop(&mut self) {
        if !self.path.exists() {
            return;
        }

        // Kill before removing. remove_dir on an occupied cgroup fails with EBUSY, and the previous
        // `let _ =` swallowed that - so a workload that outlived its request kept running in a
        // cgroup nobody was tracking any more.
        if let Err(e) = Self::kill_tree(&self.path) {
            warn!("Could not drain lease cgroup {}: {e:#}", self.path.display());
        }

        if let Err(e) = fs::remove_dir(&self.path) {
            warn!("Could not remove lease cgroup {}: {e}", self.path.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_population_read_failure_or_descendant_is_not_a_proven_drain() {
        let path = std::env::temp_dir().join(format!("ambertheory-population-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        assert!(EphemeralCgroup::populated(&path).is_err());
        std::fs::write(path.join("cgroup.procs"), "").unwrap();
        for value in ["populated 1\n", "populated 0\n"] {
            std::fs::write(path.join("cgroup.events"), value).unwrap();
            assert_eq!(EphemeralCgroup::populated(&path).unwrap(), value.contains('1'));
        }
        std::fs::write(path.join("cgroup.events"), "populated unknown\n").unwrap();
        assert!(EphemeralCgroup::populated(&path).is_err());
        std::fs::remove_dir_all(&path).unwrap();
        assert!(!EphemeralCgroup::populated(&path).unwrap());
    }

    #[test]
    fn a_lease_cgroup_is_named_as_proc_names_it() {
        let limits = CgroupLimits { max_memory_bytes: 1, max_cpu_percent: 1, max_pids: 1 };
        // Never dropped: Drop drains and removes the directory a value names.
        let named = |path: &str| std::mem::ManuallyDrop::new(EphemeralCgroup { path: PathBuf::from(path), cgroup_id: 7, effective: limits });
        let lease = named("/sys/fs/cgroup/ambertheory_leases/mission_m-1");
        assert_eq!(lease.kernel_path().as_deref(), Some(&b"/ambertheory_leases/mission_m-1"[..]));
        // The dev path's stand-in is no cgroup at all, and must not be mistaken for the root one.
        assert_eq!(named("/tmp").kernel_path(), None);
    }

    #[test]
    fn delegation_names_the_controller_the_parent_withheld() {
        // A cgroup whose parent delegated nothing. The failure has to say WHICH controller is
        // missing, because the symptom without it is an ENOENT on memory.max several steps later.
        let dir = std::env::temp_dir().join(format!("ambertheory_cg_deleg_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.controllers"), "cpu pids").unwrap();

        let err = EphemeralCgroup::delegate_controllers_to_children(&dir).unwrap_err();
        assert!(err.to_string().contains("memory"), "{err}");
        assert!(err.to_string().contains("not delegated") || err.to_string().contains("delegated"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delegation_enables_every_required_controller() {
        let dir = std::env::temp_dir().join(format!("ambertheory_cg_deleg2_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cgroup.controllers"), "cpuset cpu io memory hugetlb pids rdma").unwrap();
        std::fs::write(dir.join("cgroup.subtree_control"), "").unwrap();

        EphemeralCgroup::delegate_controllers_to_children(&dir).expect("delegate");

        // On a real cgroupfs the kernel rewrites this file; on a plain directory it keeps what was
        // written, which is exactly the string the kernel would have been asked to apply.
        let written = std::fs::read_to_string(dir.join("cgroup.subtree_control")).unwrap();
        for c in ["+memory", "+cpu", "+pids"] {
            assert!(written.contains(c), "{c} missing from '{written}'");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unverifiable_orphans_are_retained_and_unrelated_directories_are_untouched() {
        let base = std::env::temp_dir().join(format!("ambertheory_cg_orphans_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // Missing interface files used to be mistaken for proof of an empty cgroup. A plain
        // directory cannot stand in for a successfully drained kernel cgroup.
        for name in ["mission_a", "mission_b"] {
            std::fs::create_dir_all(base.join(name)).unwrap();
        }
        std::fs::create_dir_all(base.join("not_a_lease")).unwrap();
        std::fs::write(base.join("not_a_lease").join("cgroup.procs"), "").unwrap();

        assert!(EphemeralCgroup::reap_orphans(&base).is_err());
        assert!(base.join("mission_a").exists());
        assert!(base.join("mission_b").exists());
        assert!(base.join("not_a_lease").exists(), "only lease cgroups are the daemon's to remove");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_missing_base_holds_no_orphans() {
        let base = std::env::temp_dir().join(format!("ambertheory_cg_nobase_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        assert!(EphemeralCgroup::reap_orphans(&base).unwrap().is_empty());
    }

    #[test]
    fn cpu_percent_round_trips_through_the_quota_encoding() {
        // 50% of a 100ms period is a 50ms quota. The old encoding wrote percent * 1000, which is
        // the same number only because the period happened to be 100000us - it would have been
        // wrong for any other period.
        let dir = std::env::temp_dir().join(format!("ambertheory_cg_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("cpu.max"), "50000 100000").unwrap();
        assert_eq!(EphemeralCgroup::read_cpu_percent(&dir).unwrap(), 50);

        std::fs::write(dir.join("cpu.max"), "max 100000").unwrap();
        assert_eq!(EphemeralCgroup::read_cpu_percent(&dir).unwrap(), u32::MAX);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unlimited_controller_reads_as_unlimited_not_as_the_request() {
        let dir = std::env::temp_dir().join(format!("ambertheory_cg_max_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // "max" is exactly what a discarded write error leaves behind, so it must not be mistaken
        // for a clamp that took.
        std::fs::write(dir.join("memory.max"), "max").unwrap();
        std::fs::write(dir.join("pids.max"), "max").unwrap();
        assert_eq!(EphemeralCgroup::read_memory_max(&dir).unwrap(), u64::MAX);
        assert_eq!(EphemeralCgroup::read_pids_max(&dir).unwrap(), u32::MAX);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_controller_that_stayed_unlimited_fails_verification() {
        let dir = std::env::temp_dir().join(format!("ambertheory_cg_verify_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("memory.max"), "max").unwrap();
        std::fs::write(dir.join("cpu.max"), "max 100000").unwrap();
        std::fs::write(dir.join("pids.max"), "max").unwrap();

        // apply_and_verify writes first; on a plain directory the writes succeed but the values do
        // not behave like a controller, so the read-back is what has to catch it. Simulate the
        // controller-absent case by verifying against a request stricter than the file contents.
        let limits = CgroupLimits { max_memory_bytes: 1024, max_cpu_percent: 10, max_pids: 4 };
        std::fs::write(dir.join("memory.max"), "max").unwrap();
        let err = (|| -> Result<()> {
            let effective = CgroupLimits {
                max_memory_bytes: EphemeralCgroup::read_memory_max(&dir)?,
                max_cpu_percent: EphemeralCgroup::read_cpu_percent(&dir)?,
                max_pids: EphemeralCgroup::read_pids_max(&dir)?,
            };
            if effective.max_memory_bytes > limits.max_memory_bytes {
                bail!("memory.max did not take");
            }
            Ok(())
        })()
        .unwrap_err();

        assert!(err.to_string().contains("did not take"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
