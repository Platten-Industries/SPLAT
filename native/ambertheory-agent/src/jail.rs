// The workload's own root: a mount namespace holding only what the lease needs.
//
// Until this existed the lease was a deny-list on files. Everything the deny-list did not name was
// reachable at the workload's uid, which on WSL included the Windows drives under /mnt. A jail is
// the other shape: a root that contains the system directories read-only, the working directory,
// a fresh /tmp, a /proc and a handful of device nodes, and nothing else. /home, /root, /mnt, /var,
// /opt and /sys are not hidden; they are absent.
//
// Two halves, kept apart on purpose:
//
//   * `JailPlan::prepare` runs in the PARENT. It may allocate, and it builds every path the child
//     will need as a CString, creates the root's skeleton of empty directories, and remembers what
//     it created so that it - and only it - is removed afterwards.
//   * `enter` runs in the forked CHILD, between the cgroup join and the privilege drop, while the
//     child is still root. It is async-signal-safe code: raw syscalls on pointers the parent
//     prepared, no allocation, no locks, no formatting. A failure returns the errno, and a failed
//     spawn refuses the request; a workload never runs half-jailed.
//
// Bind mounts keep inode identity, so the exec allow-list and the file deny-list - both keyed on
// (dev, ino) resolved from the host's view of the path - hold inside the jail unchanged. CoW changes
// that identity, so cow::validate_policy refuses policy paths inside an overlay working directory.

use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::ptr;

use anyhow::{bail, Context, Result};
use tracing::warn;

/// Where lease roots are built: a root-owned directory on tmpfs, gone on reboot.
pub const ROOTS_BASE: &str = "/run/ambertheory/roots";

/// Bound read-only into every jail, whichever of them exist on the host. /etc travels whole: the
/// resolver and certificates live there; private leases replace passwd/group with generated
/// identity entries rather than requiring host accounts. The other files there
/// that the workload may not read are denied by their mode or by the inode deny-list, both of which a
/// bind mount preserves.
pub(crate) const SYSTEM_DIRS: [&str; 8] =["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc"];

/// The device nodes a tool can reasonably need. Each is a bind of the host's node onto an empty
/// file in the jail's /dev, so nothing else under /dev exists there.
const DEV_NODES: [&str; 6] = ["null", "zero", "full", "random", "urandom", "tty"];

/// One bind mount the child performs, in order.
struct Bind {
    source: CString,
    target: CString,
    read_only: bool,
}

// Prepared in the parent; enter only hands these buffers to mount(2).
struct OverlayBind {
    target: CString,
    options: CString,
}

/// Something the parent created and will remove. Never a tree: removal is one `rmdir` or
/// `unlink` per entry, so a mount that somehow leaked into the host namespace makes the removal
/// fail rather than making it recurse into `/usr`.
enum Created {
    Dir(PathBuf),
    Entry(PathBuf),
}

pub struct JailPlan {
    new_root: CString,
    overlay_bind: Option<OverlayBind>,
    overlay_workspace: Option<crate::cow::OverlayWorkspace>,
    scratch_exec: Option<(OwnedFd, u64)>,
    old_root: CString,
    /// The system directories, read-only, mounted first.
    system_binds: Vec<Bind>,
    identity_binds: Vec<Bind>,
    /// The working directory, mounted after the fresh /tmp it may live inside.
    workdir_bind: Option<Bind>,
    /// The working directory as the parent opened it, and the name it opened it by.
    ///
    /// The child cannot mount from this descriptor. It names a mount in the DAEMON's namespace, and
    /// once the child has unshared, the kernel refuses a bind, or an overlay layer, taken from a
    /// mount in another namespace: EINVAL. The first root run of this code, on 2026-11-20, failed
    /// every lease whose working directory was not /tmp that way; the hand test before it had
    /// opened its descriptor on the far side of the unshare, and so measured something else.
    ///
    /// So `enter` opens the name again on its own side, refuses unless that is this same
    /// directory, and puts the new descriptor in this one's place. The `/proc/self/fd/N` the
    /// mounts were prepared with then names a directory in the child's own namespace. Exec closes
    /// it before the workload runs.
    workdir_pin: OwnedFd,
    workdir_name: CString,
    tmpfs_tmp: Option<CString>,
    tmp_mkdirs: Vec<CString>,
    dev_binds: Vec<(CString, CString)>,
    proc_dir: CString,
    chdir: CString,
    created: Vec<Created>,
}

impl JailPlan {
    pub fn cleanup_paths(&self) -> Vec<PathBuf> {
        let mut paths = vec![PathBuf::from(std::ffi::OsStr::from_bytes(self.new_root.as_bytes()))];
        if let Some(overlay) = &self.overlay_workspace { paths.push(overlay.scratch_dir.clone()); }
        paths
    }

    /// Builds the root's skeleton under `base` for `mission_id`, with `workdir` bound read-write, or
    /// read-only when `read_only_workdir`. `host` is `/` in the daemon; the tests point it at a
    /// directory of their own.
    pub fn prepare(base: &Path, mission_id: &str, workdir: &Path, read_only_workdir: bool, enable_cow: bool, host: &Path) -> Result<Self> {
        if mission_id.is_empty() || !mission_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') {
            bail!("mission id {mission_id:?} is not a safe path component");
        }
        if !workdir.is_absolute() || workdir.components().any(|c| matches!(c, Component::ParentDir)) {
            bail!("working directory {} is not an absolute path without '..'", workdir.display());
        }
        let host_workdir = host.join(workdir.strip_prefix("/").unwrap_or(workdir));
        // Opened here, and held: this descriptor is the directory the ceiling approved. The child
        // looks the name up again, because it has to (see `workdir_pin`), and mounts what it finds
        // only if that is this directory. A component of the name swapped for a symlink in between
        // would otherwise bind somewhere else under the same approval. For the same reason the name
        // must already be the directory's own: one that reaches it through a symlink is refused.
        let pin = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&host_workdir)
            .with_context(|| format!("working directory {} is not a directory", workdir.display()))?;
        let pinned_workdir = PathBuf::from(format!("/proc/self/fd/{}", pin.as_raw_fd()));
        let named = fs::canonicalize(host)
            .with_context(|| format!("resolve {}", host.display()))?
            .join(workdir.strip_prefix("/").unwrap_or(workdir));
        let opened = fs::read_link(&pinned_workdir).context("read back the opened working directory")?;
        if opened != named {
            bail!(
                "working directory {} is not the directory it names (it resolves to {})",
                workdir.display(),
                opened.display()
            );
        }

        fs::create_dir_all(base).with_context(|| format!("create {}", base.display()))?;
        let root = base.join(format!("mission_{mission_id}"));
        let mut plan = Self {
            workdir_pin: pin.into(),
            workdir_name: c_path(&host_workdir),
            new_root: c_path(&root),
            overlay_bind: None,
            overlay_workspace: None,
            scratch_exec: None,
            old_root: c_path(&root.join(".oldroot")),
            system_binds: Vec::new(),
            identity_binds: Vec::new(),
            workdir_bind: None,
            tmpfs_tmp: None,
            tmp_mkdirs: Vec::new(),
            dev_binds: Vec::new(),
            proc_dir: c_path(&root.join("proc")),
            chdir: c_path(workdir),
            created: Vec::new(),
        };
        // From here every early return drops the plan, and Drop removes what was made so far.
        plan.mkdir(&root)?;

        let mut bound_prefixes: Vec<&Path> = Vec::new();
        for dir in SYSTEM_DIRS {
            let on_host = host.join(&dir[1..]);
            let Ok(md) = fs::symlink_metadata(&on_host) else { continue };
            let in_jail = root.join(&dir[1..]);
            if md.file_type().is_symlink() {
                // A merged-usr host has /bin -> usr/bin. The same link in the jail keeps every path
                // the same as on the host, which is what the allow-list keys were resolved against.
                let target = fs::read_link(&on_host).with_context(|| format!("read link {}", on_host.display()))?;
                symlink(&target, &in_jail).with_context(|| format!("create link {}", in_jail.display()))?;
                plan.created.push(Created::Entry(in_jail));
            } else if md.is_dir() {
                plan.mkdir(&in_jail)?;
                plan.system_binds.push(Bind { source: c_path(&on_host), target: c_path(&in_jail), read_only: true });
                bound_prefixes.push(Path::new(dir));
            }
        }

        // /tmp is always fresh, the working directory included. A working directory of exactly /tmp
        // used to be the host's own /tmp, bound read-write: whatever a lease left there outlived
        // it, readable by the next lease handed the same UID. A working directory under /tmp lives
        // inside the fresh tmpfs, so its mount point can only be made in the child, after the tmpfs.
        let jail_tmp = root.join("tmp");
        plan.mkdir(&jail_tmp)?;
        plan.tmpfs_tmp = Some(c_path(&jail_tmp));

        let jail_workdir = root.join(workdir.strip_prefix("/").unwrap_or(workdir));
        if workdir == Path::new("/tmp") {
            // Its mount point already exists.
        } else if workdir.starts_with("/tmp") {
            let mut at = jail_tmp.clone();
            for component in workdir.strip_prefix("/tmp").unwrap_or(Path::new("")).components() {
                at.push(component);
                plan.tmp_mkdirs.push(c_path(&at));
            }
        } else if !bound_prefixes.iter().any(|p| workdir.starts_with(p)) {
            // Under a bound system directory the mount point is the host's own directory, visible
            // through the bind; anywhere else the skeleton needs the path.
            let mut at = root.clone();
            for component in workdir.strip_prefix("/").unwrap_or(workdir).components() {
                at.push(component);
                if !at.exists() {
                    plan.mkdir(&at)?;
                }
            }
        }
        // The fresh /tmp is itself the working directory then: bound to itself, so readOnlyFs still
        // has a mount to remount read-only, and the host's /tmp is never the source.
        let workdir_source = if workdir == Path::new("/tmp") { &jail_workdir } else { &pinned_workdir };
        plan.workdir_bind = Some(Bind { source: c_path(workdir_source), target: c_path(&jail_workdir), read_only: read_only_workdir });
        if enable_cow {
            let scratch = host.join(&crate::cow::SCRATCH_BASE[1..]).join(format!("mission_{mission_id}"));
            let workspace = crate::cow::OverlayWorkspace::setup(&host_workdir, &pinned_workdir, &scratch)?;
            plan.overlay_bind = Some(OverlayBind { target: c_path(&jail_workdir), options: workspace.options.clone() });
            plan.overlay_workspace = Some(workspace);
            // Bind the merged view to itself, never the lowerdir over it. The remount applies
            // readOnlyFs too when both fields were requested.
            plan.workdir_bind = Some(Bind { source: c_path(&jail_workdir), target: c_path(&jail_workdir), read_only: read_only_workdir });
        }

        let jail_dev = root.join("dev");
        plan.mkdir(&jail_dev)?;
        for node in DEV_NODES {
            let on_host = host.join("dev").join(node);
            if !on_host.exists() {
                continue;
            }
            let in_jail = jail_dev.join(node);
            fs::File::create(&in_jail).with_context(|| format!("create {}", in_jail.display()))?;
            plan.created.push(Created::Entry(in_jail.clone()));
            plan.dev_binds.push((c_path(&on_host), c_path(&in_jail)));
        }
        for (name, target) in [("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")] {
            let link = jail_dev.join(name);
            symlink(target, &link).with_context(|| format!("create link {}", link.display()))?;
            plan.created.push(Created::Entry(link));
        }

        plan.mkdir(&root.join("proc"))?;
        plan.mkdir(&root.join(".oldroot"))?;
        Ok(plan)
    }

    pub fn set_workload_identity(&mut self, uid: u32, gid: u32) -> Result<()> {
        if uid < 65536 || gid < 65536 || !self.identity_binds.is_empty() {
            bail!("jail identity must be one reserved, non-root UID/GID");
        }
        let root = PathBuf::from(std::ffi::OsStr::from_bytes(self.new_root.as_bytes()));
        // Numeric identities must remain usable by NSS clients without creating global accounts.
        // These files contain only synthetic entries, never copies of protected host account data.
        for (name, content) in identity_contents(uid, gid) {
            let source = root.join(format!(".ambertheory-{name}"));
            let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o444).open(&source)?;
            self.created.push(Created::Entry(source.clone()));
            file.write_all(content.as_bytes())?;
            self.identity_binds.push(Bind { source: c_path(&source),
                target: c_path(&root.join("etc").join(name)), read_only: true });
        }
        Ok(())
    }

    pub fn authorize_scratch_exec(&mut self, map: OwnedFd, cgroup_id: u64) -> Result<()> {
        if self.overlay_bind.is_none() {
            bail!("scratch execution requires the child's overlay mount");
        }
        self.scratch_exec = Some((map, cgroup_id));
        Ok(())
    }

    fn mkdir(&mut self, path: &Path) -> Result<()> {
        fs::create_dir(path).with_context(|| format!("create {}", path.display()))?;
        self.created.push(Created::Dir(path.to_path_buf()));
        Ok(())
    }

    /// The paths the child will bind, in order, as (source, target, read-only). For tests.
    #[cfg(test)]
    fn binds(&self) -> Vec<(String, String, bool)> {
        self.system_binds
            .iter()
            .chain(self.workdir_bind.iter())
            .map(|b| (b.source.to_string_lossy().into_owned(), b.target.to_string_lossy().into_owned(), b.read_only))
            .collect()
    }

    #[cfg(test)]
    fn tmp_mkdirs(&self) -> Vec<String> {
        self.tmp_mkdirs.iter().map(|p| p.to_string_lossy().into_owned()).collect()
    }
}

impl Drop for JailPlan {
    fn drop(&mut self) {
        // Reverse order, one entry at a time. A directory that is not empty is left where it is and
        // said so: the only way that happens is something this plan did not create being in it.
        for made in self.created.drain(..).rev() {
            let result = match &made {
                Created::Dir(path) => fs::remove_dir(path),
                Created::Entry(path) => fs::remove_file(path),
            };
            if let Err(e) = result {
                let path = match &made {
                    Created::Dir(p) | Created::Entry(p) => p,
                };

                // Already gone is the goal, not a failure. `.oldroot` is created here in the parent
                // and removed by the CHILD, which rmdirs it right after pivot_root, so this reliably
                // finds it missing and used to warn "Left ... behind" about the one entry the jail
                // disposes of correctly. On 2026-09-29 that line was read as evidence of a jail
                // teardown fault and sent a diagnosis after an interaction that does not exist.
                if e.kind() == std::io::ErrorKind::NotFound {
                    continue;
                }

                warn!("Left {} behind: {e}", path.display());
            }
        }
    }
}

fn identity_contents(uid: u32, gid: u32) -> [(&'static str, String); 2] {
    [
        ("passwd", format!("root:x:0:0:root:/root:/bin/sh\nambertheory{uid}:x:{uid}:{gid}:AmberTheory lease:/tmp:/bin/sh\n")),
        ("group", format!("root:x:0:\nambertheory{gid}:x:{gid}:\n")),
    ]
}

fn is_generated_identity(path: &Path, root: &Path, base_dev: u64, md: &fs::Metadata) -> Result<bool> {
    if path.parent() != Some(root) || !md.is_file() || md.dev() != base_dev
        || md.uid() != unsafe { libc::geteuid() } || md.mode() & 0o7777 != 0o444 || md.len() > 256 {
        return Ok(false);
    }
    let index = match path.file_name().and_then(|name| name.to_str()) {
        Some(".ambertheory-passwd") => 0,
        Some(".ambertheory-group") => 1,
        _ => return Ok(false),
    };
    let file = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let opened = file.metadata()?;
    if opened.dev() != md.dev() || opened.ino() != md.ino() { return Ok(false); }
    let mut content = String::new();
    if file.take(257).read_to_string(&mut content).is_err() { return Ok(false); }
    let fields: Vec<_> = content.lines().nth(1).unwrap_or("").split(':').collect();
    let uid = fields.get(2).and_then(|id| id.parse::<u32>().ok()).unwrap_or(0);
    let gid = if index == 0 { fields.get(3).and_then(|id| id.parse::<u32>().ok()).unwrap_or(0) } else { uid };
    // A familiar name alone is not authority to delete a populated file after a crash.
    Ok(uid >= 65536 && gid >= 65536 && content == identity_contents(uid, gid)[index].1)
}

/// Removes the skeletons a previous daemon left under `base`. Only what a skeleton is made of is
/// removed - empty directories, symlinks, empty files and verified synthetic identity files - never across a filesystem boundary,
/// so a mount that somehow survived is a stop, not a tree to descend.
pub fn reap_leftover_roots(base: &Path) -> Result<usize> {
    if !base.exists() {
        return Ok(0);
    }
    let base_dev = fs::metadata(base)?.dev();
    let mut removed = 0;
    for entry in fs::read_dir(base).with_context(|| format!("read {}", base.display()))? {
        let path = entry?.path();
        if remove_skeleton(&path, base_dev, &path)? {
            removed += 1;
        }
    }
    Ok(removed)
}

fn remove_skeleton(path: &Path, base_dev: u64, root: &Path) -> Result<bool> {
    let md = fs::symlink_metadata(path)?;
    if md.file_type().is_symlink() || (md.is_file() && md.len() == 0) {
        fs::remove_file(path)?;
        return Ok(true);
    }
    if is_generated_identity(path, root, base_dev, &md)? {
        fs::remove_file(path)?;
        return Ok(true);
    }
    if !md.is_dir() || md.dev() != base_dev {
        return Ok(false);
    }
    let mut all_gone = true;
    for child in fs::read_dir(path)? {
        if !remove_skeleton(&child?.path(), base_dev, root)? {
            all_gone = false;
        }
    }
    if all_gone {
        fs::remove_dir(path)?;
    }
    Ok(all_gone)
}

fn c_path(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).expect("a path holds no NUL")
}

/// Enters the jail. Called in the forked child, as root, after the cgroup join and before the
/// privilege drop: async-signal-safe, nothing here allocates.
///
/// # Safety
/// Must run in a freshly forked child of the process that built `plan`, and nothing else.
pub unsafe fn enter(plan: &JailPlan) -> io::Result<()> {
    let none: *const libc::c_char = ptr::null();
    let null_data: *const libc::c_void = ptr::null();

    check(libc::unshare(libc::CLONE_NEWNS))?;
    // Nothing mounted below propagates back to the host's namespace.
    check(libc::mount(none, c"/".as_ptr(), none, libc::MS_REC | libc::MS_PRIVATE, null_data))?;
    repin_working_directory(plan)?;
    // pivot_root wants a mount point; the root directory bound onto itself is one.
    check(libc::mount(plan.new_root.as_ptr(), plan.new_root.as_ptr(), none, libc::MS_BIND, null_data))?;

    for bind in &plan.system_binds {
        bind_mount(bind)?;
    }
    for bind in &plan.identity_binds {
        bind_mount(bind)?;
    }
    // The fresh /tmp, then the working directory, which may live inside it.
    if let Some(tmp) = &plan.tmpfs_tmp {
        check(libc::mount(
            c"tmpfs".as_ptr(),
            tmp.as_ptr(),
            c"tmpfs".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            c"mode=1777".as_ptr().cast(),
        ))?;
        for dir in &plan.tmp_mkdirs {
            check(libc::mkdir(dir.as_ptr(), 0o755))?;
        }
    }
    if let Some(overlay) = &plan.overlay_bind {
        check(libc::mount(
            c"overlay".as_ptr(),
            overlay.target.as_ptr(),
            c"overlay".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            overlay.options.as_ptr().cast(),
        ))?;
        if let Some((map, cgroup_id)) = &plan.scratch_exec {
            // Only the child can observe this superblock. Stack storage and raw syscalls keep
            // the post-fork path allocation-free; failure aborts spawn before any workload runs.
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            check(libc::stat(overlay.target.as_ptr(), stat.as_mut_ptr()))?;
            let dev = crate::lease::kernel_dev_from_st_dev(stat.assume_init().st_dev);
            let mut attr: libbpf_rs::libbpf_sys::bpf_attr = std::mem::zeroed();
            attr.__bindgen_anon_2.map_fd = map.as_raw_fd() as u32;
            attr.__bindgen_anon_2.key = cgroup_id as *const u64 as u64;
            attr.__bindgen_anon_2.__bindgen_anon_1.value = &dev as *const u32 as u64;
            attr.__bindgen_anon_2.flags = libbpf_rs::libbpf_sys::BPF_NOEXIST as u64;
            check(libc::syscall(libc::SYS_bpf, libbpf_rs::libbpf_sys::BPF_MAP_UPDATE_ELEM,
                &attr, std::mem::size_of_val(&attr)) as libc::c_int)?;
        }
    }
    if let Some(bind) = &plan.workdir_bind {
        bind_mount(bind)?;
    }

    for (source, target) in &plan.dev_binds {
        check(libc::mount(source.as_ptr(), target.as_ptr(), none, libc::MS_BIND, null_data))?;
    }
    // The jail shares the host's pid namespace, so this /proc lists every process on the guest.
    // /proc/<pid>/status, cmdline and stat are world-readable and pass no LSM hook, which left
    // another lease's command line and identity readable whatever its UID. hidepid=ptraceable
    // makes a pid visible only to a caller that may ptrace it, which routes every lookup through
    // the cross-lease ptrace_access_check program: a lease sees its own processes and no others.
    // Since Linux 5.8 each procfs mount has its own options, so the host's /proc is unaffected.
    check(libc::mount(
        c"proc".as_ptr(),
        plan.proc_dir.as_ptr(),
        c"proc".as_ptr(),
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        c"hidepid=ptraceable".as_ptr().cast(),
    ))?;

    check(libc::syscall(libc::SYS_pivot_root, plan.new_root.as_ptr(), plan.old_root.as_ptr()) as libc::c_int)?;
    check(libc::chdir(c"/".as_ptr()))?;
    check(libc::umount2(c"/.oldroot".as_ptr(), libc::MNT_DETACH))?;
    check(libc::rmdir(c"/.oldroot".as_ptr()))?;
    // std ran chdir before this closure, into a directory that is now on a detached mount.
    check(libc::chdir(plan.chdir.as_ptr()))
}

/// What a spawn fails with when the working directory's name no longer leads to the directory the
/// lease was approved for. An errno nothing else in `enter` returns, so the refusal can say so.
pub const WORKDIR_CHANGED: i32 = libc::ESTALE;

/// Opens the working directory again, in the child's own mount namespace, and puts that descriptor
/// where the parent's was - or refuses, when the name now leads anywhere but the directory the
/// parent opened. Same device and same inode is the same directory, and the parent's descriptor
/// keeps that inode from being freed and its number reused while the two are compared.
unsafe fn repin_working_directory(plan: &JailPlan) -> io::Result<()> {
    let pin = plan.workdir_pin.as_raw_fd();
    let here = libc::open(
        plan.workdir_name.as_ptr(),
        libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    );
    if here < 0 {
        let error = io::Error::last_os_error();
        // Gone, a symlink now, or no longer a directory: the name has changed under the approval.
        return Err(match error.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP) => io::Error::from_raw_os_error(WORKDIR_CHANGED),
            _ => error,
        });
    }
    let mut named = std::mem::MaybeUninit::<libc::stat>::uninit();
    let mut approved = std::mem::MaybeUninit::<libc::stat>::uninit();
    let same = libc::fstat(here, named.as_mut_ptr()) == 0
        && libc::fstat(pin, approved.as_mut_ptr()) == 0
        && named.assume_init().st_dev == approved.assume_init().st_dev
        && named.assume_init().st_ino == approved.assume_init().st_ino;
    let placed = if !same {
        Err(io::Error::from_raw_os_error(WORKDIR_CHANGED))
    } else if libc::dup3(here, pin, libc::O_CLOEXEC) != pin {
        // dup3 closes the parent's descriptor in this process and leaves the new one under its number.
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    };
    libc::close(here);
    placed
}

/// A bind, then the remount that sets its flags: a bind mount takes none on the first call.
/// nosuid on every one, because the workload must retain its unprivileged identity.
unsafe fn bind_mount(bind: &Bind) -> io::Result<()> {
    let none: *const libc::c_char = ptr::null();
    let null_data: *const libc::c_void = ptr::null();
    check(libc::mount(bind.source.as_ptr(), bind.target.as_ptr(), none, libc::MS_BIND, null_data))?;
    let mut flags = libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NOSUID | libc::MS_NODEV;
    if bind.read_only {
        flags |= libc::MS_RDONLY;
    }
    check(libc::mount(none, bind.target.as_ptr(), none, flags, null_data))
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A host with a merged-usr layout, a working directory outside the system dirs, and two
    /// device nodes.
    fn fake_host() -> PathBuf {
        let host = std::env::temp_dir().join(format!("ambertheory_jail_host_{}_{}", std::process::id(), rand_suffix()));
        fs::create_dir_all(host.join("usr/bin")).unwrap();
        fs::create_dir_all(host.join("etc")).unwrap();
        symlink("usr/bin", host.join("bin")).unwrap();
        fs::create_dir_all(host.join("tmp/work")).unwrap();
        fs::create_dir_all(host.join("srv/space")).unwrap();
        fs::create_dir_all(host.join("dev")).unwrap();
        fs::write(host.join("dev/null"), "").unwrap();
        fs::write(host.join("dev/urandom"), "").unwrap();
        host
    }

    fn rand_suffix() -> u64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
    }

    fn base_for(host: &Path) -> PathBuf {
        host.join("roots")
    }

    // ---- The real `enter`, run without root -------------------------------------------------
    //
    // Everything above checks what `prepare` plans. None of it mounts anything, and the one defect
    // this file shipped with was in the mounting: a descriptor the parent opened cannot be mounted
    // from once the child has unshared. A hand test missed it by opening the descriptor on the
    // child's side. These tests keep the two sides where the daemon has them - the plan is made in
    // this process and entered in a forked child - and run every call `enter` makes.

    /// A user namespace in which the child is root, which gives it CAP_SYS_ADMIN over a mount
    /// namespace of its own; that is all `enter` needs. The maps are written out before the fork.
    struct Sandbox {
        uid_map: Vec<u8>,
        gid_map: Vec<u8>,
    }

    impl Sandbox {
        fn new() -> Self {
            let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
            Self { uid_map: format!("0 {uid} 1").into_bytes(), gid_map: format!("0 {gid} 1").into_bytes() }
        }

        /// In the forked child, raw calls only. A pid namespace too, because only a process inside
        /// one may mount its /proc: so one more fork, and the process in between does nothing but
        /// pass the exit status on.
        unsafe fn enter(&self) -> io::Result<()> {
            check(libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID))?;
            write_all(c"/proc/self/setgroups", b"deny")?;
            write_all(c"/proc/self/uid_map", &self.uid_map)?;
            write_all(c"/proc/self/gid_map", &self.gid_map)?;
            let inner = libc::fork();
            check(inner)?;
            if inner > 0 {
                let mut status = 0;
                while libc::waitpid(inner, &mut status, 0) < 0 {
                    if io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                        libc::_exit(125);
                    }
                }
                libc::_exit(if libc::WIFEXITED(status) { libc::WEXITSTATUS(status) } else { 126 });
            }
            Ok(())
        }
    }

    unsafe fn write_all(path: &std::ffi::CStr, bytes: &[u8]) -> io::Result<()> {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY);
        check(fd)?;
        let written = libc::write(fd, bytes.as_ptr().cast(), bytes.len());
        let error = io::Error::last_os_error();
        libc::close(fd);
        if written == bytes.len() as isize { Ok(()) } else { Err(error) }
    }

    /// What the child looks at once it is inside the jail, and the exit code that says what it found.
    struct Inside {
        cwd: CString,
        marker: Vec<u8>,
        /// A path that exists on the host and must not exist in the jail.
        host_only: CString,
        writable: bool,
    }

    impl Inside {
        /// Raw calls only: this runs between `enter` and the child's exit.
        unsafe fn verdict(&self) -> i32 {
            let mut buf = [0u8; 512];
            if libc::getcwd(buf.as_mut_ptr().cast(), buf.len()).is_null() {
                return 10;
            }
            if std::ffi::CStr::from_ptr(buf.as_ptr().cast()) != self.cwd.as_c_str() {
                return 11; // not in the working directory
            }
            let fd = libc::open(c"marker".as_ptr(), libc::O_RDONLY);
            if fd < 0 {
                return 12; // the working directory is not the one the host holds
            }
            let read = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
            libc::close(fd);
            if read < 0 || buf[..read as usize] != self.marker[..] {
                return 13;
            }
            if libc::access(self.host_only.as_ptr(), libc::F_OK) == 0 {
                return 14; // the host's tree is still reachable
            }
            let fd = libc::open(c"written-in-the-jail".as_ptr(), libc::O_WRONLY | libc::O_CREAT, 0o600 as libc::c_uint);
            if fd >= 0 {
                libc::close(fd);
            }
            if (fd >= 0) != self.writable {
                return 15;
            }
            0
        }
    }

    /// Enters `plan` for real in a forked, sandboxed child. Ok is what the child found inside
    /// (0 when everything held); Err is `enter` refusing, with its errno.
    fn enter_for_real(plan: JailPlan, inside: Inside) -> io::Result<i32> {
        use std::os::unix::process::CommandExt;
        let sandbox = Sandbox::new();
        let mut child = std::process::Command::new("/bin/true"); // never reached: the child exits first
        unsafe {
            child.pre_exec(move || {
                sandbox.enter()?;
                enter(&plan)?;
                libc::_exit(inside.verdict())
            });
        }
        child.status().map(|status| status.code().unwrap_or(-1))
    }

    /// The control for every test below: the sandbox itself works here. Without unprivileged user
    /// namespaces these tests cannot run, and they say so instead of passing.
    fn sandbox_or_panic() {
        use std::os::unix::process::CommandExt;
        let sandbox = Sandbox::new();
        let mut child = std::process::Command::new("/bin/true");
        unsafe {
            child.pre_exec(move || {
                sandbox.enter()?;
                libc::_exit(0)
            });
        }
        let outcome = child.status().map(|status| status.code());
        assert!(matches!(outcome, Ok(Some(0))),
                "these tests need unprivileged user namespaces to run the jail without root: {outcome:?}");
    }

    /// A fake host with a marker in the working directory, and what the child should find.
    fn host_with_marker(workdir: &str, writable: bool) -> (PathBuf, Inside) {
        let host = fake_host();
        let on_host = host.join(&workdir[1..]);
        fs::create_dir_all(&on_host).unwrap();
        let marker = format!("marker of {}", host.display()).into_bytes();
        fs::write(on_host.join("marker"), &marker).unwrap();
        fs::write(host.join("host-only"), "").unwrap();
        let inside = Inside { cwd: c_path(Path::new(workdir)), marker, host_only: c_path(&host.join("host-only")), writable };
        (host, inside)
    }

    /// The defect of 2026-11-20, and its fix. The plan is made here and entered in a child that has
    /// unshared, as the daemon does it, for each shape of working directory: outside /tmp, inside
    /// the fresh /tmp, read-only, and under a copy-on-write overlay. In each the child must end up
    /// in the directory this process made, see its marker, and no longer see the host.
    #[test]
    fn a_plan_made_in_the_parent_is_entered_in_a_child_that_has_unshared() {
        sandbox_or_panic();
        for (name, workdir, read_only, cow) in [
            ("bind", "/srv/space", false, false),
            ("under-tmp", "/tmp/work", false, false),
            ("read-only", "/srv/space", true, false),
            ("overlay", "/srv/space", false, true),
        ] {
            let (host, inside) = host_with_marker(workdir, !read_only);
            let plan = JailPlan::prepare(&base_for(&host), name, Path::new(workdir), read_only, cow, &host).expect("prepare");
            assert_eq!(enter_for_real(plan, inside).map_err(|e| e.to_string()), Ok(0), "{name}");

            // What the child wrote says which directory it was given. A plain bind is the host's
            // own, so the file is there; an overlay keeps it in the scratch layer, and a read-only
            // working directory takes no write at all.
            let written = host.join(&workdir[1..]).join("written-in-the-jail").exists();
            assert_eq!(written, !read_only && !cow, "{name}");
            assert!(!base_for(&host).join(format!("mission_{name}")).exists(), "{name}: the skeleton goes with the plan");
            discard(&host);
        }
    }

    /// Removes a fake host, overlay scratch included. overlayfs leaves a `work/work` directory of
    /// mode 000 in its workdir; root removes it as it is, and this process has to open it up first.
    fn discard(host: &Path) {
        use std::os::unix::fs::PermissionsExt;
        for mission in fs::read_dir(host.join("run/ambertheory/cow")).into_iter().flatten().flatten() {
            let _ = fs::set_permissions(mission.path().join("work/work"), fs::Permissions::from_mode(0o700));
        }
        fs::remove_dir_all(host).unwrap();
    }

    /// The other half of K4, where the mount is: the directory the child mounts is the one the
    /// parent approved, or nothing is mounted. Between `prepare` and `enter` the name is given to
    /// another directory, and then to a symlink. The control is the test above, where the name
    /// still leads to the same directory and the child is let in.
    #[test]
    fn a_name_that_leads_elsewhere_by_the_time_the_child_mounts_is_refused() {
        sandbox_or_panic();
        for swap_in_a_symlink in [false, true] {
            let (host, inside) = host_with_marker("/srv/space", true);
            let plan = JailPlan::prepare(&base_for(&host), "swapped", Path::new("/srv/space"), false, false, &host).expect("prepare");

            let (approved, decoy) = (host.join("srv/space"), host.join("srv/decoy"));
            fs::create_dir(&decoy).unwrap();
            fs::write(decoy.join("marker"), "the decoy's").unwrap();
            fs::rename(&approved, host.join("srv/moved")).unwrap();
            if swap_in_a_symlink {
                symlink(&decoy, &approved).unwrap();
            } else {
                fs::rename(&decoy, &approved).unwrap();
            }

            let refused = enter_for_real(plan, inside).expect_err("a swapped working directory must not be entered");
            assert_eq!(refused.raw_os_error(), Some(WORKDIR_CHANGED), "symlink: {swap_in_a_symlink}: {refused}");
            fs::remove_dir_all(&host).unwrap();
        }
    }

    #[test]
    fn private_identity_files_are_read_only_synthetic_and_removed_with_the_jail() {
        let host = fake_host();
        let base = base_for(&host);
        let root = base.join("mission_identity");
        let mut plan = JailPlan::prepare(&base, "identity", Path::new("/srv/space"), false, false, &host).unwrap();
        assert!(plan.set_workload_identity(0, 0).is_err());
        plan.set_workload_identity(200000, 200000).unwrap();
        assert!(plan.set_workload_identity(200001, 200001).is_err());
        assert!(fs::read_to_string(root.join(".ambertheory-passwd")).unwrap().contains("ambertheory200000:x:200000:200000:"));
        assert_eq!(plan.identity_binds.len(), 2);
        assert!(plan.identity_binds.iter().all(|bind| bind.read_only));
        drop(plan);
        assert!(!root.exists());
        fs::remove_dir_all(host).unwrap();
    }

    #[test]
    fn recovery_removes_generated_identities_but_preserves_populated_impostors() {
        let host = fake_host();
        let base = base_for(&host);
        for (mission, contents) in [("generated", None), ("impostor", Some("unrelated data"))] {
            let mut plan = JailPlan::prepare(&base, mission, Path::new("/srv/space"), false, false, &host).unwrap();
            plan.set_workload_identity(200000, 200000).unwrap();
            if let Some(contents) = contents {
                let path = base.join(format!("mission_{mission}/.ambertheory-passwd"));
                fs::remove_file(&path).unwrap();
                let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o444).open(path).unwrap();
                file.write_all(contents.as_bytes()).unwrap();
            }
            std::mem::forget(plan);
        }
        assert_eq!(reap_leftover_roots(&base).unwrap(), 1);
        assert!(!base.join("mission_generated").exists());
        assert_eq!(fs::read_to_string(base.join("mission_impostor/.ambertheory-passwd")).unwrap(), "unrelated data");
        fs::remove_dir_all(host).unwrap();
    }

    #[test]
    fn the_skeleton_mirrors_the_host_and_binds_only_the_system_dirs_and_the_workdir() {
        let host = fake_host();
        let base = base_for(&host);
        let plan = JailPlan::prepare(&base, "m-1", Path::new("/srv/space"), false, false, &host).expect("prepare");
        let root = base.join("mission_m-1");

        assert!(root.join("usr").is_dir() && root.join("etc").is_dir());
        assert_eq!(fs::read_link(root.join("bin")).unwrap(), Path::new("usr/bin"), "the merged-usr link is mirrored, not bound");
        assert!(root.join("srv/space").is_dir(), "the workdir's mount point is made in the parent");
        assert!(root.join("tmp").is_dir() && root.join("proc").is_dir() && root.join(".oldroot").is_dir());
        assert!(root.join("dev/null").is_file() && root.join("dev/urandom").is_file());
        assert_eq!(fs::read_link(root.join("dev/stdin")).unwrap(), Path::new("/proc/self/fd/0"));
        assert!(!root.join("dev/zero").exists(), "a node the host lacks is not invented");
        for absent in ["home", "mnt", "root", "var", "sys"] {
            assert!(!root.join(absent).exists(), "{absent} must not exist in the jail");
        }

        let binds = plan.binds();
        let targets: Vec<&str> = binds.iter().map(|(_, t, _)| t.as_str()).collect();
        assert_eq!(targets.len(), 3, "{targets:?}");
        assert!(binds[0].2 && binds[1].2, "system dirs are read-only");
        assert!(!binds[2].2, "the workdir is read-write");
        assert!(binds[2].1.ends_with("/mission_m-1/srv/space"));
        assert!(plan.tmp_mkdirs().is_empty());

        drop(plan);
        assert!(!root.exists(), "everything the plan made is gone");
        assert!(base.exists(), "the base is not the plan's to remove");
        let _ = fs::remove_dir_all(&host);
    }

    #[test]
    fn a_workdir_under_tmp_is_made_in_the_child_after_the_fresh_tmpfs() {
        let host = fake_host();
        let plan = JailPlan::prepare(&base_for(&host), "m-2", Path::new("/tmp/work"), true, false, &host).expect("prepare");

        let mkdirs = plan.tmp_mkdirs();
        assert_eq!(mkdirs.len(), 1);
        assert!(mkdirs[0].ends_with("/mission_m-2/tmp/work"));
        assert!(!base_for(&host).join("mission_m-2/tmp/work").exists(), "not made in the parent - it would be hidden by the tmpfs");
        assert!(plan.tmpfs_tmp.is_some());
        assert!(plan.binds().last().unwrap().2, "readOnlyFs binds the workdir read-only");

        drop(plan);
        let _ = fs::remove_dir_all(&host);
    }

    #[test]
    fn tmp_as_the_workdir_is_a_fresh_tmpfs_and_never_the_hosts_tmp() {
        let host = fake_host();
        let plan = JailPlan::prepare(&base_for(&host), "m-3", Path::new("/tmp"), false, false, &host).expect("prepare");

        assert!(plan.tmpfs_tmp.is_some());
        let (source, target, read_only) = plan.binds().last().unwrap().clone();
        assert_eq!(source, target, "the fresh /tmp is bound to itself");
        assert!(source.ends_with("mission_m-3/tmp") && !read_only, "{source}");
        assert!(plan.binds().iter().all(|(source, _, _)| *source != host.join("tmp").to_string_lossy()),
                "the host's /tmp is no bind's source");

        drop(plan);
        let _ = fs::remove_dir_all(&host);
    }

    #[test]
    fn overlay_scratch_is_private_and_removed_with_its_plan() {
        let host = fake_host();
        for read_only in [false, true] {
            let plan = JailPlan::prepare(&base_for(&host), "cow", Path::new("/tmp/work"), read_only, true, &host).unwrap();
            let scratch = host.join("run/ambertheory/cow/mission_cow");
            assert_eq!(fs::metadata(&scratch).unwrap().mode() & 0o777, 0o700);
            assert!(scratch.join("upper").is_dir() && scratch.join("work").is_dir());
            let overlay = plan.overlay_bind.as_ref().unwrap();
            let bind = plan.workdir_bind.as_ref().unwrap();
            assert_eq!(overlay.target, bind.source, "the host lowerdir must not hide the overlay");
            assert_eq!(bind.source, bind.target);
            assert_eq!(bind.read_only, read_only);
            fs::write(scratch.join("upper/created-by-workload"), "copy").unwrap();
            assert!(!host.join("tmp/work/created-by-workload").exists());
            assert!(JailPlan::prepare(&base_for(&host), "cow", Path::new("/tmp/work"), false, true, &host).is_err());
            assert!(scratch.join("upper/created-by-workload").exists(), "a collision cannot own another plan's scratch");
            drop(plan);
            assert!(!scratch.exists());
        }
        fs::remove_dir_all(host).unwrap();
    }

    #[test]
    fn overlay_rejects_option_injection_and_inode_policy_overlap() {
        let host = fake_host();
        fs::create_dir(host.join("tmp/work,other")).unwrap();
        assert!(JailPlan::prepare(&base_for(&host), "bad", Path::new("/tmp/work,other"), false, true, &host).is_err());
        assert!(!base_for(&host).join("mission_bad").exists());
        let protected = host.join("tmp/work/protected");
        fs::write(&protected, "secret").unwrap();
        let names = vec![protected.to_string_lossy().into_owned()];
        assert!(crate::cow::validate_policy(&host.join("tmp/work"), &names, &[]).is_err());
        assert!(crate::cow::validate_policy(&host.join("tmp/work"), &[], &names).is_err());
        assert!(crate::cow::validate_policy(&host.join("srv/space"), &names, &[]).is_ok());
        fs::remove_dir_all(host).unwrap();
    }

    #[test]
    fn unsafe_ids_and_paths_are_refused_before_anything_is_made() {
        let host = fake_host();
        let base = base_for(&host);
        assert!(JailPlan::prepare(&base, "../x", Path::new("/tmp"), false, false, &host).is_err());
        assert!(JailPlan::prepare(&base, "m", Path::new("tmp"), false, false, &host).is_err());
        assert!(JailPlan::prepare(&base, "m", Path::new("/tmp/../etc"), false, false, &host).is_err());
        assert!(JailPlan::prepare(&base, "m", Path::new("/nowhere"), false, false, &host).is_err());
        assert!(!base.exists() || fs::read_dir(&base).unwrap().next().is_none(), "nothing was left behind");
        let _ = fs::remove_dir_all(&host);
    }

    #[test]
    fn cleanup_never_removes_what_it_did_not_create() {
        let host = fake_host();
        let base = base_for(&host);
        let plan = JailPlan::prepare(&base, "m-4", Path::new("/srv/space"), false, false, &host).expect("prepare");
        let root = base.join("mission_m-4");
        // Something appeared inside a skeleton directory - as a leaked mount's contents would.
        fs::write(root.join("usr/not-mine"), "keep").unwrap();

        drop(plan);

        assert!(root.join("usr/not-mine").exists(), "a non-empty directory is left, contents intact");
        assert!(!root.join("etc").exists(), "everything else still goes");
        let _ = fs::remove_dir_all(&host);
    }

    #[test]
    fn leftover_skeletons_are_reaped_but_a_populated_one_is_left() {
        let host = fake_host();
        let base = base_for(&host);
        {
            let _a = JailPlan::prepare(&base, "gone-1", Path::new("/srv/space"), false, false, &host).unwrap();
            let _b = JailPlan::prepare(&base, "gone-2", Path::new("/tmp/work"), false, false, &host).unwrap();
            // Forget both without dropping: what a crashed daemon leaves.
            std::mem::forget(_a);
            std::mem::forget(_b);
        }
        fs::write(base.join("mission_gone-2/usr/left"), "data").unwrap();

        let reaped = reap_leftover_roots(&base).expect("reap");

        assert_eq!(reaped, 1);
        assert!(!base.join("mission_gone-1").exists());
        assert!(base.join("mission_gone-2/usr/left").exists(), "a populated skeleton is not descended into");
        let _ = fs::remove_dir_all(&host);
    }
}
