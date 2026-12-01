// The guest-side ceiling: a root-owned policy every lease is intersected with, whoever asks.
//
// The daemon trusts anyone who proves possession of the token, and on WSL any Windows process
// running as the operator can read that token exactly as the bridge does. No transport closes
// that, so the answer is to make holding the token buy less: this file, written by
// `ambertheory-mcp provision` into the guest where a stolen token cannot reach around it, says the most
// any lease may name - which executables, which endpoints, which paths are always protected, which
// directories it may work in, how long, how much. A request inside it proceeds; one outside it is refused before a cgroup exists,
// in the same words the daemon uses for a dimension nobody declared.
//
// Absent, the daemon does not start: until 2026-11-19 it warned and served, and the token alone
// then bounded a lease. Every host is bounded by its ceiling even from its own bridge; the MCP
// host's egress policy is the first of two checks rather than the only one.

use std::collections::BTreeSet;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::egress_proxy::{self, HostRule};

pub const DEFAULT_PATH: &str = "/etc/ambertheory/policy.json";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyFile {
    schema: u64,
    /// Every executable a lease names must start with one of these. Each must be absolute; a
    /// trailing '/' is added if missing, so "/usr/bin" cannot also admit "/usr/binx".
    allowed_exec_prefixes: Vec<String>,
    /// Existing ceilings keep refusing executable scratch until the operator opts in.
    #[serde(default)]
    allow_scratch_exec: bool,
    /// `a.b.c.d:port` endpoints. Absent means the ceiling does not bound egress; an empty list
    /// means no lease may reach the network at all.
    #[serde(default)]
    allowed_egress: Option<Vec<String>>,
    /// `name[:port]` or `*.suffix[:port]` rules for the per-lease egress proxy. Absent means no
    /// lease may name a hostname: reaching the network by name is off until the operator says
    /// which names, unlike `allowedEgress`, whose absence leaves pinned addresses unbounded.
    #[serde(default)]
    allowed_egress_hosts: Vec<String>,
    /// Unioned into every lease's protected paths. Each must resolve on the guest, or every lease
    /// is refused - which is the fail-closed shape a missing deny entry demands.
    #[serde(default)]
    always_protected_paths: Vec<String>,
    /// Directories a lease may work in: its working directory must be one of these or lie under
    /// one. Absent, the daemon's own defaults apply (its missions root and `/tmp`, where the bridge
    /// sends every lease), so a ceiling written before this field existed bounds the directory too.
    #[serde(default)]
    allowed_working_directories: Option<Vec<String>>,
    #[serde(default)]
    max_lease_duration_seconds: Option<u32>,
    #[serde(default)]
    limits: Option<LimitsFile>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LimitsFile {
    max_memory_bytes: Option<u64>,
    max_cpu_percent: Option<u32>,
    max_pids: Option<u32>,
}

#[derive(Debug)]
pub struct Ceiling {
    exec_prefixes: Vec<String>,
    allow_scratch_exec: bool,
    egress: Option<BTreeSet<(Ipv4Addr, u16)>>,
    egress_hosts: Vec<HostRule>,
    protected: Vec<String>,
    /// None until `default_working_directories` has run, and then nothing is allowed: a ceiling
    /// that was never told its defaults refuses every directory rather than bounding none.
    workdirs: Option<Vec<PathBuf>>,
    max_duration: Option<u32>,
    pub max_memory_bytes: Option<u64>,
    pub max_cpu_percent: Option<u32>,
    pub max_pids: Option<u32>,
}

/// The dimensions of a request the ceiling bounds, borrowed from the parsed envelope.
pub struct Ask<'a> {
    pub exec_paths: &'a [String],
    pub allow_network: bool,
    pub egress_ips: &'a [String],
    pub egress_ports: &'a [u32],
}

impl Ceiling {
    /// The ceiling at `path`, or None when there is none. A file that is there but cannot be
    /// trusted - not root's, writable by anyone else, or not a policy this daemon understands - is
    /// an error, because a ceiling anyone can rewrite is no ceiling and the daemon must not serve
    /// as if it had one.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let md = match fs::metadata(path) {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("stat {}", path.display())),
        };
        if md.uid() != 0 {
            bail!("{} is owned by uid {}, not root; a ceiling anyone can rewrite is no ceiling", path.display(), md.uid());
        }
        if md.permissions().mode() & 0o022 != 0 {
            bail!("{} is mode {:o}; group- or world-writable, so a ceiling anyone can rewrite", path.display(), md.permissions().mode() & 0o777);
        }
        let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parse {}", path.display())).map(Some)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let file: PolicyFile = serde_json::from_str(text).context("not a policy this daemon understands")?;
        if file.schema != 1 {
            bail!("schema {} is not the 1 this daemon speaks", file.schema);
        }
        let mut exec_prefixes = Vec::new();
        for prefix in file.allowed_exec_prefixes {
            if !prefix.starts_with('/') || prefix.contains("/../") || prefix.ends_with("/..") {
                bail!("exec prefix {prefix:?} is not an absolute path without '..'");
            }
            exec_prefixes.push(if prefix.ends_with('/') { prefix } else { format!("{prefix}/") });
        }
        if exec_prefixes.is_empty() {
            bail!("allowedExecPrefixes names nothing, so no lease could run anything");
        }

        let egress = match file.allowed_egress {
            None => None,
            Some(list) => {
                let mut set = BTreeSet::new();
                for entry in list {
                    let (addr, port) = entry
                        .rsplit_once(':')
                        .with_context(|| format!("egress entry {entry:?} is not a.b.c.d:port"))?;
                    let addr: Ipv4Addr = addr.parse().with_context(|| format!("egress entry {entry:?} is not an IPv4 address"))?;
                    let port: u16 = port.parse().with_context(|| format!("egress entry {entry:?} has no port from 1 to 65535"))?;
                    if port == 0 {
                        bail!("egress entry {entry:?} names port 0");
                    }
                    set.insert((addr, port));
                }
                Some(set)
            }
        };

        // A rule that does not parse stops the daemon, as a bad endpoint does. Skipping it would
        // start a host whose operator believes a name is allowed that never will be.
        let egress_hosts = egress_proxy::parse_rules(&file.allowed_egress_hosts).map_err(anyhow::Error::msg)?;

        let workdirs = match file.allowed_working_directories {
            None => None,
            Some(list) => {
                let mut dirs = Vec::new();
                for dir in list {
                    let path = PathBuf::from(&dir);
                    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
                        bail!("working directory {dir:?} is not an absolute path without '..'");
                    }
                    dirs.push(path);
                }
                if dirs.is_empty() {
                    bail!("allowedWorkingDirectories names nothing, so no lease could run anywhere");
                }
                Some(dirs)
            }
        };

        let limits = file.limits.unwrap_or_default();
        Ok(Self {
            egress_hosts,
            exec_prefixes,
            allow_scratch_exec: file.allow_scratch_exec,
            egress,
            protected: file.always_protected_paths,
            workdirs,
            max_duration: file.max_lease_duration_seconds,
            max_memory_bytes: limits.max_memory_bytes,
            max_cpu_percent: limits.max_cpu_percent,
            max_pids: limits.max_pids,
        })
    }

    /// Whether `ask` fits under this ceiling; if not, why, naming the first thing outside it.
    pub fn check(&self, ask: &Ask) -> std::result::Result<(), String> {
        for path in ask.exec_paths {
            let p = Path::new(path);
            if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
                return Err(format!("executable {path:?} is not an absolute path without '..'"));
            }
            if !self.exec_prefixes.iter().any(|prefix| path.starts_with(prefix.as_str())) {
                return Err(format!(
                    "executable {path:?} is outside the exec ceiling ({})",
                    self.exec_prefixes.join(", ")
                ));
            }
        }

        if ask.allow_network {
            if let Some(allowed) = &self.egress {
                for ip in ask.egress_ips {
                    let addr: Ipv4Addr = ip
                        .parse()
                        .map_err(|_| format!("egress address {ip:?} is not an IPv4 address"))?;
                    for port in ask.egress_ports {
                        let port = u16::try_from(*port).map_err(|_| format!("egress port {port} is not a port"))?;
                        if !allowed.contains(&(addr, port)) {
                            return Err(format!("endpoint {addr}:{port} is outside the egress ceiling"));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Whether every hostname rule a lease asks for sits inside the operator's.
    pub fn check_hosts(&self, asked: &[HostRule]) -> std::result::Result<(), String> {
        match egress_proxy::first_outside(&self.egress_hosts, asked) {
            Some(rule) => Err(format!("host {rule} is outside the egress host ceiling")),
            None => Ok(()),
        }
    }

    pub fn check_scratch_exec(&self, requested: bool) -> std::result::Result<(), String> {
        if requested && !self.allow_scratch_exec {
            return Err("scratch execution is outside the exec ceiling (allowScratchExec is false)".into());
        }
        Ok(())
    }

    /// Where a lease may work when the file names nowhere. A list the operator wrote is kept.
    pub fn default_working_directories(&mut self, defaults: &[&Path]) {
        self.workdirs.get_or_insert_with(|| defaults.iter().map(|dir| dir.to_path_buf()).collect());
    }

    /// Whether a lease may work in `dir`. Until this existed the ceiling bounded what a lease ran
    /// and reached and not where: a token holder could name any host directory - `/home`, `/var`,
    /// a Windows drive under `/mnt` - and the jail, which exists to make those absent, bound it in
    /// read-write. `dir` is judged as written, by whole components; the caller has already refused
    /// a name that is not the directory's own, and the jail binds the directory it opened.
    pub fn check_working_directory(&self, dir: &Path) -> std::result::Result<(), String> {
        if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(format!("working directory {} is not an absolute path without '..'", dir.display()));
        }
        let allowed = self.workdirs.as_deref().unwrap_or_default();
        if allowed.iter().any(|root| dir.starts_with(root)) {
            return Ok(());
        }
        Err(format!(
            "working directory {} is outside the working-directory ceiling ({})",
            dir.display(),
            allowed.iter().map(|root| root.display().to_string()).collect::<Vec<_>>().join(", ")
        ))
    }

    pub fn protected_paths(&self) -> &[String] {
        &self.protected
    }

    /// A lease is a grant, not a negotiation: the ceiling only ever shortens it.
    pub fn clamp_duration(&self, requested: u32) -> u32 {
        self.max_duration.map_or(requested, |max| requested.min(max))
    }

    /// The ceiling's memory, CPU and PID limits folded under the daemon's own.
    pub fn memory_ceiling(&self, daemon: u64) -> u64 {
        self.max_memory_bytes.map_or(daemon, |m| m.min(daemon))
    }

    pub fn cpu_ceiling(&self, daemon: u32) -> u32 {
        self.max_cpu_percent.map_or(daemon, |m| m.min(daemon))
    }

    pub fn pids_ceiling(&self, daemon: u32) -> u32 {
        self.max_pids.map_or(daemon, |m| m.min(daemon))
    }

    pub fn names_egress_hosts(&self) -> bool {
        !self.egress_hosts.is_empty()
    }

    pub fn bounds_egress(&self) -> bool {
        self.egress.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"{
        "schema": 1,
        "allowedExecPrefixes": ["/usr/bin", "/bin/"],
        "allowedEgress": ["127.0.0.1:80", "1.1.1.1:443"],
        "alwaysProtectedPaths": ["/etc/gshadow"],
        "maxLeaseDurationSeconds": 60,
        "limits": { "maxMemoryBytes": 67108864 }
    }"#;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn scratch_execution_requires_an_explicit_operator_grant() {
        let closed = Ceiling::parse(POLICY).unwrap();
        assert!(closed.check_scratch_exec(true).is_err());
        assert!(closed.check_scratch_exec(false).is_ok());
        let open = Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowScratchExec":true}"#).unwrap();
        assert!(open.check_scratch_exec(true).is_ok());
        assert!(Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowScratchExec":"true"}"#).is_err());
    }

    #[test]
    fn a_request_inside_the_ceiling_passes() {
        let c = Ceiling::parse(POLICY).unwrap();
        let exec = strings(&["/usr/bin/curl", "/bin/sh"]);
        let ips = strings(&["127.0.0.1"]);
        assert_eq!(c.check(&Ask { exec_paths: &exec, allow_network: true, egress_ips: &ips, egress_ports: &[80] }), Ok(()));
    }

    #[test]
    fn an_executable_outside_the_prefixes_is_refused_by_name() {
        let c = Ceiling::parse(POLICY).unwrap();
        let exec = strings(&["/bin/sh", "/opt/agent/run"]);
        let err = c.check(&Ask { exec_paths: &exec, allow_network: false, egress_ips: &[], egress_ports: &[] }).unwrap_err();
        assert!(err.contains("/opt/agent/run") && err.contains("exec ceiling"), "{err}");
    }

    #[test]
    fn a_prefix_is_a_directory_not_a_string_prefix() {
        // "/usr/bin" in the file must not admit "/usr/binx/evil".
        let c = Ceiling::parse(POLICY).unwrap();
        let exec = strings(&["/usr/binx/evil"]);
        assert!(c.check(&Ask { exec_paths: &exec, allow_network: false, egress_ips: &[], egress_ports: &[] }).is_err());
    }

    #[test]
    fn dot_dot_cannot_walk_out_of_a_prefix() {
        let c = Ceiling::parse(POLICY).unwrap();
        let exec = strings(&["/usr/bin/../../opt/evil"]);
        let err = c.check(&Ask { exec_paths: &exec, allow_network: false, egress_ips: &[], egress_ports: &[] }).unwrap_err();
        assert!(err.contains("'..'"), "{err}");
    }

    #[test]
    fn an_endpoint_outside_the_egress_ceiling_is_refused_and_the_cross_product_is_what_is_checked() {
        let c = Ceiling::parse(POLICY).unwrap();
        let exec = strings(&["/bin/sh"]);
        // 127.0.0.1:80 and 1.1.1.1:443 are allowed; the lease would install 127.0.0.1:443 too.
        let ips = strings(&["127.0.0.1", "1.1.1.1"]);
        let err = c.check(&Ask { exec_paths: &exec, allow_network: true, egress_ips: &ips, egress_ports: &[80, 443] }).unwrap_err();
        assert!(err.contains("127.0.0.1:443") && err.contains("egress ceiling"), "{err}");
    }

    #[test]
    fn hostnames_are_off_until_the_ceiling_names_them_and_a_request_must_sit_inside() {
        let rules = |items: &[&str]| egress_proxy::parse_rules(&strings(items)).unwrap();
        let silent = Ceiling::parse(POLICY).unwrap();
        let err = silent.check_hosts(&rules(&["pypi.org"])).unwrap_err();
        assert!(err.contains("pypi.org:443") && err.contains("egress host ceiling"), "{err}");

        let named = Ceiling::parse(
            r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowedEgressHosts":["pypi.org","*.pythonhosted.org"]}"#,
        ).unwrap();
        assert_eq!(named.check_hosts(&rules(&["pypi.org", "files.pythonhosted.org"])), Ok(()));
        assert!(named.check_hosts(&rules(&["pypi.org:80"])).is_err(), "another port");
        assert!(named.check_hosts(&rules(&["evil.net"])).is_err());

        // A rule the proxy could not hold stops the daemon; it is never skipped.
        assert!(Ceiling::parse(
            r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowedEgressHosts":["pypi.org","1.2.3.4"]}"#
        ).is_err());
    }

    /// K4. The control is the first line: the same ceiling admits the two places the bridge sends.
    #[test]
    fn a_working_directory_outside_the_ceiling_is_refused_and_an_older_file_bounds_it_too() {
        let mut c = Ceiling::parse(POLICY).unwrap(); // written before the field existed
        c.default_working_directories(&[Path::new("/var/lib/ambertheory/missions"), Path::new("/tmp")]);
        for inside in ["/tmp", "/tmp/ambertheory_sandboxes/3f2a", "/var/lib/ambertheory/missions/m-1"] {
            assert_eq!(c.check_working_directory(Path::new(inside)), Ok(()), "{inside}");
        }
        for outside in ["/", "/home/operator", "/mnt/c/Users", "/etc/ambertheory", "/var/lib/ambertheory", "/tmpx", "/root"] {
            let err = c.check_working_directory(Path::new(outside)).unwrap_err();
            assert!(err.contains(outside) && err.contains("working-directory ceiling"), "{err}");
        }
        assert!(c.check_working_directory(Path::new("/tmp/../etc")).unwrap_err().contains("'..'"));
        assert!(c.check_working_directory(Path::new("tmp")).is_err(), "a relative path");
    }

    #[test]
    fn an_operators_working_directories_replace_the_defaults_and_none_at_all_refuses_everything() {
        let mut named = Ceiling::parse(
            r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowedWorkingDirectories":["/srv/work"]}"#,
        ).unwrap();
        named.default_working_directories(&[Path::new("/tmp")]);
        assert_eq!(named.check_working_directory(Path::new("/srv/work/job-7")), Ok(()));
        assert!(named.check_working_directory(Path::new("/tmp")).is_err(), "the defaults are not added to a list");
        assert!(named.check_working_directory(Path::new("/srv/workshop")).is_err(), "a directory, not a string prefix");

        // A ceiling nobody gave its defaults bounds by refusing, never by admitting.
        let untold = Ceiling::parse(POLICY).unwrap();
        assert!(untold.check_working_directory(Path::new("/tmp")).is_err());

        for (bad, why) in [
            (r#"[]"#, "names nothing"),
            (r#"["work"]"#, "a relative directory"),
            (r#"["/srv/../etc"]"#, "'..'"),
        ] {
            let text = format!(r#"{{"schema":1,"allowedExecPrefixes":["/bin/"],"allowedWorkingDirectories":{bad}}}"#);
            assert!(Ceiling::parse(&text).is_err(), "{why}");
        }
    }

    #[test]
    fn with_the_network_off_the_egress_ceiling_does_not_apply() {
        let c = Ceiling::parse(POLICY).unwrap();
        let exec = strings(&["/bin/sh"]);
        let ips = strings(&["8.8.8.8"]);
        assert_eq!(c.check(&Ask { exec_paths: &exec, allow_network: false, egress_ips: &ips, egress_ports: &[53] }), Ok(()));
    }

    #[test]
    fn an_absent_egress_list_leaves_egress_unbounded_and_an_empty_one_closes_it() {
        let open = Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":["/bin/"]}"#).unwrap();
        let closed = Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowedEgress":[]}"#).unwrap();
        let exec = strings(&["/bin/sh"]);
        let ips = strings(&["8.8.8.8"]);
        let ask = Ask { exec_paths: &exec, allow_network: true, egress_ips: &ips, egress_ports: &[53] };
        assert!(!open.bounds_egress() && open.check(&ask).is_ok());
        assert!(closed.bounds_egress() && closed.check(&ask).is_err());
    }

    #[test]
    fn the_ceiling_only_ever_shortens_and_lowers() {
        let c = Ceiling::parse(POLICY).unwrap();
        assert_eq!(c.clamp_duration(300), 60);
        assert_eq!(c.clamp_duration(10), 10);
        assert_eq!(c.memory_ceiling(256 * 1024 * 1024), 64 * 1024 * 1024);
        assert_eq!(c.cpu_ceiling(50), 50, "a limit the file does not set is the daemon's");
        assert_eq!(c.protected_paths(), &["/etc/gshadow".to_string()]);
    }

    #[test]
    fn a_policy_this_daemon_does_not_understand_is_refused_not_ignored() {
        assert!(Ceiling::parse(r#"{"schema":2,"allowedExecPrefixes":["/bin/"]}"#).is_err(), "another schema");
        assert!(Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowUdp":true}"#).is_err(), "an unknown field");
        assert!(Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":[]}"#).is_err(), "nothing runnable");
        assert!(Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":["bin/"]}"#).is_err(), "a relative prefix");
        assert!(Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowedEgress":["1.1.1.1"]}"#).is_err(), "no port");
        assert!(Ceiling::parse(r#"{"schema":1,"allowedExecPrefixes":["/bin/"],"allowedEgress":["01.1.1.1:80"]}"#).is_err(), "a leading zero");
    }

    #[test]
    fn a_file_that_is_not_roots_or_that_others_can_write_is_refused_and_a_missing_one_is_none() {
        let dir = std::env::temp_dir().join(format!("ambertheory_ceiling_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        assert!(Ceiling::load(&dir.join("absent.json")).unwrap().is_none());

        let path = dir.join("policy.json");
        fs::write(&path, POLICY).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let outcome = Ceiling::load(&path);
        if unsafe { libc::geteuid() } == 0 {
            assert!(outcome.unwrap().is_some(), "root's 0644 file is a ceiling");
        } else {
            assert!(outcome.unwrap_err().to_string().contains("not root"), "a file the tests own is not root's");
        }

        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Ceiling::load(&path).is_err(), "world-writable is refused whoever owns it");

        let _ = fs::remove_dir_all(&dir);
    }
}
