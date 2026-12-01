#!/usr/bin/env python3
"""Two faults the daemon has to survive, each made on purpose and each beside its control.

Root, offline, synthetic. Owns its test daemon and restores the installed service; the shared runner
in probe-secrets.py does both. No provider request and no external network.

  The daemon killed in the middle of an admission. Its admission gate is made to hold one lease
  between the last policy write and the fork, and the daemon is killed there with SIGKILL. What
  the kernel, the cgroup tree and the disk hold is read before the restart and after it. The
  control is the same lease through the same gate with nobody killed.

  A cgroup that will not drain. A lease writes to a filesystem of this probe's own, which is then
  frozen: the write blocks in the kernel where no signal reaches it, so the lease outlives its
  deadline however often it is killed. What is measured is everything beside it - another lease's
  admission, another lease's expiry, the health answer - and what happens when the filesystem is
  thawed. The control is the same lease on the same filesystem, unfrozen.

The other two faults on the list are measured elsewhere: a ring buffer filled while the daemon reads
it, in probe-stress.py, and a full disk, in section 33 of probe-daemon.sh.

PASS means every control held and every fault was really made. What the daemon did under each is
recorded as it was observed; a check here is a statement of what the daemon's own source says it does.
"""
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

_spec = importlib.util.spec_from_file_location("faults_runner", Path(__file__).with_name("probe-secrets.py"))
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)

LEASES = Path("/sys/fs/cgroup/ambertheory_leases")
APPROVALS = Path("/etc/ambertheory-842/approvals")
# How long the gate keeps a lease waiting. The daemon gives its gate thirty seconds.
HOLD_SECONDS = 15
# linux/fs.h: _IOWR('X', 119, int) and _IOWR('X', 120, int).
FIFREEZE, FITHAW = 0xC0045877, 0xC0045878
# A frozen filesystem with a process stuck on it stops the next daemon from starting, the installed
# one included. If this probe dies between freezing and thawing, this is how long that lasts.
THAW_WATCHDOG_SECONDS = 90

# The admission gate: admits every lease, and while the file beside it named *.hold exists, first
# keeps the lease waiting and says so.
GATE = r"""#!/usr/bin/env python3
import os, sys, time
sys.stdin.read()
mission = sys.argv[sys.argv.index('--mission-id') + 1]
if os.path.exists(sys.argv[0] + '.hold'):
    with open(sys.argv[0] + '.holding', 'w') as note:
        note.write('%d %d %s\n' % (os.getpid(), time.clock_gettime_ns(time.CLOCK_BOOTTIME), mission))
    time.sleep(HOLD_SECONDS)
print('admitted by the fault probe gate')
"""

# Writes to a file in its working directory two hundred times a second until SECONDS have passed.
WRITER = """import json, os, time
print('READY', flush=True)
writes, handle, end = 0, os.open('stall.dat', os.O_WRONLY | os.O_CREAT, 0o600), time.monotonic() + SECONDS
while time.monotonic() < end:
    os.pwrite(handle, b'x' * 512, 0)
    writes += 1
    time.sleep(0.005)
print(json.dumps({'writes': writes}), flush=True)
"""


def boot_ns():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def populated(cgroup):
    """True, False, or None when the cgroup is not there."""
    try:
        return "populated 1" in (cgroup / "cgroup.events").read_text()
    except OSError:
        return None


def wait_for(condition, seconds, step=0.02):
    """The boot-clock time at which `condition` first held, or None if it never did."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return boot_ns()
        time.sleep(step)
    return None


class Lease:
    """One lease driven on a thread of its own: its frames as they came, and when."""

    def __init__(self, proof, request, timeout=90):
        self.request, self.frames, self.error = request, [], None
        self.lease_at = self.ready_at = self.exit_at = None
        self.started = threading.Event()
        self.thread = threading.Thread(target=self._run, args=(proof, timeout), daemon=True)
        self.thread.start()

    def _run(self, proof, timeout):
        session = None
        try:
            session = runner.Session(proof.port, proof.token())
            session.socket.settimeout(timeout)
            session.send(self.request)
            output = ""
            while True:
                frame = session.receive()
                self.frames.append(frame)
                if frame["type"] == "LEASE":
                    self.lease_at = boot_ns()
                elif frame["type"] == "STDOUT":
                    output += frame["data"]
                    if "READY" in output and not self.started.is_set():
                        self.ready_at = boot_ns()
                        self.started.set()
                elif frame["type"] == "EXIT":
                    self.exit_at = boot_ns()
                    return
        except BaseException as error:  # a daemon killed under it is one of the things being observed
            self.error = f"{type(error).__name__}: {error}"
        finally:
            self.started.set()
            if session is not None:
                session.close()

    def frame(self, kind):
        return next((frame for frame in self.frames if frame["type"] == kind), None)

    def text(self, kind="STDOUT"):
        return "".join(frame.get("data", "") for frame in self.frames if frame["type"] == kind)

    def summary(self):
        final = self.frame("EXIT") or {}
        return {"frames": [frame["type"] for frame in self.frames][:12], "error": self.error,
                "exit": {key: final.get(key) for key in ("exitCode", "workspaceRemoved", "violationsCounted", "workloadDrained") if key in final},
                "stderr": self.text("STDERR")[-300:] or None}


class FaultProof(runner.Proof):
    def __init__(self, args, root):
        super().__init__(args, root)
        self.pin_dir = Path("/sys/fs/bpf/ambertheory") / runner.digest(Path(__file__).with_name("src").joinpath("bpf/lease_lsm.bpf.c").read_bytes())
        self.base_command = list(self.command)
        self.observations = {
            "scope": "Two injected faults on one guest, each once, each beside its control. Not a soak, "
                     "not a rate of survival, and not the faults measured by the other probes.",
            "verdictMeaning": "PASS: every control held and every fault was really made, and the daemon did what its source says. "
                              "What it did is recorded either way.",
            "modelApiRequests": 0}

    def token(self):
        return (self.root / "token").read_bytes().strip()

    def note(self, name, value):
        """Recorded without stopping the run: when one thing does not hold, the rest is what says why."""
        self.checks[name] = bool(value)

    def conclude(self):
        failed = sorted(name for name, held in self.checks.items() if not held)
        assert not failed, "did not hold: " + ", ".join(failed)

    def health(self):
        started = time.monotonic()
        session = runner.Session(self.port, self.token())
        try:
            return session.health, (time.monotonic() - started) * 1000
        finally:
            session.close()

    def kernel_map(self, name):
        """The keys the pinned map holds, read with bpftool whether or not a daemon is alive."""
        dumped = json.loads(subprocess.check_output(["bpftool", "-j", "map", "dump", "pinned", str(self.pin_dir / ("map_" + name))]))
        return [row["formatted"]["key"] if "formatted" in row else row["key"] for row in dumped]

    def left_behind(self, request, cgroup_id=None):
        """Everything a lease can leave on this guest, as it stands now."""
        mission = request["missionId"]
        cgroup = LEASES / ("mission_" + mission)
        state = {"cgroupDirectory": cgroup.exists(), "cgroupPopulated": populated(cgroup),
                 "workspace": Path(request["workingDirectory"]).exists(),
                 "jailRoot": (Path("/run/ambertheory/roots") / ("mission_" + mission)).exists(),
                 "copyOnWriteScratch": (Path("/run/ambertheory/cow") / ("mission_" + mission)).exists(),
                 "leasesInTheKernel": len(self.kernel_map("leased_cgroups")),
                 "denialCountsInTheKernel": len(self.kernel_map("violation_counts"))}
        if cgroup_id is not None:
            state["thisLeaseInTheKernel"] = cgroup_id in self.kernel_map("leased_cgroups")
        try:
            state["mostProcessesEverInTheCgroup"] = int((cgroup / "pids.peak").read_text())
        except (OSError, ValueError):
            pass
        return state

    def restart(self, command):
        self.stop()
        self.command = command
        self.start()

    # ---- the daemon killed in the middle of an admission ----

    def approve(self, mission, seconds):
        """The approval a gated daemon wants for every lease: root's, and live on the guest's boot clock."""
        now = boot_ns()
        path = APPROVALS / (mission + ".json")
        path.write_text(json.dumps({"missionId": mission, "bootId": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                                    "clock": "guest-boottime", "approvedAtBootNs": now, "deadlineBootNs": now + seconds * 10**9,
                                    "leaseDurationSeconds": seconds}))
        path.chmod(0o600)
        self.approved.append(path)

    def gated(self, mission, seconds=60):
        self.approve(mission, seconds)
        return self.request(mission, "print('RAN', flush=True)", seconds)

    def killed_mid_admission(self):
        observed = self.observations["daemonKilledMidAdmission"] = {"holdSeconds": HOLD_SECONDS}
        gate = self.root / "gate.py"
        gate.write_text(GATE.replace("HOLD_SECONDS", str(HOLD_SECONDS)))
        gate.chmod(0o700)
        hold, holding = Path(str(gate) + ".hold"), Path(str(gate) + ".holding")
        made = [path for path in (APPROVALS.parent, APPROVALS) if not path.exists()]
        APPROVALS.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.approved = []
        nonce = os.urandom(4).hex()
        try:
            self.restart(self.base_command + ["--admission-gate", str(gate)])

            # The control: the same gate, nothing held, nobody killed.
            request = self.gated("fault-control-" + nonce)
            control = Lease(self, request)
            control.thread.join(30)
            observed["control"] = dict(control.summary(), after=self.left_behind(request))
            self.note("mid_admission_control_was_admitted_and_ran",
                      "RAN" in control.text() and (control.frame("EXIT") or {}).get("exitCode") == 0
                      and not observed["control"]["after"]["cgroupDirectory"] and observed["control"]["after"]["leasesInTheKernel"] == 0)

            # The fault. The gate keeps this lease between its last policy write and its fork.
            hold.write_text("")
            request = self.gated("fault-held-" + nonce)
            victim = Lease(self, request)
            held_at = wait_for(holding.exists, 20)
            self.note("mid_admission_the_gate_was_holding_the_lease", held_at is not None)
            gate_pid = int(holding.read_text().split()[0]) if held_at else None
            observed["whileHeld"] = during = self.left_behind(request)
            killed_at = boot_ns()
            self.stop(crash=True)
            victim.thread.join(15)
            hold.unlink()
            observed["killedMsIntoTheHold"] = round((killed_at - held_at) / 1e6, 1) if held_at else None
            observed["client"] = victim.summary()
            observed["afterTheKill"] = dead = self.left_behind(request)
            # Killed inside the hold, with the lease's policy written and nothing yet forked.
            self.note("mid_admission_the_kill_landed_inside_the_hold",
                      held_at is not None and killed_at - held_at < HOLD_SECONDS * 10**9 and during["leasesInTheKernel"] == 1
                      and during["cgroupDirectory"] and during["cgroupPopulated"] is False)
            self.note("mid_admission_nothing_of_the_lease_ever_ran",
                      victim.frame("LEASE") is None and "RAN" not in victim.text() and victim.frame("EXIT") is None
                      and dead.get("mostProcessesEverInTheCgroup", 0) == 0)
            # With no daemon alive the pinned program still holds the lease: nothing was unpoliced by the crash.
            self.note("mid_admission_the_kernel_kept_the_lease_with_no_daemon", dead["leasesInTheKernel"] == 1)
            if gate_pid:
                try:
                    os.kill(gate_pid, 9)  # the gate outlived the daemon that started it; it would only sleep on
                except ProcessLookupError:
                    pass

            self.start()
            state, _ = self.health()
            observed["afterTheRestart"] = after = self.left_behind(request)
            self.note("mid_admission_the_restarted_daemon_enforces_and_holds_no_lease",
                      state["enforcing"] is True and state["activeLeaseCount"] == 0)
            self.note("mid_admission_the_restart_left_nothing_of_the_lease",
                      not after["cgroupDirectory"] and not after["workspace"] and not after["jailRoot"] and not after["copyOnWriteScratch"]
                      and after["leasesInTheKernel"] == 0 and after["denialCountsInTheKernel"] == 0)
            # And the name is free again: the same mission, asked for afresh, is admitted and runs.
            again = Lease(self, self.gated("fault-held-" + nonce))
            again.thread.join(30)
            observed["sameMissionAgain"] = again.summary()
            self.note("mid_admission_the_same_mission_runs_after_the_restart",
                      "RAN" in again.text() and (again.frame("EXIT") or {}).get("exitCode") == 0)
        finally:
            hold.unlink(missing_ok=True)
            for path in self.approved:
                path.unlink(missing_ok=True)
            for path in reversed(made):
                try:
                    path.rmdir()
                except OSError:
                    pass
            self.restart(self.base_command)

    # ---- a cgroup that will not drain ----

    def writer(self, label, directory):
        request = self.request("fault-" + label + "-" + os.urandom(4).hex(), WRITER.replace("SECONDS", "60"), 5)
        request.update(workingDirectory=str(directory), ephemeralWorkspace=False, overlayFs={"enableCow": False})
        return request

    def expiry(self, lease):
        """How long after its deadline a lease's cgroup emptied, as its caller could know the deadline:
        the LEASE frame's arrival plus the duration it asked for. None if it had not emptied in ten seconds."""
        if lease.lease_at is None:
            return None  # never admitted, so it has no deadline to be measured against
        cgroup = LEASES / ("mission_" + lease.request["missionId"])
        deadline = lease.lease_at + lease.request["leaseDurationSeconds"] * 10**9
        emptied = wait_for(lambda: populated(cgroup) is not True, max(0.1, (deadline - boot_ns()) / 1e9 + 10))
        return None if emptied is None else round((emptied - deadline) / 1e6, 1)

    def quick(self, label):
        """A lease that runs `id -u` and ends: (it ran, milliseconds from request to EXIT)."""
        request = self.request("fault-" + label + "-" + os.urandom(4).hex(), "import os; print(os.getuid(), flush=True)", 20)
        started = time.monotonic()
        lease = Lease(self, request)
        lease.thread.join(30)
        return (lease.frame("EXIT") or {}).get("exitCode") == 0, round((time.monotonic() - started) * 1000, 1)

    def will_not_drain(self):
        observed = self.observations["cgroupThatWillNotDrain"] = {}
        image, mount = self.root / "stall.img", self.root / "missions" / "stall"
        mount.mkdir(parents=True, exist_ok=True)
        with open(image, "wb") as handle:
            handle.truncate(16 * 1024 * 1024)
        subprocess.run(["mkfs.ext4", "-q", "-F", str(image)], check=True, capture_output=True)
        subprocess.run(["mount", "-o", "loop,nosuid,nodev", str(image), str(mount)], check=True)
        frozen, watchdog, descriptor = False, None, None
        try:
            mount.chmod(0o777)  # any lease identity may write in the root of this filesystem
            descriptor = os.open(mount, os.O_RDONLY)
            mark = (self.root / "daemon.log").stat().st_size

            # The control: the same writer on the same filesystem, never frozen. It is killed at its
            # deadline like any lease, and what it is killed in is an ordinary write.
            control = Lease(self, self.writer("writer-control", mount))
            control.started.wait(15)
            ran, ordinary_ms = self.quick("quick-control")
            observed["control"] = {"emptiedMsAfterDeadline": self.expiry(control), "quickLeaseMs": ordinary_ms, "healthMs": round(self.health()[1], 1)}
            control.thread.join(15)
            observed["control"].update(control.summary())
            self.note("no_drain_control_writer_was_killed_at_its_deadline",
                      control.lease_at is not None and observed["control"]["emptiedMsAfterDeadline"] is not None
                      and -200 <= observed["control"]["emptiedMsAfterDeadline"] < 3000 and control.frame("EXIT") is not None and ran)

            # The fault.
            stuck = Lease(self, self.writer("writer-stuck", mount))
            stuck.started.wait(15)
            lease = stuck.frame("LEASE")
            assert lease is not None and stuck.ready_at is not None, "the lease that was to be stuck never started: " + str(stuck.summary())
            cgroup = Path(lease["cgroupPath"])
            fcntl.ioctl(descriptor, FIFREEZE, 0)
            frozen = True
            watchdog = subprocess.Popen(["sh", "-c", f"sleep {THAW_WATCHDOG_SECONDS}; fsfreeze -u '{mount}'"], start_new_session=True)
            members = (cgroup / "cgroup.procs").read_text().split()
            state = lambda pid: Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            in_kernel = wait_for(lambda: any(state(pid) == "D" for pid in members), 3)
            observed["writerState"] = {pid: state(pid) for pid in members}
            self.note("no_drain_the_writer_was_stuck_in_the_kernel", in_kernel is not None)

            # Beside it: a lease whose deadline falls while the stuck one is being killed over and
            # over, a lease admitted and run in the same stretch, and the health answer.
            neighbour_request = self.request("fault-neighbour-" + os.urandom(4).hex(), "import time; print('READY', flush=True); time.sleep(60)", 5)
            neighbour = Lease(self, neighbour_request)
            neighbour.started.wait(15)
            deadline = stuck.lease_at + 5 * 10**9
            time.sleep(max(0, (deadline - boot_ns()) / 1e9 + 1.5))  # the reaper has now tried, and failed, at least once
            ran, beside_ms = self.quick("quick-beside")
            health, health_ms = self.health()
            neighbour_ms = self.expiry(neighbour)
            time.sleep(max(0, (deadline - boot_ns()) / 1e9 + 6))
            late = self.left_behind(stuck.request, lease.get("cgroupId"))
            observed["sixSecondsPastItsDeadline"] = dict(late, stuckLeaseHadItsExitFrame=stuck.frame("EXIT") is not None)
            observed["beside"] = {"quickLeaseRan": ran, "quickLeaseMs": beside_ms, "healthMs": round(health_ms, 1),
                                  "activeLeaseCountSeen": health["activeLeaseCount"], "neighbourEmptiedMsAfterDeadline": neighbour_ms}
            self.note("no_drain_the_cgroup_outlived_its_deadline", late["cgroupPopulated"] is True)
            # Never unpoliced while alive: a lease the reaper cannot kill keeps the policy it was killed under.
            self.note("no_drain_the_stuck_lease_kept_its_policy", late.get("thisLeaseInTheKernel") is True)
            self.note("no_drain_another_lease_was_admitted_and_ran_beside_it", ran)
            self.note("no_drain_another_lease_expired_on_time_beside_it", neighbour_ms is not None and -200 <= neighbour_ms < 3000)
            self.note("no_drain_health_answered_beside_it", health["enforcing"] is True)

            # Thawed, the write returns, the kill it had pending lands, and the lease can be retired.
            thawed_at = boot_ns()
            fcntl.ioctl(descriptor, FITHAW, 0)
            frozen = False
            emptied = wait_for(lambda: populated(cgroup) is not True, 10)
            stuck.thread.join(15)
            gone = wait_for(lambda: not cgroup.exists() and lease.get("cgroupId") not in self.kernel_map("leased_cgroups"), 10, step=0.2)
            observed["afterTheThaw"] = dict(stuck.summary(), emptiedMsAfterThaw=None if emptied is None else round((emptied - thawed_at) / 1e6, 1),
                                            retiredMsAfterThaw=None if gone is None else round((gone - thawed_at) / 1e6, 1),
                                            left=self.left_behind(stuck.request, lease.get("cgroupId")))
            self.note("no_drain_thawed_the_lease_drained_and_was_retired", emptied is not None and gone is not None)
            self.note("no_drain_the_stuck_lease_was_told_how_it_ended", stuck.frame("EXIT") is not None)
            neighbour.thread.join(10)
            with open(self.root / "daemon.log", "rb") as log:
                log.seek(mark)
                text = log.read().decode(errors="replace")
            observed["daemonSaid"] = {"stillPopulatedLines": text.count("still populated"),
                                      "lines": [line[-220:] for line in text.splitlines() if "populated" in line or "drain" in line.lower()][:8]}
        finally:
            if frozen:
                try:
                    fcntl.ioctl(descriptor, FITHAW, 0)
                except OSError:
                    pass
            if watchdog is not None:
                watchdog.kill()
                watchdog.wait()
            if descriptor is not None:
                os.close(descriptor)
            wait_for(lambda: not any(populated(path) for path in LEASES.glob("mission_fault-writer-*")), 10)
            for _ in range(20):
                if subprocess.run(["umount", str(mount)], capture_output=True).returncode == 0:
                    break
                time.sleep(0.25)
            else:
                subprocess.run(["umount", "-l", str(mount)], capture_output=True)
            image.unlink(missing_ok=True)

    def attempt(self, name, case):
        """One fault, start to finish. A case that stops part-way is recorded as that, and the other still runs."""
        print("fault: " + name.replace("_", " "), file=sys.stderr, flush=True)
        try:
            case()
            self.note(name + "_ran_to_its_end", True)
        except BaseException as error:
            self.observations.setdefault("stopped", {})[name] = f"{type(error).__name__}: {error}"
            self.note(name + "_ran_to_its_end", False)

    def run(self):
        state, _ = self.health()
        self.check("temporary_daemon_enforcing", state["enforcing"] is True)
        self.attempt("mid_admission", self.killed_mid_admission)
        self.attempt("no_drain", self.will_not_drain)
        state, _ = self.health()
        self.note("all_leases_drained", state["activeLeaseCount"] == 0 and not list(LEASES.glob("mission_fault-*")))
        self.conclude()


if __name__ == "__main__":
    raise SystemExit(runner.main(FaultProof, __file__))
