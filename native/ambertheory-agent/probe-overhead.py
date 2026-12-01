#!/usr/bin/env python3
"""What the lease hooks cost per system call: the same loops with the kernel program and without it.

Root, offline, synthetic. Owns its test daemon and restores the installed service; the shared runner
in probe-secrets.py does both. No provider request and no external network.

Four arms, each the same workload pinned to the same CPU:
  unleased, no program   a plain process while no AmberTheory program is loaded on this kernel
  unleased, program      the same process with the program attached: what every process pays
  leased, no program     inside a lease's jail and cgroup under --mock-bpf: no hook decides anything
  leased, program        inside an enforcing lease: what the leased workload pays

The two leased arms share a jail, a cgroup and its clamps, so the kernel program is the difference
between them. Each arm runs twice in every block, and the blocks alternate which state comes first.

Two views of every comparison. The raw one is CPU nanoseconds per call. The normalised one divides
each batch by the null calls timed on either side of it, because a guest CPU changes speed by 15%
and more when the hypervisor moves it, and that would otherwise be read as a cost or hide one. The
normalised view cannot see a cost that falls on every call alike, the null call included; the raw
view can, and both are recorded.

PASS means the controls held, so the figures can be read. It is not a performance threshold.

--self-test needs no root and no kernel program. It shows this instrument resolving two known
per-call costs before any figure from it is believed, and with --mock-daemon it drives a lease
through an unprivileged daemon to exercise the lease path.
"""
import argparse
import importlib.util
import json
import math
import os
from pathlib import Path
import random
import re
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("overhead_runner", HERE / "probe-secrets.py")
runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(runner)

WORKLOAD_SOURCE = HERE / "measure-workload.c"
BPF_SOURCE = HERE / "src" / "bpf" / "lease_lsm.bpf.c"
EXEC_TARGET = "/usr/bin/true"
EPERM = 1

# What each operation crosses. The operations and their numbers are read from the C source, so this
# table cannot disagree with what the library switches on: a name on one side only stops the run.
HOOKS = {
    "OP_NULL": [], "OP_STAT": [], "OP_PREAD": [],
    "OP_OPEN": ["file_open"],
    "OP_SOCKET_UDP": ["socket_create"],
    "OP_SOCKETPAIR_UNIX": ["socket_create"],
    "OP_BIND_ANY": ["socket_create", "socket_bind"],
    "OP_UDP_CONNECT": ["socket_connect"],
    "OP_UDP_SENDTO": ["socket_sendmsg"],
    "OP_UDP_SEND": ["socket_sendmsg"],
    "OP_UNIX_SEND": ["socket_sendmsg", "unix_may_send"],
    "OP_KILL_SELF": ["task_kill"],
    "OP_TCP_CONNECT": ["socket_create", "socket_connect"],
    "OP_EXEC": ["bprm_check_security", "file_open"],
}
# No AmberTheory hook lies on a path walk or a read of an open file. In the normalised view the null call
# is the unit, so these two are what is left to say whether two arms are comparable at all.
CONTROLS = ("stat", "pread")
# How far a control may move between two arms before the arms are called incomparable.
CONTROL_TOLERANCE = 0.05
# A batch is kept for the normalised view when the null calls timed before and after it agree to
# within this: the CPU ran at one speed across it.
STEADY = 0.05
# A run needs this many kept batches of an operation before their median is taken to mean anything.
MIN_STEADY = 5
# How long a bracketing batch of null calls is, as a share of an ordinary batch.
BRACKET_SHARE = 0.4
# Calls per batch are chosen to fill this much CPU time, once, and are then the same in every arm.
BATCH_NS = 5_000_000

# Runs inside the lease, or directly: one process, one CPU, every loop in the C library.
WORKLOAD = r"""
import ctypes, json, os, sys, time
spec = json.loads(sys.argv[1])
class Batch(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("iterations", "wall_ns", "cpu_ns", "unexpected")] + [
        ("setup_errno", ctypes.c_int32), ("last_errno", ctypes.c_int32)]
class Target(ctypes.Structure):
    _fields_ = [("path", ctypes.c_char_p), ("ipv4", ctypes.c_uint32), ("port", ctypes.c_uint16),
                ("pad", ctypes.c_uint16), ("expect_errno", ctypes.c_int32)]
lib = ctypes.CDLL(spec["library"])
lib.ambertheory_measure.argtypes = [ctypes.c_int, ctypes.POINTER(Target), ctypes.c_uint64, ctypes.POINTER(Batch)]
lib.ambertheory_add_allow_filters.argtypes = [ctypes.c_uint, ctypes.c_uint]
out = {"uid": os.getuid(), "operationCount": lib.ambertheory_operation_count()}
try:
    out["cgroup"] = open("/proc/self/cgroup").read().strip()
except OSError as error:
    out["cgroup"] = "unreadable: %d" % error.errno
try:
    if spec.get("cpu") is not None:
        os.sched_setaffinity(0, {spec["cpu"]})
    out["cpus"] = sorted(os.sched_getaffinity(0))
except OSError as error:
    out["affinityErrno"] = error.errno
def opened(path):
    try:
        os.close(os.open(path, os.O_RDONLY))
        return 0
    except OSError as error:
        return error.errno
if spec.get("canary"):
    out["canaryBefore"] = opened(spec["canary"])
if spec.get("seccomp"):
    out["seccompErrno"] = lib.ambertheory_add_allow_filters(spec["seccomp"]["filters"], spec["seccomp"]["padding"])
def measure(entry, iterations):
    target = Target(os.fsencode(entry["path"]) if entry.get("path") else None, entry.get("ipv4", 0),
                    entry.get("port", 0), 0, entry.get("expectErrno", 0))
    batch = Batch()
    code = lib.ambertheory_measure(entry["op"], ctypes.byref(target), iterations, ctypes.byref(batch))
    return [batch.iterations, batch.wall_ns, batch.cpu_ns, batch.unexpected, batch.setup_errno or code, batch.last_errno]
rounds = {entry["name"]: [] for entry in spec["ops"]}
bracket, brackets = spec.get("bracket"), []
for entry in spec["ops"]:
    measure(entry, max(1, entry["iterations"] // 10))  # the first calls page things in; not kept
for _ in range(spec["rounds"]):
    # One batch of each operation per round, so a drift over the run falls on all of them alike.
    # With a bracket, a short batch of null calls before each one and after the last: the pair on
    # either side of a batch is the unit it is divided by.
    units = []
    for entry in spec["ops"]:
        if bracket:
            units.append(measure(bracket, bracket["iterations"])[:3])
        rounds[entry["name"]].append(measure(entry, entry["iterations"]))
    if bracket:
        units.append(measure(bracket, bracket["iterations"])[:3])
        brackets.append(units)
    if spec.get("pauseSeconds"):
        time.sleep(spec["pauseSeconds"])
out["rounds"], out["order"], out["brackets"] = rounds, [entry["name"] for entry in spec["ops"]], brackets
if spec.get("canary"):
    out["canaryAfter"] = opened(spec["canary"])
print("AMBERTHEORY_MEASURE " + json.dumps(out, separators=(",", ":")), flush=True)
"""


def operations(source_text):
    """[(short name, enum name, number)] as measure-workload.c declares them."""
    body = source_text.split("enum ambertheory_op {", 1)[1].split("};", 1)[0]
    names = re.findall(r"^\s*(OP_[A-Z_]+)\b", body, re.M)
    assert names and names[-1] == "OP_COUNT", "enum ambertheory_op does not end in OP_COUNT"
    # Position is the number only while nothing but the first is given a value.
    assert re.search(r"\bOP_NULL\s*=\s*0\s*,", body) and body.count("=") == 1, "enum ambertheory_op is no longer a plain sequence"
    names = names[:-1]
    assert set(names) == set(HOOKS), "operations and HOOKS disagree: %s" % sorted(set(names) ^ set(HOOKS))
    return [(name[3:].lower(), name, number) for number, name in enumerate(names)]


def lsm_programs(source_text):
    """{hook: program} for every program the kernel source attaches, named as pinning.rs names them."""
    return dict(re.findall(r'SEC\("lsm/([a-z_]+)"\)\s*int\s+BPF_PROG\((\w+)', source_text))


def program_key(name):
    """The kernel keeps fifteen characters of a program's name; some bpftool builds print only those."""
    return name[:15]


def build_library(directory):
    """Compiled into `directory`/build, so the copy a workspace takes is never the file itself."""
    build = Path(directory) / "build"
    build.mkdir(exist_ok=True)
    library = build / "measure-workload.so"
    subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", str(WORKLOAD_SOURCE),
                    "-o", str(library)], check=True, timeout=60, capture_output=True)
    library.chmod(0o755)
    return library


class Endpoints:
    """Where the network loops send: a UDP socket nobody reads and a TCP listener that accepts and closes.

    Both are this process's, outside any lease: a lease can neither listen nor accept.
    """

    def __init__(self):
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.tcp.bind(("127.0.0.1", 0))
        self.tcp.listen(4096)
        self.udp_port, self.tcp_port = self.udp.getsockname()[1], self.tcp.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                connection, _ = self.tcp.accept()
            except OSError:
                return
            connection.close()

    def close(self):
        self.udp.close()
        self.tcp.close()


def op_entries(ops, permitted, endpoints, iterations, open_path=None):
    """The workload's operation list: each with its target and how many calls make one batch.

    `open_path` gives the open loop a path of its own, which only the self-test uses.
    """
    loopback = struct.unpack("=I", socket.inet_aton("127.0.0.1"))[0]  # the bytes sin_addr holds
    entries = []
    for name, _, number in ops:
        entry = {"name": name, "op": number, "iterations": iterations[name], "expectErrno": 0}
        if name in ("stat", "pread", "open"):
            entry["path"] = str(open_path if name == "open" and open_path else permitted)
        elif name == "exec":
            entry["path"] = EXEC_TARGET
        elif name == "tcp_connect":
            entry.update(ipv4=loopback, port=socket.htons(endpoints.tcp_port))
        elif name.startswith("udp_"):
            entry.update(ipv4=loopback, port=socket.htons(endpoints.udp_port))
        entries.append(entry)
    return entries


def bracket_entry(ops, iterations):
    """The null batch timed on either side of every other batch: under half the length of one."""
    number = next(number for name, _, number in ops if name == "null")
    return {"name": "bracket", "op": number, "iterations": max(1000, int(iterations["null"] * BRACKET_SHARE)), "expectErrno": 0}


def parse_result(stdout):
    lines = [line for line in stdout.splitlines() if line.startswith("AMBERTHEORY_MEASURE ")]
    assert len(lines) == 1, "the workload reported %d results, not one" % len(lines)
    return json.loads(lines[0].split(" ", 1)[1])


def run_direct(spec, cwd, user=None):
    """The workload as a plain process. `user` drops root first, so no arm runs with privilege."""
    identity = {} if user is None else {"user": user, "group": user, "extra_groups": []}
    done = subprocess.run(["/usr/bin/python3", "-I", "-c", WORKLOAD, json.dumps(spec, separators=(",", ":"))],
                          cwd=str(cwd), capture_output=True, text=True, timeout=600, **identity)
    assert done.returncode == 0, "the workload failed outside a lease: " + done.stderr[-600:]
    return parse_result(done.stdout)


def median(values):
    return statistics.median(values) if values else None


def per_call(result):
    """({operation: its cost and what went wrong}, the run's quality).

    cpuNs is the median CPU time per call over the run's rounds. `ratio` is the same in null calls:
    each batch over the mean of the two null batches on either side of it, for the batches where
    those two agreed. A run without brackets has no ratio.
    """
    rounds, brackets = result["rounds"], result.get("brackets") or []
    position = {name: index for index, name in enumerate(result.get("order") or rounds)}

    def unit(round_index, name):
        """What a null call cost around this batch, or None where the CPU changed speed across it."""
        if round_index >= len(brackets):
            return None
        first, last = brackets[round_index][position[name]], brackets[round_index][position[name] + 1]
        if first[0] == 0 or last[0] == 0:
            return None
        before, after = first[2] / first[0], last[2] / last[0]
        middle = (before + after) / 2
        return middle if abs(before - after) <= STEADY * middle else None

    summary, kept = {}, 0
    for name, batches in rounds.items():
        timed = [(index, batch) for index, batch in enumerate(batches) if batch[0] > 0]
        ratios = [batch[2] / batch[0] / unit(index, name) for index, batch in timed if unit(index, name)]
        kept += len(ratios)
        summary[name] = {
            "cpuNs": median([batch[2] / batch[0] for _, batch in timed]),
            "wallNs": median([batch[1] / batch[0] for _, batch in timed]),
            "ratio": median(ratios) if len(ratios) >= MIN_STEADY else None,
            "rounds": len(timed), "steady": len(ratios),
            "unexpected": sum(batch[3] for batch in batches),
            "setupErrno": next((batch[4] for batch in batches if batch[4]), 0),
            "lastErrno": next((batch[5] for batch in batches if batch[5]), 0),
        }
    units = [batch[2] / batch[0] for per_round in brackets for batch in per_round if batch[0] > 0]
    total = sum(len(batches) for batches in rounds.values())
    return summary, {"batches": total, "steadyBatches": kept, "leastSteady": min((v["steady"] for v in summary.values()), default=0),
                     "nullNs": median(units)}


def choose_cpu(ops, permitted, endpoints, library, cwd, user=None):
    """(cpu, probe): the allowed CPU on which a null call varied least over ten short batches.

    A guest CPU is a thread the hypervisor places where it likes, and some are steadier than
    others for minutes at a time. Every arm then runs on the one chosen here.
    """
    null = [op for op in ops if op[0] == "null"]
    probe = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        spec = {"library": str(library), "cpu": cpu, "rounds": 10, "ops": op_entries(null, permitted, endpoints, {"null": 50_000})}
        costs = [batch[2] / batch[0] for batch in run_direct(spec, cwd, user)["rounds"]["null"]]
        probe[cpu] = {"medianNs": round(median(costs), 2), "spread": round((max(costs) - min(costs)) / median(costs), 4)}
    return min(probe, key=lambda cpu: (probe[cpu]["spread"], cpu)), probe


def calibrate(ops, permitted, endpoints, library, cpu, cwd, user=None):
    """Calls per batch for each operation, from a short pilot. Decided once; every arm then runs the same work."""
    pilot = {name: (20 if name == "exec" else 200 if name == "tcp_connect" else 2000) for name, _, _ in ops}
    spec = {"library": str(library), "cpu": cpu, "rounds": 3, "ops": op_entries(ops, permitted, endpoints, pilot)}
    measured, _ = per_call(run_direct(spec, cwd, user))
    counts = {}
    for name, _, _ in ops:
        cost = measured[name]["cpuNs"]
        assert cost and measured[name]["setupErrno"] == 0, "the pilot could not run %s: %s" % (name, measured[name])
        counts[name] = int(min(2_000_000, max(20, round(BATCH_NS / cost))))
    return counts, {name: measured[name]["cpuNs"] for name in counts}


def median_interval(values, confidence=0.95):
    """(low, high, coverage): the tightest pair of order statistics that brackets the median with at
    least `confidence`, or None when the sample is too small for any pair to.

    Distribution-free: it assumes only that each value is as likely to fall above the true median as
    below it. Runs here differ by a few percent for reasons that are not Gaussian (one process in
    ten reads a path walk 9% dear from start to finish), so no variance is estimated from them.
    """
    ordered, count = sorted(values), len(values)
    best, below = None, 0.0
    for k in range(1, count // 2 + 1):
        below += math.comb(count, k - 1) / 2 ** count  # the chance the k-th smallest lies above the median
        coverage = 1 - 2 * below
        if coverage < confidence:
            break
        best = (ordered[k - 1], ordered[count - k], coverage)
    return best


def contrast(runs, with_arm, without_arm, names, view):
    """Per operation: what `with_arm` costs over `without_arm`, and whether that is told apart from nothing.

    `runs` is a list of {"block", "repeat", "arm", "perCall": {operation: {...}}, "quality": {...}}.
    Every block holds each arm twice, and a difference is taken within a block and repeat. `view`
    is "cpuNs", or "ratio" for the normalised figure, which is given in nanoseconds at the null
    call's median cost in the without arm.

    A cost is "resolved" when the 95% interval for the median difference excludes zero. Read over
    a whole table that is too generous: with a dozen operations, one interval in four tables misses
    by chance alone. "resolvedFamily" is the same test at the confidence that keeps the chance of
    any false one in the table under 5%, and is the one a claim should rest on; it needs ten pairs,
    where it comes to every pair agreeing on the direction.

    The same intervals are also taken over the differences between an arm's first run in a block
    and its second, and recorded. They are not a check. A lease that is the first after a daemon
    start and one that is the second can differ, and the comparison above does not care: it pairs
    first with first and second with second. What has to resolve nothing is two states that are
    the same state, and that is the rehearsal's job, run with both states one daemon.
    """
    def cost(arm, block, repeat, name):
        found = [r for r in runs if (r["arm"], r["block"], r["repeat"]) == (arm, block, repeat)]
        assert len(found) == 1, "expected one %s run in block %s repeat %s, found %d" % (arm, block, repeat, len(found))
        value = found[0]["perCall"][name][view]
        return None if value is None else value * scale

    def differences(pairs):
        """left - right for the pairs both of whose runs measured the operation."""
        return [left - right for left, right in pairs if left is not None and right is not None]

    def excludes_zero(interval):
        return bool(interval and (interval[0] > 0 or interval[1] < 0))

    scale = 1.0 if view == "cpuNs" else median([r["quality"]["nullNs"] for r in runs if r["arm"] == without_arm and r["quality"]["nullNs"]])
    blocks = sorted({r["block"] for r in runs if r["arm"] == with_arm})
    family = 1 - 0.05 / len(names)
    table = {}
    for name in names:
        deltas = differences([(cost(with_arm, b, rep, name), cost(without_arm, b, rep, name)) for b in blocks for rep in (0, 1)])
        same = differences([(cost(arm, b, 1, name), cost(arm, b, 0, name)) for b in blocks for arm in (with_arm, without_arm)])
        without = median([v for b in blocks for rep in (0, 1) for v in [cost(without_arm, b, rep, name)] if v is not None])
        with_program = median([v for b in blocks for rep in (0, 1) for v in [cost(with_arm, b, rep, name)] if v is not None])
        if not deltas or not same or not without:
            table[name] = {"pairs": len(deltas), "deltaNs": None, "resolved": False, "resolvedFamily": False,
                           "sameArmResolved": False, "sameArmResolvedFamily": False}
            continue
        delta, interval = median(deltas), median_interval(deltas)
        table[name] = {
            "pairs": len(deltas), "withoutNs": round(without, 2), "withNs": round(with_program, 2),
            "deltaNs": round(delta, 2), "deltaPercent": round(100 * delta / without, 3),
            "deltaIntervalNs": [round(interval[0], 2), round(interval[1], 2)] if interval else None,
            "deltaMinNs": round(min(deltas), 2), "deltaMaxNs": round(max(deltas), 2),
            "resolved": excludes_zero(interval), "resolvedFamily": excludes_zero(median_interval(deltas, family)),
            # An arm's first run in a block against its second: how far apart they landed, and
            # whether the method would have called that a difference.
            "sameArmMedianAbsNs": round(median([abs(d) for d in same]), 2),
            "sameArmResolved": excludes_zero(median_interval(same)),
            "sameArmResolvedFamily": excludes_zero(median_interval(same, family)),
        }
    pairs = 2 * len(blocks)
    coverage, family_coverage = median_interval(list(range(pairs))), median_interval(list(range(pairs)), family)
    return {"with": with_arm, "without": without_arm, "view": view, "nullNs": round(scale, 2) if view == "ratio" else None,
            "blocks": len(blocks), "pairs": pairs, "intervalCoverage": round(coverage[2], 4) if coverage else None,
            # None: too few pairs for any interval to reach it, so nothing here is resolvedFamily.
            "familyCoverage": round(family_coverage[2], 5) if family_coverage else None,
            "sameArmResolvedCount": sum(v["sameArmResolved"] for v in table.values()),
            "sameArmResolvedFamilyCount": sum(v["sameArmResolvedFamily"] for v in table.values()),
            "operations": table}


def both_views(runs, with_arm, without_arm, names):
    return {"normalised": contrast(runs, with_arm, without_arm, [n for n in names if n != "null"], "ratio"),
            "raw": contrast(runs, with_arm, without_arm, names, "cpuNs")}


def controls_agree(table, controls=CONTROLS):
    """Every hookless operation was measured, and none moved by more than the tolerance between the two arms."""
    return all(table["operations"][name]["deltaNs"] is not None
               and abs(table["operations"][name]["deltaNs"]) <= CONTROL_TOLERANCE * table["operations"][name]["withoutNs"]
               for name in controls)


def null_not_dearer(raw):
    """The null call was not shown to cost more than the tolerance in one arm than in the other.

    The normalised view divides by it, so this is the one question that view cannot answer. Noise
    alone widens the interval until it holds zero, and then nothing is shown either way.
    """
    null = raw["operations"]["null"]
    # At the table-wide confidence where there are pairs enough for it, as every claim here is.
    shown = null["resolvedFamily"] if raw["familyCoverage"] is not None else null["resolved"]
    return null["deltaNs"] is not None and not (shown and abs(null["deltaNs"]) > CONTROL_TOLERANCE * null["withoutNs"])


def kept_enough(runs):
    """Every run kept enough steady batches of every operation for its normalised figure to exist."""
    return all(r["quality"]["leastSteady"] >= MIN_STEADY for r in runs)


def machine():
    cpuinfo = Path("/proc/cpuinfo").read_text()
    model = re.search(r"^model name\s*:\s*(.+)$", cpuinfo, re.M)
    mitigations = {}
    for path in sorted(Path("/sys/devices/system/cpu/vulnerabilities").glob("*")):
        try:
            mitigations[path.name] = path.read_text().strip()
        except OSError:
            pass
    return {"kernel": os.uname().release, "cpuModel": model.group(1) if model else None, "cpus": os.cpu_count(),
            "clocksource": Path("/sys/devices/system/clocksource/clocksource0/current_clocksource").read_text().strip(),
            "cpuVulnerabilities": mitigations}


class Session(runner.Session):
    def receive(self):
        frame = super().receive()
        self.raw.clear()  # a refused-open lease sends twenty thousand frames; none needs keeping
        return frame


def run_lease(port, token, request, timeout):
    """One lease from request to EXIT: its LEASE frame, its receipt, its workload's result."""
    session = Session(port, token)
    session.socket.settimeout(timeout)
    lease, stdout, stderr, violations = None, "", "", 0
    try:
        session.send(request)
        while True:
            frame = session.receive()
            kind = frame["type"]
            if kind == "LEASE":
                lease = frame
            elif kind == "VIOLATION":
                violations += 1
            elif kind == "STDOUT":
                stdout += frame["data"]
            elif kind == "STDERR":
                stderr += frame["data"]
            elif kind == "EXIT":
                assert frame.get("exitCode") == 0 and lease is not None, "the lease did not run the workload: " + (stderr or stdout)[-600:]
                return {"lease": lease, "receipt": frame, "violationFrames": violations, "result": parse_result(stdout)}
    finally:
        session.close()


def lease_request(base, workspace, spec, canary, endpoints, seconds):
    """The workload as a lease: its workspace as it stands, the two endpoints, the one refused file."""
    request = dict(base)
    request["argv"] = ["-I", "-c", WORKLOAD, json.dumps(spec, separators=(",", ":"))]
    request.update(workingDirectory=str(workspace), ephemeralWorkspace=False, overlayFs={"enableCow": False},
                   leaseDurationSeconds=seconds, allowNetwork=True, allowedEgressIps=["127.0.0.1"],
                   allowedEgressPorts=[endpoints.udp_port, endpoints.tcp_port],
                   allowedExecPaths=["/usr/bin/python3", EXEC_TARGET], protectedPaths=[str(canary)],
                   limits={"maxMemoryBytes": 134217728, "maxCpuPercent": 50, "maxPids": 16})
    return request


def make_workspace(directory, library):
    """A directory any uid can read: the library, the file the loops open, and the file a lease is refused."""
    directory.chmod(0o755)
    shutil.copy(library, directory / "measure-workload.so")
    (directory / "permitted").write_text("x\n")
    (directory / "refused").write_text("x\n")
    for name in ("measure-workload.so", "permitted", "refused"):
        (directory / name).chmod(0o644 if name != "measure-workload.so" else 0o755)
    return directory / "measure-workload.so", directory / "permitted", directory / "refused"


ARMS = {"program": ("unleased_program", "leased_program"), "none": ("unleased_no_program", "leased_no_program")}


class OverheadProof(runner.Proof):
    # The unleased arms drop root for this uid before they run anything.
    unleased_user = 65534

    def __init__(self, args, root):
        super().__init__(args, root)
        # Five blocks are ten pairs, the fewest whose interval reaches the table-wide confidence.
        assert 5 <= args.blocks <= 20 and 9 <= args.rounds <= 80
        source = WORKLOAD_SOURCE.read_text()
        self.ops = operations(source)
        self.names = [name for name, _, _ in self.ops]
        self.hooks = lsm_programs(BPF_SOURCE.read_text())
        assert all(hook in self.hooks for hooks in HOOKS.values() for hook in hooks), "HOOKS names a hook the kernel source does not attach"
        self.programs = list(self.hooks.values())
        self.tree_hash = runner.digest(BPF_SOURCE.read_bytes())
        self.pin_dir = Path("/sys/fs/bpf/ambertheory") / self.tree_hash
        # Its own directory under /tmp, which every lease may work in and every uid can reach; the
        # runner's root is 0700, and the unleased arms do not run as root.
        self.workspace = Path(tempfile.mkdtemp(prefix="ambertheory-overhead-", dir="/tmp"))
        self.library, self.permitted, self.canary = make_workspace(self.workspace, build_library(root))
        self.endpoints = Endpoints()
        self.cpu = args.cpu  # chosen in run() when none was named
        # Under --mock-bpf there is no broker to offer, and the daemon refuses the two together.
        broker = self.command.index("--secret-socket")
        self.commands = {"program": list(self.command),
                         "none": self.command[:broker] + self.command[broker + 2:] + ["--mock-bpf"]}
        self.phase = "program"  # the runner starts the daemon as it stands, which is enforcing
        self.runs, self.phases = [], []
        self.observations = {
            "scope": "CPU time per system call in four arms on one CPU of this guest. Not a throughput figure, "
                     "not a workload benchmark, and not the cost of the jail, the cgroup or the daemon.",
            "verdictMeaning": "PASS: the controls held, so the figures can be read. No figure is a pass mark.",
            "machine": machine(), "bpfSourceSha256": self.tree_hash, "attachedPrograms": self.programs,
            "workloadSourceSha256": runner.digest(WORKLOAD_SOURCE.read_bytes()),
            "workloadLibrarySha256": runner.digest(self.library.read_bytes()),
            "parameters": {"blocks": args.blocks, "roundsPerRun": args.rounds, "batchNs": BATCH_NS,
                           "controlTolerance": CONTROL_TOLERANCE, "steadyRound": STEADY,
                           "leaseLimits": {"maxMemoryBytes": 134217728, "maxCpuPercent": 50, "maxPids": 16}},
            "operations": [{"name": name, "hooks": HOOKS[enum]} for name, enum, _ in self.ops],
            "modelApiRequests": 0}

    def token(self):
        return (self.root / "token").read_bytes().strip()

    def note(self, name, value):
        """A control, recorded without stopping the run. A root run is scarce: when one control does
        not hold, the rest of the measurement is what says why, and conclude() fails the verdict
        once it has all been taken."""
        self.checks[name] = bool(value)

    def conclude(self):
        failed = sorted(name for name, held in self.checks.items() if not held)
        assert not failed, "controls that did not hold: " + ", ".join(failed)

    def enter(self, phase):
        """The daemon in `phase`. Leaving the enforcing daemon unpins its program: stopping it does not."""
        if phase == self.phase:
            return
        self.stop()
        runner.retire_idle_pins(self.tree_hash)
        self.command = self.commands[phase]
        self.start()
        self.phase = phase

    def ambertheory_programs(self):
        programs = json.loads(subprocess.check_output(["bpftool", "-j", "prog", "show"]))
        lsm = [p for p in programs if p.get("type") == "lsm"]
        return ({p["name"]: p for p in lsm if p.get("name", "").startswith("at_")},
                sorted(p.get("name", "?") for p in lsm if not p.get("name", "").startswith("at_")))

    def spec(self, **extra):
        return {"library": str(self.library), "cpu": self.cpu, "rounds": self.args.rounds, "canary": str(self.canary),
                "ops": op_entries(self.ops, self.permitted, self.endpoints, self.iterations),
                "bracket": bracket_entry(self.ops, self.iterations), **extra}

    def lease(self, label, spec, seconds=120):
        base = self.request("overhead-" + label + "-" + os.urandom(4).hex())
        return run_lease(self.port, self.token(), lease_request(base, self.workspace, spec, self.canary, self.endpoints, seconds),
                         seconds + 30)

    def record(self, block, repeat, arm, result, lease=None):
        costs, quality = per_call(result)
        entry = {"block": block, "repeat": repeat, "arm": arm, "perCall": costs, "quality": quality, "cpus": result.get("cpus"),
                 "uid": result["uid"], "cgroup": result["cgroup"], "canary": [result.get("canaryBefore"), result.get("canaryAfter")],
                 # Every batch as it was timed, in CPU nanoseconds per call, with the null batches that
                 # bracket each round's: enough to redo the arithmetic without the probe.
                 "cpuNsPerCall": {name: [round(batch[2] / batch[0], 2) if batch[0] else None for batch in batches]
                                  for name, batches in result["rounds"].items()},
                 "bracketCpuNsPerCall": [[round(batch[2] / batch[0], 2) if batch[0] else None for batch in units]
                                         for units in result.get("brackets") or []]}
        if lease:
            receipt, frame = lease["receipt"], lease["lease"]
            entry["lease"] = {"enforcing": frame["enforcing"], "jailed": frame["jailed"], "limits": frame["limits"],
                              "limitsReadBack": frame["limitsReadBack"], "workloadUid": frame["workloadUid"],
                              "violationsCounted": receipt.get("violationsCounted"), "violationsByHook": receipt.get("violationsByHook"),
                              "violationFrames": lease["violationFrames"]}
        self.runs.append(entry)
        return entry

    def measure_phase(self, block, phase):
        # The run is silent for minutes otherwise, and whoever started it is watching a terminal.
        print(f"block {block + 1} of {self.args.blocks}: {'the kernel program attached' if phase == 'program' else 'no kernel program'}",
              file=sys.stderr, flush=True)
        self.enter(phase)
        ambertheory, others = self.ambertheory_programs()
        state = {"block": block, "phase": phase, "ambertheoryPrograms": sorted(ambertheory), "otherLsmPrograms": others,
                 "pinnedLinks": sorted(p.name for p in self.pin_dir.glob("link_*")) if self.pin_dir.exists() else []}
        self.phases.append(state)
        if phase == "none":
            # The arm is "without the program" only if the kernel holds none: not this build's, not
            # the installed one's, not another distro's on the same WSL kernel.
            self.note(f"block_{block}_no_program_arm_has_no_ambertheory_program", not ambertheory and not state["pinnedLinks"])
        else:
            self.note(f"block_{block}_program_arm_has_every_hook_attached",
                       len(ambertheory) == len(self.programs) and len(state["pinnedLinks"]) == len(self.programs))
        unleased, leased = ARMS[phase]
        for repeat in (0, 1):
            self.record(block, repeat, unleased, run_direct(self.spec(), self.workspace, user=self.unleased_user))
            ran = self.lease(f"{phase}-{block}-{repeat}", self.spec())
            entry = self.record(block, repeat, leased, ran["result"], ran)
            held = entry["lease"]
            if phase == "none":
                # Jailed and clamped like the other arm, and nothing refused: the file a lease is
                # denied opens here, which is what "no hook decides anything" has to mean.
                self.note(f"block_{block}_{repeat}_leased_no_program_is_jailed_and_refuses_nothing",
                           held["jailed"] is True and held["enforcing"] is False and entry["canary"] == [0, 0])
            else:
                # Refused by the hook on the open, twice, and counted there. Anything else the lease
                # was refused is in its record (violationsCounted, violationsByHook) and is a
                # finding of its own: a loop that was refused its calls fails the check on the loops.
                self.note(f"block_{block}_{repeat}_leased_program_is_jailed_and_refuses_the_canary",
                           held["jailed"] is True and held["enforcing"] is True and entry["canary"] == [EPERM, EPERM]
                           and (held["violationsByHook"] or {}).get("2") == 2)

    def refused_opens(self, block):
        """What a refusal costs: the open of a protected file, in a lease of its own so the paired runs stay clean.

        Two thousand at a time with a pause between, so the ring buffer has room for every record
        and the figure is the path that writes one. The kernel's drop counter says whether it was.
        """
        counters = lambda: {int(row["formatted"]["key"]): int(row["formatted"]["value"]) for row in json.loads(
            subprocess.check_output(["bpftool", "-j", "map", "dump", "pinned", str(self.pin_dir / "map_counters")]))}
        opened = next(number for name, _, number in self.ops if name == "open")
        spec = {"library": str(self.library), "cpu": self.cpu, "rounds": 10, "pauseSeconds": 0.25,
                "bracket": bracket_entry(self.ops, self.iterations),
                "ops": [{"name": "open_refused", "op": opened, "iterations": 2000, "path": str(self.canary), "expectErrno": EPERM}]}
        before = counters()
        ran = self.lease(f"refused-{block}", spec)
        after = counters()
        costs, quality = per_call(ran["result"])
        cost, receipt = costs["open_refused"], ran["receipt"]
        expected = 2000 * 10 + 200  # the ten batches and the warm-up before them
        self.observations.setdefault("refusedOpen", []).append({
            "block": block, "cpuNs": cost["cpuNs"], "wallNs": cost["wallNs"], "nullCalls": cost["ratio"], "quality": quality,
            "unexpected": cost["unexpected"], "denials": receipt.get("violationsCounted"), "framesReceived": ran["violationFrames"],
            "ringBufferDrops": after[1] - before[1], "receiptComplete": receipt.get("violationsComplete")})
        self.note(f"block_{block}_every_refused_open_was_refused_and_counted",
                   cost["unexpected"] == 0 and receipt.get("violationsCounted") == expected)

    def program_statistics(self):
        """The kernel's own account of the programs: how often each ran and for how long.

        Taken in a run of its own, because switching the statistics on adds two clock reads to
        every program run. It answers a different question from the arms: not what a call costs,
        but whether the timed calls really went through the programs, and what the programs
        themselves took.
        """
        switch = Path("/proc/sys/kernel/bpf_stats_enabled")
        previous = switch.read_text().strip()
        read = lambda: {program_key(name): (p.get("run_cnt", 0), p.get("run_time_ns", 0)) for name, p in self.ambertheory_programs()[0].items()}
        switch.write_text("1")
        try:
            before = read()
            ran = self.lease("statistics", self.spec())
            after = read()
        finally:
            switch.write_text(previous)
        calls = {name: sum(batch[0] for batch in batches) for name, batches in ran["result"]["rounds"].items()}
        table = {}
        for program in self.programs:
            key = program_key(program)
            runs = after.get(key, (0, 0))[0] - before.get(key, (0, 0))[0]
            spent = after.get(key, (0, 0))[1] - before.get(key, (0, 0))[1]
            table[program] = {"runs": runs, "nsPerRun": round(spent / runs, 2) if runs else None}
        self.observations["programStatistics"] = {
            "note": "bpf_stats_enabled=1 for this one lease; host-wide counts, so they include every other process's calls",
            "workloadCalls": calls, "programs": table}
        # The loops are known to have made at least this many calls through each of these hooks.
        floor = {"file_open": calls["open"], "socket_connect": calls["udp_connect"] + calls["tcp_connect"],
                 "socket_sendmsg": calls["udp_sendto"] + calls["udp_send"] + calls["unix_send"],
                 "socket_bind": calls["bind_any"], "task_kill": calls["kill_self"],
                 "unix_may_send": calls["unix_send"], "bprm_check_security": calls["exec"],
                 "socket_create": calls["socket_udp"] + 2 * calls["socketpair_unix"] + calls["bind_any"] + calls["tcp_connect"]}
        self.note("the_timed_calls_ran_through_the_programs",
                   all(table[self.hooks[hook]]["runs"] >= least for hook, least in floor.items()))

    def run(self):
        try:
            first = Session(self.port, self.token())
            self.note("temporary_daemon_enforcing", first.health["enforcing"] is True)
            first.close()
            probe = None
            if self.cpu is None:
                self.cpu, probe = choose_cpu(self.ops, self.permitted, self.endpoints, self.library, self.workspace, user=self.unleased_user)
            self.iterations, pilot = calibrate(self.ops, self.permitted, self.endpoints, self.library, self.cpu,
                                               self.workspace, user=self.unleased_user)
            self.observations["calibration"] = {"cpu": self.cpu, "cpuProbe": probe, "callsPerBatch": self.iterations,
                                                "pilotCpuNsPerCall": pilot}
            for block in range(self.args.blocks):
                # Alternating which state comes first, so a drift over the run is not read as a cost.
                for phase in (("program", "none") if block % 2 == 0 else ("none", "program")):
                    self.measure_phase(block, phase)
                    if phase == "program":
                        self.refused_opens(block)
            self.enter("program")
            self.program_statistics()
            self.observations["runs"], self.observations["phases"] = self.runs, self.phases
            leased = both_views(self.runs, "leased_program", "leased_no_program", self.names)
            unleased = both_views(self.runs, "unleased_program", "unleased_no_program", self.names)
            self.observations["contrasts"] = {"leased": leased, "unleased": unleased}
            self.note("every_operation_did_its_work_in_every_arm",
                       all(v["unexpected"] == 0 and v["setupErrno"] == 0 and v["rounds"] == self.args.rounds
                           for r in self.runs for v in r["perCall"].values()))
            self.note("every_arm_ran_on_the_one_cpu", all(r["cpus"] == [self.cpu] for r in self.runs))
            self.note("every_run_kept_enough_steady_batches", kept_enough(self.runs))
            self.note("both_leased_arms_held_the_same_clamps",
                       len({json.dumps(r["lease"]["limits"], sort_keys=True) for r in self.runs if "lease" in r}) == 1
                       and all(r["lease"]["limitsReadBack"] for r in self.runs if "lease" in r))
            self.note("unleased_arms_were_refused_nothing", all(r["canary"] == [0, 0] for r in self.runs if "lease" not in r))
            for label, views in (("leased", leased), ("unleased", unleased)):
                self.note(f"hookless_operations_cost_the_same_in_both_{label}_arms", controls_agree(views["normalised"]))
                self.note(f"the_null_call_is_not_shown_dearer_in_either_{label}_arm", null_not_dearer(views["raw"]))
                # The tables are read at the table-wide confidence, which needs the ten pairs.
                self.note(f"the_{label}_table_has_pairs_enough_for_its_confidence", views["normalised"]["familyCoverage"] is not None)
                # A hook cannot make a call cheaper. One that reads so, by more than the hookless
                # calls are allowed to move, is the apparatus and not the kernel.
                self.note(f"no_{label}_operation_is_resolved_as_cheaper_with_the_program",
                           not any(v["resolvedFamily"] and v["deltaNs"] < -CONTROL_TOLERANCE * v["withoutNs"]
                                   for v in views["normalised"]["operations"].values()))
            final = Session(self.port, self.token())
            self.note("all_leases_drained", final.health["activeLeaseCount"] == 0)
            final.close()
            self.conclude()
        finally:
            self.endpoints.close()
            shutil.rmtree(self.workspace, ignore_errors=True)


def configure(parser):
    parser.add_argument("--blocks", type=int, default=5, help="how many times each state is entered")
    parser.add_argument("--rounds", type=int, default=40, help="batches of each operation in one run")
    parser.add_argument("--cpu", type=int, help="the CPU every arm is pinned to; by default the steadiest of those allowed")


# ---- No root from here down: the instrument's own controls. ----

def planted(noise, added, control_shift=0, speed=0.0):
    """Synthetic runs for contrast(): three blocks, the with-arm `added` ns dearer on "open", and
    `control_shift` ns dearer on "stat", which no real hook could make it. `speed` is how far each
    run's CPU may be faster or slower than the last, as a fraction: every operation in a run moves
    with it."""
    jitter = random.Random(7)
    runs = []
    for block in range(3):
        for repeat in (0, 1):
            for arm, extra, shift in (("with", added, control_shift), ("without", 0, 0)):
                pace = 1 + jitter.uniform(-speed, speed)
                noisy = lambda: jitter.uniform(-noise, noise)
                costs = {"null": 100, "stat": 500 + shift + noisy(), "pread": 300 + noisy(), "open": 900 + extra + noisy()}
                runs.append({"block": block, "repeat": repeat, "arm": arm, "quality": {"nullNs": 100 * pace},
                             "perCall": {name: {"cpuNs": cost * pace, "ratio": cost / 100} for name, cost in costs.items()}})
    return both_views(runs, "with", "without", ["null", "stat", "pread", "open"])


class Rehearsal(OverheadProof):
    """The whole procedure against an unprivileged --mock-bpf daemon, so both "states" are the same one.

    Two things come of it. Every line of the root run that needs no kernel program runs here first,
    where a mistake costs nothing. And the design is put through the test it has to survive: with
    nothing differing between the states, it must resolve nothing. The checks that need the kernel
    program are recorded as failed, which is how they are known to be able to.
    """
    unleased_user = None

    def __init__(self, args, root):
        super().__init__(args, root)
        (root / "receipts").mkdir()
        (root / "token").write_text(os.urandom(32).hex())
        (root / "token").chmod(0o600)
        # The installed ceiling: only a root-owned one is trusted, and this process is not root.
        mock = [str(args.daemon), "--mock-bpf", "--listen", f"127.0.0.1:{self.port}", "--auth-token-file", str(root / "token"),
                "--outcome-key-file", str(root / "outcome.key"), "--receipt-root", str(root / "receipts"),
                "--policy-file", "/etc/ambertheory/policy.json", "--missions-root", str(root / "missions")]
        self.command, self.commands = mock, {"program": mock, "none": mock}

    def conclude(self):
        pass  # the checks that need the kernel are down as failed, and rehearse() reads which

    def enter(self, phase):
        if phase != self.phase:
            self.stop()
            self.start()
            self.phase = phase

    def ambertheory_programs(self):
        return {}, []

    def refused_opens(self, block):
        pass  # the kernel's counters are the measurement, and there is no kernel program here

    def program_statistics(self):
        pass


# Checks a rehearsal cannot pass: each needs the kernel program, a real cgroup or the jail.
NEEDS_THE_KERNEL = ("temporary_daemon_enforcing", "program_arm_has_every_hook_attached", "leased_program_is_jailed",
                    "leased_no_program_is_jailed", "both_leased_arms_held_the_same_clamps")


def rehearse(checks, report, daemon, rounds):
    root = Path(tempfile.mkdtemp(prefix="ambertheory-overhead-rehearsal-", dir="/tmp"))
    proof = None
    try:
        proof = Rehearsal(argparse.Namespace(daemon=daemon, blocks=5, rounds=rounds, cpu=None), root)
        try:
            proof.start()
            proof.run()
        except BaseException as error:
            # Recorded, not raised: a rehearsal that stops is a finding, and the daemon's log says why.
            proof.log.flush()
            report["rehearsal"] = {"error": f"{type(error).__name__}: {error}", "checks": proof.checks,
                                   "daemonLog": (root / "daemon.log").read_text(errors="replace")[-1500:]}
            checks["rehearsal_ran_the_whole_procedure"] = False
            return
        observed = json.loads(json.dumps(proof.observations))  # what the evidence file would hold
        failed = sorted(name for name, held in proof.checks.items() if not held)
        unexpected = [name for name in failed if not any(key in name for key in NEEDS_THE_KERNEL)]
        tables = [observed["contrasts"][arms]["normalised"] for arms in ("leased", "unleased")]
        resolved = [name for table in tables for name, v in table["operations"].items() if v["resolvedFamily"]]
        report["rehearsal"] = {
            "note": "both states are the same unprivileged --mock-bpf daemon: every difference here is the apparatus",
            "runs": len(observed["runs"]), "checks": len(proof.checks), "failedAsTheyMust": failed, "unexpectedFailures": unexpected,
            "familyCoverage": [table["familyCoverage"] for table in tables], "resolvedWithNothingDiffering": resolved,
            "firstRunAgainstSecondResolved": [table["sameArmResolvedFamilyCount"] for table in tables],
            "normalised": {arms: {name: {key: v.get(key) for key in ("withoutNs", "deltaNs", "deltaIntervalNs", "resolved", "resolvedFamily")}
                                  for name, v in observed["contrasts"][arms]["normalised"]["operations"].items()}
                           for arms in ("leased", "unleased")}}
        checks["rehearsal_ran_the_whole_procedure"] = len(observed["runs"]) == 40 and all(
            set(table["operations"]) == {name for name in proof.names if name != "null"} for table in tables)
        checks["rehearsal_failed_only_the_checks_that_need_the_kernel"] = not unexpected and all(
            any(key in name for name in failed) for key in NEEDS_THE_KERNEL)
        # Twenty-six intervals at a table-wide 5% each: one false one is rare, two are not chance.
        checks["rehearsal_with_nothing_differing_resolved_nothing"] = len(resolved) <= 1
    finally:
        if proof is not None:
            proof.stop()
            proof.log.close()
        shutil.rmtree(root, ignore_errors=True)


def mock_lease(checks, report, daemon, ops, library_source):
    """One lease through an unprivileged --mock-bpf daemon: the request, the frames and the result path."""
    root = Path(tempfile.mkdtemp(prefix="ambertheory-overhead-mock-", dir="/tmp"))
    workspace = root / "missions" / "ws"
    workspace.mkdir(parents=True)
    (root / "receipts").mkdir()
    process = None
    endpoints = Endpoints()
    try:
        library, permitted, canary = make_workspace(workspace, library_source)
        token = os.urandom(32).hex()
        (root / "token").write_text(token)
        (root / "token").chmod(0o600)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        log = open(root / "daemon.log", "w+b")
        # The installed ceiling: only a root-owned one is trusted, and this process is not root.
        process = subprocess.Popen([str(daemon), "--mock-bpf", "--listen", f"127.0.0.1:{port}", "--auth-token-file", str(root / "token"),
                                    "--outcome-key-file", str(root / "outcome.key"), "--receipt-root", str(root / "receipts"),
                                    "--policy-file", "/etc/ambertheory/policy.json", "--missions-root", str(root / "missions")],
                                   stdout=log, stderr=subprocess.STDOUT)
        for _ in range(100):
            assert process.poll() is None, "the mock daemon did not start: " + (root / "daemon.log").read_text()[-800:]
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
                break
            except OSError:
                time.sleep(0.1)
        iterations = {name: (5 if name == "exec" else 50) for name, _, _ in ops}
        spec = {"library": str(library), "cpu": None, "rounds": 2, "canary": str(canary),
                "ops": op_entries(ops, permitted, endpoints, iterations), "bracket": bracket_entry(ops, iterations)}
        base = {"type": "EXECUTE_TOOL", "protocolVersion": 3, "missionId": "overhead-mock-" + os.urandom(4).hex(),
                "stepId": "overhead-mock-step", "command": "/usr/bin/python3", "environment": {}}
        ran = run_lease(port, token.encode(), lease_request(base, workspace, spec, canary, endpoints, 30), 60)
        result, frame = ran["result"], ran["lease"]
        measured, _ = per_call(result)
        report["mockLease"] = {"lease": {key: frame.get(key) for key in ("enforcing", "jailed", "limitsReadBack", "workloadUid")},
                               "receipt": {key: ran["receipt"].get(key) for key in ("exitCode", "violationsCounted", "violationsReported")},
                               "canary": [result.get("canaryBefore"), result.get("canaryAfter")],
                               "cpuNsPerCall": {name: round(measured[name]["cpuNs"], 1) for name in measured}}
        checks["mock_lease_ran_the_workload_and_said_it_enforces_nothing"] = (
            frame["enforcing"] is False and ran["receipt"]["exitCode"] == 0 and ran["receipt"].get("violationsCounted") is None)
        checks["mock_lease_refused_nothing_and_every_operation_worked"] = (
            [result.get("canaryBefore"), result.get("canaryAfter")] == [0, 0]
            and all(v["unexpected"] == 0 and v["setupErrno"] == 0 and v["rounds"] == 2 for v in measured.values()))
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
        endpoints.close()
        shutil.rmtree(root, ignore_errors=True)


def self_test(argv):
    parser = argparse.ArgumentParser(description="The instrument's controls. No root, no kernel program.")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--blocks", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=30)
    parser.add_argument("--cpu", type=int)
    parser.add_argument("--mock-daemon", type=Path, help="a built ambertheory-agent, to drive one lease under --mock-bpf")
    parser.add_argument("--rehearse", action="store_true",
                        help="with --mock-daemon: the whole root procedure against it, both states the same")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    checks, report = {}, {"selfTest": True, "machine": machine(), "note":
        "No AmberTheory figure is in this file. It shows what the instrument can and cannot resolve."}
    source = WORKLOAD_SOURCE.read_text()
    ops = operations(source)
    names = [name for name, _, _ in ops]
    hooks = lsm_programs(BPF_SOURCE.read_text())
    report["attachedProgramsInSource"] = len(hooks)
    checks["every_hook_in_the_table_is_one_the_kernel_source_attaches"] = bool(hooks) and all(
        hook in hooks for named in HOOKS.values() for hook in named)
    checks["program_names_stay_distinct_in_fifteen_characters"] = len({program_key(p) for p in hooks.values()}) == len(hooks)

    # The statistic, on planted data: a real difference beyond the noise is resolved, the same
    # noise with no difference is not, and a difference the noise could produce is not.
    clear, absent, buried = planted(noise=2, added=40), planted(noise=2, added=0), planted(noise=30, added=10)
    found = lambda views, view: views[view]["operations"]["open"]
    report["planted"] = {"added40Noise2": found(clear, "raw"), "added0Noise2": found(absent, "raw"), "added10Noise30": found(buried, "raw")}
    checks["a_planted_cost_beyond_the_noise_is_resolved"] = found(clear, "raw")["resolved"] and 35 < found(clear, "raw")["deltaNs"] < 45
    checks["no_planted_cost_is_not_resolved"] = not found(absent, "raw")["resolved"]
    checks["a_planted_cost_inside_the_noise_is_not_resolved"] = not found(buried, "raw")["resolved"]
    checks["planted_controls_agree_only_when_they_should"] = (
        controls_agree(clear["normalised"]) and not controls_agree(planted(noise=2, added=40, control_shift=40)["normalised"]))
    # A CPU that changes speed by 15% from run to run buries the same 40 ns in the raw view and
    # leaves it where it was in the normalised one. That is the whole reason for the second view.
    moving = planted(noise=2, added=40, speed=0.15)
    report["planted"]["added40Noise2Speed15"] = {"raw": found(moving, "raw"), "normalised": found(moving, "normalised")}
    checks["a_changing_cpu_speed_hides_the_cost_from_the_raw_view_only"] = (
        not found(moving, "raw")["resolved"] and found(moving, "normalised")["resolved"] and 35 < found(moving, "normalised")["deltaNs"] < 45)
    # Six pairs give [smallest, largest] at 96.9%; ten give [second, ninth] at 97.9%; four give nothing at 95%.
    six, ten = median_interval([5, 1, 6, 2, 4, 3]), median_interval(list(range(1, 11)))
    checks["the_interval_is_the_one_the_binomial_gives"] = (
        six[:2] == (1, 6) and abs(six[2] - 0.96875) < 1e-9 and ten[:2] == (2, 9) and abs(ten[2] - 0.978515625) < 1e-9
        and median_interval([1, 2, 3, 4]) is None)

    root = Path(tempfile.mkdtemp(prefix="ambertheory-overhead-selftest-", dir="/tmp"))
    endpoints = Endpoints()
    try:
        library, permitted, canary = make_workspace(root, build_library(root))
        # The same file through four symbolic links: a path walk made dearer, and nothing else.
        chain = permitted
        for depth in range(1, 5):
            (root / f"link{depth}").symlink_to(chain.name)
            chain = root / f"link{depth}"
        probe = None
        cpu = args.cpu
        if cpu is None:
            cpu, probe = choose_cpu(ops, permitted, endpoints, library, root)
        iterations, pilot = calibrate(ops, permitted, endpoints, library, cpu, root)
        report["calibration"] = {"cpu": cpu, "cpuProbe": probe, "callsPerBatch": iterations, "pilotCpuNsPerCall": pilot}
        # Two known costs, neither a AmberTheory hook. The symbolic links make one operation dearer and
        # leave the rest alone, which is the shape a hook has. Seccomp filters run in the kernel on
        # every call the process makes, the null call included: the one shape the normalised view
        # cannot see, and the raw view must.
        arms = {"plain": {}, "links_4": {"open_path": chain}, "seccomp_1": {"seccomp": {"filters": 1, "padding": 64}},
                "seccomp_8": {"seccomp": {"filters": 8, "padding": 64}}}
        runs = []
        for block in range(args.blocks):
            order = list(arms)
            random.Random(block).shuffle(order)
            for repeat in (0, 1):
                for arm in order:
                    spec = {"library": str(library), "cpu": cpu, "rounds": args.rounds, "canary": str(canary),
                            "ops": op_entries(ops, permitted, endpoints, iterations, arms[arm].get("open_path")),
                            "bracket": bracket_entry(ops, iterations)}
                    if "seccomp" in arms[arm]:
                        spec["seccomp"] = arms[arm]["seccomp"]
                    result = run_direct(spec, root)
                    assert result.get("seccompErrno", 0) == 0, "the filters could not be installed: errno %s" % result.get("seccompErrno")
                    costs, quality = per_call(result)
                    runs.append({"block": block, "repeat": repeat, "arm": arm, "perCall": costs, "quality": quality,
                                 "cpus": result.get("cpus"), "operationCount": result["operationCount"]})
        links = both_views(runs, "links_4", "plain", names)
        one, eight = contrast(runs, "seccomp_1", "plain", names, "cpuNs"), contrast(runs, "seccomp_8", "plain", names, "cpuNs")
        report["contrasts"] = {"fourLinks": links, "oneFilterRaw": one, "eightFiltersRaw": eight}
        report["quality"] = {"roundsPerRun": args.rounds, "leastSteadyBatchesOfAnOperation": [r["quality"]["leastSteady"] for r in runs],
                             "steadyShare": [round(r["quality"]["steadyBatches"] / r["quality"]["batches"], 2) for r in runs],
                             "nullNs": [round(r["quality"]["nullNs"], 1) for r in runs]}
        checks["library_and_table_agree_on_the_operations"] = all(r["operationCount"] == len(ops) for r in runs)
        checks["every_operation_works_outside_a_lease"] = all(
            v["unexpected"] == 0 and v["setupErrno"] == 0 and v["rounds"] == args.rounds for r in runs for v in r["perCall"].values())
        checks["every_run_stayed_on_the_one_cpu"] = all(r["cpus"] == [cpu] for r in runs)
        checks["every_run_kept_enough_steady_batches"] = kept_enough(runs)
        # The instrument's positive controls: costs it must see, in the right direction. If it
        # cannot, no hook figure from it means anything.
        opened = links["normalised"]["operations"]["open"]
        checks["four_links_on_the_open_are_resolved_as_a_cost"] = opened["resolved"] and opened["deltaNs"] > 0
        # And the other half: where only the open was made dearer, the hookless calls did not move.
        checks["four_links_leave_the_hookless_calls_where_they_were"] = controls_agree(links["normalised"]) and null_not_dearer(links["raw"])
        null_one, null_eight = one["operations"]["null"], eight["operations"]["null"]
        checks["eight_filters_on_a_null_call_are_resolved_as_a_cost"] = null_eight["resolved"] and null_eight["deltaNs"] > 0
        checks["eight_filters_cost_more_than_one"] = null_eight["deltaNs"] > null_one["deltaNs"] > 0
        # A cost on every call is exactly what the raw null check exists to catch.
        checks["a_cost_on_every_call_is_caught_by_the_null_check"] = not null_not_dearer(eight)
        if args.mock_daemon:
            mock_lease(checks, report, args.mock_daemon.resolve(strict=True), ops, library)
            if args.rehearse:
                rehearse(checks, report, args.mock_daemon.resolve(strict=True), rounds=40)
    finally:
        endpoints.close()
        shutil.rmtree(root, ignore_errors=True)
    report["checks"] = checks
    report["verdict"] = "PASS" if all(checks.values()) else "FAIL"
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(text)
    print(json.dumps({"verdict": report["verdict"], "passed": sum(checks.values()), "checks": len(checks),
                      "failed": [name for name, held in checks.items() if not held]}))
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    if "--self-test" in sys.argv[1:]:
        raise SystemExit(self_test(sys.argv[1:]))
    raise SystemExit(runner.main(OverheadProof, __file__, configure))
