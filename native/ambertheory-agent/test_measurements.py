#!/usr/bin/env python3
"""What the measurement probes can be held to without root: their arithmetic, the workloads they
send into a lease, and the places where they read the daemon's source or its log.

    python3 -m unittest test_measurements -v        (in this directory, in the guest, as any user)

Nothing here loads a kernel program or contacts a daemon, so nothing here is evidence about either.
It is what keeps a root run from being spent on a mistake that needed no root to find.
"""
import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest

HERE = Path(__file__).resolve().parent


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


stress = load("probe-stress")
runner = stress.runner
faults = load("probe-faults")


def run_program(program, cwd, timeout=60):
    done = subprocess.run([sys.executable, "-I", "-c", program], cwd=cwd, capture_output=True, text=True, timeout=timeout)
    assert done.returncode == 0, done.stderr[-800:]
    return done.stdout.splitlines()


class StageAccount(unittest.TestCase):
    def test_a_lossless_stretch_reads_lossless(self):
        account = stress.stages(counted=200, dropped=0, received=200, lagged=0)
        self.assertTrue(account["losslessTelemetry"])
        self.assertEqual((account["enteredRing"], account["undeliveredAfterRing"], account["undeliveredAtExit"]), (200, 0, 0))

    def test_every_denial_is_in_exactly_one_stage(self):
        # The 2026-10-20 denial flood's own numbers, with a lag figure it did not have.
        account = stress.stages(counted=2_209_892, dropped=1_605_534, received=218_857, lagged=300_000)
        self.assertFalse(account["losslessTelemetry"])
        self.assertEqual(account["ringBufferDrops"] + account["forwarderLag"] + account["undeliveredAtExit"] + account["framesReceived"],
                         account["kernelDenials"])
        self.assertEqual(account["undeliveredAfterRing"], 385_501)
        self.assertAlmostEqual(account["ringDropFraction"], 0.7265, places=4)

    def test_without_a_lag_figure_the_later_stages_are_left_as_one(self):
        account = stress.stages(counted=100, dropped=10, received=40)
        self.assertNotIn("forwarderLag", account)
        self.assertNotIn("undeliveredAtExit", account)
        self.assertEqual(account["undeliveredAfterRing"], 50)

    def test_a_dropped_record_is_not_lossless_even_when_every_frame_arrived(self):
        self.assertFalse(stress.stages(counted=10, dropped=1, received=9, lagged=0)["losslessTelemetry"])


class ForwarderLag(unittest.TestCase):
    def test_the_probe_reads_the_line_the_daemon_writes(self):
        source = (HERE / "src" / "main.rs").read_text()
        self.assertIn(stress.LAG_SOURCE, source, "main.rs no longer logs forwarder lag in these words")
        # Rendered as tracing writes it to a file: a timestamp, a coloured level, the target.
        rendered = stress.LAG_SOURCE.replace("{target_cgid}", "41872").replace("{missed}", "1903")
        line = "2026-11-19T17:24:35.123456Z \x1b[33m WARN\x1b[0m ambertheory_agent: " + rendered + "\n"
        self.assertEqual(stress.lag_by_lease(line), {41872: 1903})

    def test_a_lease_that_lagged_twice_is_summed_and_others_are_kept_apart(self):
        make = lambda cgroup, missed: stress.LAG_SOURCE.replace("{target_cgid}", str(cgroup)).replace("{missed}", str(missed))
        log = "\n".join(["INFO something else", make(7, 10), make(9, 4), "WARN lagged; but not this line", make(7, 5)])
        self.assertEqual(stress.lag_by_lease(log), {7: 15, 9: 4})

    def test_a_quiet_log_is_no_lag(self):
        self.assertEqual(stress.lag_by_lease("INFO Accepted connection from 127.0.0.1:5\n"), {})


class RecordMatching(unittest.TestCase):
    def test_each_refusal_is_matched_to_its_own_record_or_to_none(self):
        stamps = [1_000_000_000 + index * 10_000_000 for index in range(6)]  # one every 10 ms
        records = [stamps[0] + 2_000, stamps[2] + 40_000, stamps[5] + 4_999_999]
        self.assertEqual(stress.delivered(stamps, records), [True, False, True, False, False, True])

    def test_a_record_from_before_the_refusal_or_long_after_it_is_not_its_record(self):
        stamps = [1_000_000_000, 1_010_000_000]
        self.assertEqual(stress.delivered(stamps, [999_999_000, 1_000_000_000 + stress.MATCH_NS + 1]), [False, False])

    def test_a_record_belongs_to_the_last_refusal_begun_before_it(self):
        self.assertEqual(stress.delivered([100, 200], [250]), [False, True])
        self.assertEqual(stress.delivered([100, 200], [150, 160]), [True, False])  # two records of one refusal are one

    def test_the_window_is_shorter_than_the_spacing_the_probe_uses(self):
        self.assertLess(stress.MATCH_NS, 10_000_000)


class LeaseWorkloads(unittest.TestCase):
    """The programs sent into a lease, run here as plain processes. Nothing refuses anything, so
    every open succeeds and lands in `other`; what is checked is that they run, pace themselves and
    report the fields the probe reads."""

    def test_the_quiet_workload_reports_what_the_probe_reads(self):
        with tempfile.TemporaryDirectory() as cwd:
            lines = run_program(stress.QUIET.replace("COUNT", "20").replace("INTERVAL", "0.01"), cwd)
        self.assertEqual(lines[0], "READY")
        sample = json.loads(lines[1])
        self.assertEqual((sample["attempts"], sample["refused"], sample["other"]), (20, 0, 20))
        self.assertEqual([len(sample[key]) for key in ("stamps", "permittedNs", "refusedNs")], [20, 20, 20])
        gaps = [later - earlier for earlier, later in zip(sample["stamps"], sample["stamps"][1:])]
        self.assertTrue(all(gap >= 8_000_000 for gap in gaps), gaps)  # paced, so the matching window holds

    def test_the_paced_workload_keeps_its_rate(self):
        with tempfile.TemporaryDirectory() as cwd:
            lines = run_program(stress.PACED.replace("RATE", "1000").replace("SECONDS", "1"), cwd)
        sample = json.loads(lines[1])
        self.assertEqual((sample["attempts"], sample["denied"], sample["other"]), (1000, 0, 1000))
        self.assertTrue(0.95 <= sample["elapsedSeconds"] <= 1.5, sample["elapsedSeconds"])

    def test_the_storm_reports_its_own_start_and_end(self):
        with tempfile.TemporaryDirectory() as cwd:
            library = Path(cwd) / "built.so"
            subprocess.run(["cc", "-O2", "-shared", "-fPIC", "-pthread", "-Wall", "-Wextra", "-Werror",
                            str(HERE / "stress-workload.c"), "-o", str(library)], check=True, capture_output=True)
            holder = types.SimpleNamespace(library=base64.b64encode(library.read_bytes()).decode())
            lines = run_program(stress.StressProof.program(holder, stress.storm_body(200)), cwd)
        sample = json.loads(next(line for line in lines if line.startswith("{")))
        self.assertGreater(sample["attempts"], 0)
        self.assertEqual(sample["attempts"], sample["allowed"])
        self.assertLess(sample["beganNs"], sample["endedNs"])
        self.assertTrue(150_000_000 <= sample["endedNs"] - sample["beganNs"] <= 2_000_000_000)

    def test_the_stalled_writer_writes_until_it_is_stopped(self):
        with tempfile.TemporaryDirectory() as cwd:
            lines = run_program(faults.WRITER.replace("SECONDS", "0.3"), cwd)
        self.assertEqual(lines[0], "READY")
        self.assertGreater(json.loads(lines[1])["writes"], 0)


class Bookkeeping(unittest.TestCase):
    """The stress probe's record-keeping, with the daemon's answers made up and supplied.

    No lease runs. `collect`, the kernel's two counters and the daemon's log are stand-ins that
    behave as the source says the real ones do, so the code that splits a flood into stages and a
    quiet lease into before, during and after runs here before it first runs as root.
    """
    BASE = 1_000_000_000_000  # the made-up kernel clock at the quiet lease's first refusal
    FLOOD = (BASE + 1_500_000_000, BASE + 3_500_000_000)

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        proof = object.__new__(stress.StressProof)
        proof.root = Path(self.directory.name)
        proof.args = types.SimpleNamespace(workers=4, milliseconds=2000, pause_ms=0)
        proof.checks, proof.observations, proof.sessions, proof.library = {}, {"phases": {}}, [], ""
        proof.log_path = proof.root / "daemon.log"
        proof.log_path.write_text("")
        self.lock, self.counted, self.dropped, self.cgroups = threading.Lock(), 0, 0, iter(range(5000, 6000))
        proof.kernel_counters = lambda: [{"formatted": {"key": 0, "value": self.counted}}, {"formatted": {"key": 1, "value": self.dropped}}]
        proof.verify = lambda label, request, result, ephemeral=True: proof.observations["phases"].__setitem__(label, result)
        proof.collect = self.collect
        self.proof = proof

    def collect(self, request, ready=None, slow=False, keep=None):
        program = request["argv"][2]
        with self.lock:
            cgroup = next(self.cgroups)
        lease = {"cgroupId": cgroup, "workloadUid": 70000 + cgroup, "enforcing": True}
        if ready:
            ready.set()
        if "permitted_ns" in program:  # the quiet workload: beside a flood it loses every second record
            count = int(re.search(r"range\((\d+)\)", program).group(1))
            beside = count != 200
            stamps = [self.BASE + index * 10_000_000 for index in range(count)]
            kept = [stamp + 3_000 for index, stamp in enumerate(stamps)
                    if not (beside and self.FLOOD[0] <= stamp <= self.FLOOD[1] and index % 2)]
            if keep is not None:
                keep.extend(kept)
            with self.lock:
                self.counted += count
            receipt = {"violationsCounted": count, "violationsReported": len(kept), "violationsDropped": 180_000 if beside else 0,
                       "violationsComplete": not beside}
            sample = {"attempts": count, "refused": count, "other": 0, "stamps": stamps,
                      "permittedNs": [2_000] * count, "refusedNs": [3_000] * count}
            return {"lease": lease, "receipt": receipt, "violationFrames": len(kept), "samples": [sample]}
        if "per_tick" in program:  # a paced lease: every record arrives
            rate = int(re.search(r"max\(1, (\d+) // 100\)", program).group(1))
            attempts = 2 * 100 * max(1, rate // 100)
            with self.lock:
                self.counted += attempts
            receipt = {"violationsCounted": attempts, "violationsReported": attempts, "violationsDropped": 0, "violationsComplete": True}
            return {"lease": lease, "receipt": receipt, "violationFrames": attempts,
                    "samples": [{"attempts": attempts, "denied": attempts, "other": 0, "elapsedSeconds": 2.0}]}
        # A storm: 100,000 refusals, 60,000 with no room in the ring, 25,000 skipped by its forwarder,
        # 10,000 delivered, and so 5,000 that had not arrived when its exit stopped waiting.
        self.assertIn("ambertheory_open_storm", program)
        with self.lock:
            self.counted += 100_000
            self.dropped += 60_000
            with open(self.proof.log_path, "a") as log:
                log.write("WARN " + stress.LAG_SOURCE.replace("{target_cgid}", str(cgroup)).replace("{missed}", "25000") + "\n")
        sample = {"attempts": 100_000, "allowed": 0, "denied": 100_000, "escaped": 0, "other": 0, "swaps": 0,
                  "elapsed_ns": 2_000_000_000, "latency_bins": [0] * 64, "beganNs": self.FLOOD[0], "endedNs": self.FLOOD[1]}
        receipt = {"violationsCounted": 100_000, "violationsReported": 10_000, "violationsDropped": 60_000, "violationsComplete": False}
        return {"lease": lease, "receipt": receipt, "violationFrames": 10_000, "samples": [sample]}

    def test_a_paced_lease_is_accounted_lossless(self):
        delivery, _ = self.proof.paced(100)
        self.assertTrue(delivery["losslessTelemetry"])
        self.assertEqual((delivery["kernelDenials"], delivery["framesReceived"], delivery["forwarderLag"], delivery["undeliveredAtExit"]), (200, 200, 0, 0))
        self.assertEqual(delivery["achievedPerSecond"], 100)
        self.assertTrue(all(self.proof.checks.values()), self.proof.checks)
        self.proof.conclude()

    def test_one_flooding_lease_is_split_into_every_stage(self):
        delivery = self.proof.flood("single_flood", workers=1)
        self.assertEqual({key: delivery[key] for key in ("kernelDenials", "ringBufferDrops", "enteredRing", "forwarderLag", "undeliveredAtExit", "framesReceived")},
                         {"kernelDenials": 100_000, "ringBufferDrops": 60_000, "enteredRing": 40_000, "forwarderLag": 25_000,
                          "undeliveredAtExit": 5_000, "framesReceived": 10_000})
        self.assertEqual(delivery["additionalDeliveryLoss"], 30_000)
        self.assertTrue(self.proof.checks["single_flood_stage_account_adds_up"])
        self.proof.conclude()

    def test_several_flooding_leases_keep_the_logged_skips_out_of_the_account(self):
        delivery = self.proof.flood("denial_flood")
        self.assertEqual((delivery["kernelDenials"], delivery["ringBufferDrops"], delivery["framesReceived"]), (400_000, 240_000, 40_000))
        self.assertNotIn("forwarderLag", delivery)
        self.assertEqual(sorted(delivery["forwarderSkipsLogged"].values()), [25_000] * 4)

    def test_lag_logged_for_a_lease_that_is_not_ours_fails_a_control_without_stopping_the_run(self):
        self.proof.log_path.write_text("WARN " + stress.LAG_SOURCE.replace("{target_cgid}", "1").replace("{missed}", "9") + "\n")
        before = self.proof.kernel_counters()
        results = [self.collect({"argv": ["-I", "-c", stress.PACED.replace("RATE", "100").replace("SECONDS", "2")]})]
        self.proof.account("paced_100", before, 0, results, alone=True)
        self.assertFalse(self.proof.checks["paced_100_lag_is_reported_for_these_leases_only"])
        with self.assertRaisesRegex(AssertionError, "paced_100_lag_is_reported_for_these_leases_only"):
            self.proof.conclude()

    def test_a_quiet_lease_is_read_before_during_and_after_the_flood_beside_it(self):
        self.proof.quiet_beside_a_flood()
        alone, beside = self.proof.observations["quiet_alone"], self.proof.observations["quiet_beside"]
        self.assertEqual((alone["refusals"], alone["whole"]["recordsDelivered"]), (200, 200))
        self.assertEqual({part: (beside[part]["refusals"], beside[part]["recordsDelivered"])
                          for part in ("beforeTheFlood", "duringTheFlood", "afterTheFlood")},
                         {"beforeTheFlood": (150, 150), "duringTheFlood": (201, 101), "afterTheFlood": (149, 149)})
        self.assertEqual((beside["ownRecordsLost"], beside["dropCountOnItsReceipt"], beside["floodingLeases"]), (100, 180_000, 3))
        self.assertEqual(beside["hostWide"]["ringBufferDrops"], 180_000)
        self.assertEqual(beside["duringTheFlood"]["refusedOpenMedianNs"], 3_000)
        self.assertNotIn("samples", self.proof.observations["phases"]["quiet_beside"])
        self.assertTrue(all(self.proof.checks.values()), self.proof.checks)
        json.dumps(self.proof.observations)  # what the evidence file would hold


@unittest.skipUnless(os.environ.get("AMBERTHEORY_TEST_DAEMON"), "set AMBERTHEORY_TEST_DAEMON to a built ambertheory-agent to drive leases under --mock-bpf")
class AgainstAMockDaemon(unittest.TestCase):
    """The fault probe's lease driver against a real daemon that enforces nothing: unprivileged,
    --mock-bpf, under the installed ceiling. What a lease's frames look like, and what a caller is
    left holding when the daemon is killed under it."""

    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        (root / "missions" / "ws").mkdir(parents=True)
        (root / "receipts").mkdir()
        token = os.urandom(32).hex()
        (root / "token").write_text(token)
        (root / "token").chmod(0o600)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        self.log = open(root / "daemon.log", "w+b")
        self.addCleanup(self.log.close)
        self.daemon = subprocess.Popen(
            [os.environ["AMBERTHEORY_TEST_DAEMON"], "--mock-bpf", "--listen", f"127.0.0.1:{port}", "--auth-token-file", str(root / "token"),
             "--outcome-key-file", str(root / "outcome.key"), "--receipt-root", str(root / "receipts"),
             "--policy-file", "/etc/ambertheory/policy.json", "--missions-root", str(root / "missions")],
            stdout=self.log, stderr=subprocess.STDOUT)
        self.addCleanup(lambda: (self.daemon.kill(), self.daemon.wait()))
        for _ in range(100):
            self.assertIsNone(self.daemon.poll(), "the mock daemon did not start")
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
                break
            except OSError:
                time.sleep(0.1)
        self.proof = types.SimpleNamespace(port=port, token=lambda: token.encode(), root=root)

    def request(self, label, program, seconds=20):
        request = runner.Proof.request(self.proof, label + "-" + os.urandom(4).hex(), program, seconds)
        # No kernel program and no root: no overlay, and a directory that is already there.
        request.update(workingDirectory=str(self.proof.root / "missions" / "ws"), ephemeralWorkspace=False, overlayFs={"enableCow": False})
        return request

    def test_a_lease_is_recorded_frame_by_frame_with_its_times(self):
        lease = faults.Lease(self.proof, self.request("fault-mock", "print('READY', flush=True)"))
        lease.thread.join(30)
        self.assertIsNone(lease.error)
        self.assertEqual((lease.frames[0]["type"], lease.frames[-1]["type"]), ("LEASE", "EXIT"))
        self.assertTrue(lease.lease_at <= lease.ready_at <= lease.exit_at)
        self.assertEqual(lease.summary()["exit"]["exitCode"], 0)
        self.assertIn("READY", lease.text())

    def test_a_caller_whose_daemon_is_killed_is_left_with_no_exit_frame_and_says_so(self):
        lease = faults.Lease(self.proof, self.request("fault-mock", "import time; print('READY', flush=True); time.sleep(30)"))
        self.assertTrue(lease.started.wait(15))
        self.assertIsNotNone(lease.ready_at)
        self.daemon.kill()
        lease.thread.join(15)
        self.assertFalse(lease.thread.is_alive())
        self.assertIsNone(lease.frame("EXIT"))
        self.assertIsNotNone(lease.error)
        self.assertEqual(lease.summary()["frames"][0], "LEASE")


class DaemonSource(unittest.TestCase):
    """Where the probes take something from the daemon's source rather than repeat it."""

    def test_the_runner_expects_the_links_pinning_rs_pins(self):
        pinned = set(re.findall(r'\("(ambertheory_\w+)", &mut skel\.links\.', (HERE / "src" / "pinning.rs").read_text()))
        self.assertTrue(pinned, "pinning.rs no longer names its links the way this test reads them")
        self.assertEqual(runner.tree_links(), {"link_" + name for name in pinned})

    def test_the_runner_writes_a_ceiling_the_daemon_can_read(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            proof = runner.Proof(types.SimpleNamespace(daemon=Path("/nonexistent/ambertheory-agent")), root)
            proof.log.close()
            written = json.loads(proof.policy.read_text())
            self.assertEqual(proof.command[proof.command.index("--policy-file") + 1], str(proof.policy))
            self.assertEqual(proof.policy.stat().st_mode & 0o022, 0, "a ceiling anyone else can write is refused")
        # The daemon denies unknown fields and requires the ones with no default.
        body = (HERE / "src" / "ceiling.rs").read_text().split("struct PolicyFile {", 1)[1].split("\n}", 1)[0]
        camel = lambda name: re.sub(r"_(\w)", lambda match: match.group(1).upper(), name)
        fields = {camel(name): "#[serde(default)]" not in before
                  for before, name in re.findall(r"((?:\s*(?:///[^\n]*|#\[[^\n]*)\n)*)\s*(\w+): [^\n]+,", body)}
        self.assertIn("allowedExecPrefixes", fields)
        self.assertTrue(set(written) <= set(fields), set(written) - set(fields))
        self.assertTrue({name for name, required in fields.items() if required} <= set(written))
        self.assertEqual(written["schema"], 1)
        self.assertTrue(all(prefix.startswith("/") for prefix in written["allowedExecPrefixes"]))

    def test_the_fault_probe_holds_admission_the_way_the_daemon_calls_its_gate(self):
        source = (HERE / "src" / "main.rs").read_text()
        for argument in ("--cgroup-id", "--cgroup-path", "--mission-id"):
            self.assertIn('.arg("%s")' % argument, source)
        self.assertIn("--mission-id", faults.GATE)
        # The hold must end before the daemon stops waiting for its gate, or the control lease is refused.
        timeout = int(re.search(r"ADMISSION_GATE_TIMEOUT: Duration = Duration::from_secs\((\d+)\)", source).group(1))
        self.assertLess(faults.HOLD_SECONDS, timeout)


if __name__ == "__main__":
    unittest.main()
