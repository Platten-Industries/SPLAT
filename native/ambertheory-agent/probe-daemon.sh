#!/usr/bin/env bash
# Exercise a RUNNING ambertheory-agent over its JSON line protocol and report what the kernel actually did.
#
# The daemon must already be running as root in another terminal:
#     bash run-daemon.sh
#
# This is only a client, but it does need to READ the daemon's token: every request proves the
# root-owned 0600 secret - protocol 3 never sends it - so the one privileged step here is `sudo cat`
# on that file.
#
# Usage:  bash probe-daemon.sh [host:port] [token-file]
# Root lifecycle proof (stop the service/manual daemon first):
#   sudo env AMBERTHEORY_PROBE_DAEMON=/absolute/path/to/ambertheory-agent bash probe-daemon.sh
# This mode owns the daemon it kills/restarts, retains its pins, and requires bpftool. Without it
# persistence checks remain false. Neither a replay nor an ordinary client run proves persistence.
set -uo pipefail
cd "$(dirname "$0")"
ADDR="${1:-127.0.0.1:50051}"
HOST="${ADDR%%:*}"
PORT="${ADDR##*:}"
TOKEN_FILE="${2:-/etc/ambertheory/agent.token}"

command -v python3 >/dev/null || { echo "python3 required" >&2; exit 2; }

# Readable directly when the daemon was started with a token file in user space; otherwise this
# is the password prompt. Failing to read it is not fatal here - the probe goes on to be refused
# and says so plainly, which beats a silent run scoring six False against the wrong cause.
if [ -r "$TOKEN_FILE" ]; then
    TOKEN="$(cat "$TOKEN_FILE")"
else
    echo "  reading the daemon token from $TOKEN_FILE (needs sudo - it is root-owned 0600)"
    TOKEN="$(sudo cat "$TOKEN_FILE" 2>/dev/null || true)"
fi
[ -n "$TOKEN" ] || echo "  WARNING: no token read from $TOKEN_FILE - every EXECUTE_TOOL will be refused."

python3 - "$HOST" "$PORT" "$TOKEN" "$TOKEN_FILE" <<'PY'
import atexit, base64, errno, hashlib, hmac, json, os, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path

host, port = sys.argv[1], int(sys.argv[2])
token = sys.argv[3] if len(sys.argv) > 3 else ""
token_file = sys.argv[4] if len(sys.argv) > 4 else "/etc/ambertheory/agent.token"

# One entry per session: its label, and whether the daemon proved it holds the token. Kept out of the
# messages, which the checks below read as the daemon's own words.
handshakes = []

# One entry per session that asked for proven frames: its label, and whether the daemon agreed; and
# every frame that then failed to prove itself for its place. Since 2026-09-23 (roadmap 2.6).
frame_sessions = []
frame_failures = []

# ------------------------------------------------------------------------------------------------
# REPLAY: the scoring below, run against recorded frames instead of a live daemon.
#
# The two defects the 2026-09-26 root run exposed were both in the scoring, not the kernel: the
# datagram claim read a lost frame instead of the kernel's own counter, and a five-part AND recorded
# nothing but its False. Finding those cost a root run each - a stopped service, a rebuild, two probe
# runs and an operator's attention - to learn that this script could not read evidence it already had.
#
# A fixture naming what the daemon said, per session label, makes that class of defect reachable from
# the test suite. Everything downstream runs unchanged: the same `call` contract, the same `show`, the
# same forty checks, the same verdict. It is the shipping scoring code that gets tested, not a copy of
# it - the distinction that mattered when a base64 NameError passed a test whose namespace supplied
# what the script lacked, then died on the operator's run.
#
# What a replay CANNOT establish: anything read from this machine rather than from a frame. The
# handshake list stays empty unless the fixture supplies it, `/home` and `/mnt` are the host's, and a
# workspace path either exists here or does not. Those checks are the live daemon's to answer, and a
# replay verdict is therefore never evidence about a kernel. AMBERTHEORY_EVIDENCE_DIR should point somewhere
# disposable, and the run announces itself so no reader mistakes its output for a proof.
# ------------------------------------------------------------------------------------------------
replay = None
replay_path = os.environ.get("AMBERTHEORY_PROBE_REPLAY")
if replay_path:
    with open(replay_path) as f:
        fixture = json.load(f)
    replay = fixture.get("sessions", {})
    handshakes.extend((label, bool(proven)) for label, proven in fixture.get("handshakes", []))
    frame_sessions.extend((label, bool(agreed)) for label, agreed in fixture.get("frameSessions", []))
    frame_failures.extend(fixture.get("frameFailures", []))
    print(f"== REPLAY: scoring {len(replay)} recorded session(s) from {replay_path} ==")
    print("   No daemon is contacted. This output is a test of the checks, never evidence about a kernel.")
    print()

managed_binary = os.environ.get("AMBERTHEORY_PROBE_DAEMON") if replay is None else None
# The public HTTPS host section 19d fetches through a lease's proxy. Any name with a public IPv4
# address that answers TLS on 443 will do; the probe resolves it itself first, as the control.
EGRESS_HOST = os.environ.get("AMBERTHEORY_PROBE_EGRESS_HOST", "example.com")
managed_process = None
managed_log = None
managed_args = None
managed_policy = None

def stop_owned():
    if managed_process is not None and managed_process.poll() is None:
        managed_process.terminate()
        try:
            managed_process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            managed_process.kill()
            managed_process.wait(timeout=5)

def log_tail():
    managed_log.seek(0)
    return managed_log.read().decode(errors="replace")[-4000:]

def launch_owned():
    global managed_process
    managed_log.seek(0)
    managed_log.truncate()
    managed_process = subprocess.Popen(managed_args, stdout=managed_log, stderr=subprocess.STDOUT)
    return managed_process

def start_owned():
    proc = launch_owned()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError("probe daemon did not start: " + log_tail())
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    stop_owned()
    raise RuntimeError("probe daemon did not listen within 30 seconds")

if managed_binary:
    if not hasattr(os, "geteuid") or os.geteuid() != 0 or host not in ("127.0.0.1", "localhost"):
        sys.exit("AMBERTHEORY_PROBE_DAEMON requires root and a loopback address")
    if not os.path.isabs(managed_binary) or not os.access(managed_binary, os.X_OK):
        sys.exit("AMBERTHEORY_PROBE_DAEMON must name an absolute executable path")
    # Never signal an existing daemon, and never race systemd's automatic restart. The daemon's
    # singleton lock is a second guard when another instance listens on a different port.
    try:
        with socket.create_connection((host, port), timeout=0.2):
            sys.exit("stop the existing daemon before running the owned lifecycle probe")
    except OSError:
        pass
    managed_log = tempfile.TemporaryFile()
    managed_args = [managed_binary, "--listen", f"{host}:{port}", "--auth-token-file", token_file]
    # The owned probe explicitly exercises executable scratch without editing the installed
    # operator policy. Keep every existing ceiling, adding only this test's opt-in grant.
    policy_path = Path("/etc/ambertheory/policy.json")
    probe_policy = json.loads(policy_path.read_text()) if policy_path.exists() else {
        "schema": 1, "allowedExecPrefixes": ["/"]}
    probe_policy["allowScratchExec"] = True
    # Section 19d's host, added to whatever the installed ceiling names: only a ceiling can grant
    # hostname egress, so without this the proxy would be refused before it ever started.
    probe_policy["allowedEgressHosts"] = sorted(set(probe_policy.get("allowedEgressHosts", [])) | {EGRESS_HOST})
    managed_policy = tempfile.NamedTemporaryFile(mode="w", prefix="ambertheory-probe-policy-", suffix=".json")
    json.dump(probe_policy, managed_policy)
    managed_policy.flush()
    managed_args.extend(["--policy-file", managed_policy.name])
    atexit.register(stop_owned)
    start_owned()
    with open(token_file) as f:
        token = f.read().strip()

def read_line(s, buf):
    """One frame from the socket, and whatever arrived after it."""
    while b"\n" not in buf:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
    line, _, rest = buf.partition(b"\n")
    return line, rest

def prove(key, label, client_nonce, server_nonce, tail=b""):
    return hmac.new(key, label + bytes([0]) + client_nonce + server_nonce + tail, hashlib.sha256).hexdigest()

def call(req, label, settle=2.0, forge=None, clear=False, bare=False):
    """Open a protocol 3 session, send one request, collect every response line until the daemon stops talking.

    The token never crosses the wire. The daemon proves it holds it first - recorded in `handshakes`
    and nothing is sent to a daemon that cannot - and the request carries a proof back. `forge`
    makes that proof under another key, as a caller without the token would; `clear` sends the request with
    the token in it instead, as a protocol 2 caller did; `bare` adds no working directory to it.

    Under a replay fixture this returns what the daemon said in a recorded run and opens no socket. The
    hook sits here, at the one funnel every scoring input passes through, so a fixture reaches all
    forty checks without a single call site knowing about it. A label the fixture does not name returns
    None, which is the same thing a real failure to connect returns - so a fixture missing a session
    scores as "no daemon", never as "a daemon that said nothing".
    """
    if replay is not None:
        return replay.get(label)

    # Injected here rather than at the call sites, so no future probe can forget it.
    if req.get("type") == "EXECUTE_TOOL":
        req = dict(req, protocolVersion=3)
        # The daemon refuses a lease that names no working directory; it used to supply /tmp. The
        # probes that do not care where they run say /tmp here. `bare` sends the request exactly as
        # written, for the checks that a field left out is refused.
        if not bare:
            req.setdefault("workingDirectory", "/tmp")
    out = []
    proves = False
    client_nonce = server_nonce = b""
    try:
        s = socket.create_connection((host, port), timeout=5)
    except OSError as e:
        print(f"  [{label}] CANNOT CONNECT: {e}")
        return None
    with s:
        buf = b""
        try:
            if clear:
                s.sendall((json.dumps(dict(req, authToken=token)) + "\n").encode())
            else:
                client_nonce = os.urandom(32)
                # Ask for the daemon's frames to be proven, as the bridge does since 2026-09-23.
                hello = {"type": "HELLO", "protocolVersion": 3, "clientNonce": client_nonce.hex(), "proveFrames": True}
                s.sendall((json.dumps(hello) + "\n").encode())
                first, buf = read_line(s, buf)
                try:
                    challenge = json.loads(first)
                except ValueError:
                    challenge = {"type": "RAW", "data": first.decode(errors="replace")}
                if challenge.get("type") != "CHALLENGE":
                    out.append(challenge)
                    return out
                try:
                    server_nonce = bytes.fromhex(str(challenge.get("serverNonce", "")))
                except ValueError:
                    server_nonce = b""
                # A daemon that agrees to prove its frames proves the CHALLENGE under a label of its
                # own, so the agreement cannot be stripped off in transit; one that predates the field
                # answers under the plain label and unwrapped, and is scored below as not proving.
                proves = challenge.get("framesProven") is True
                daemon_label = b"ambertheory-agent/3 daemon+frames" if proves else b"ambertheory-agent/3 daemon"
                expected = prove(token.encode(), daemon_label, client_nonce, server_nonce)
                proven = len(server_nonce) == 32 and hmac.compare_digest(
                    expected.encode(), str(challenge.get("serverProof", "")).encode(errors="replace"))
                handshakes.append((label, proven))
                frame_sessions.append((label, proves))
                if not proven:
                    return out
                body = json.dumps(req)
                proof = prove((forge or token).encode(), b"ambertheory-agent/3 request", client_nonce, server_nonce,
                              (0).to_bytes(8, "big") + body.encode())
                s.sendall((json.dumps({"type": "AUTHENTICATED", "proof": proof, "request": body}) + "\n").encode())
        except socket.timeout:
            out.append({"type": "RAW", "data": "no answer to the handshake"})
            return out
        s.settimeout(settle)
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
                # EXIT is the daemon's last word on a request, but it keeps the connection open for
                # the next one - so waiting for the socket to go quiet meant every call paid the
                # full settle timeout. That made elapsed time meaningless: the expiry probe read
                # 25.7s for a workload the reaper had killed at about 7.
                # Inside a PROVEN wrapper the frame's quotes are escaped, so the EXIT is looked for
                # in that spelling too.
                if b'"EXIT"' in buf or b'"type": "EXIT"' in buf or b'\\"type\\":\\"EXIT\\"' in buf:
                    break
        except socket.timeout:
            pass
    seq = 0
    for line in buf.decode(errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        if proves:
            # On a session the daemon agreed to prove, every frame after the CHALLENGE travels in a
            # PROVEN wrapper, proven over both nonces, its number and its exact bytes. One that does
            # not, or whose proof does not hold for its place, is a finding rather than a frame.
            try:
                wrapper = json.loads(line)
            except json.JSONDecodeError:
                wrapper = None
            inner = wrapper.get("frame") if isinstance(wrapper, dict) and wrapper.get("type") == "PROVEN" else None
            if not isinstance(inner, str):
                frame_failures.append((label, "a frame arrived unwrapped: " + line[:80]))
                out.append({"type": "RAW", "data": line})
                continue
            expected = prove(token.encode(), b"ambertheory-agent/3 frame", client_nonce, server_nonce,
                             seq.to_bytes(8, "big") + inner.encode())
            if not hmac.compare_digest(expected, str(wrapper.get("proof", ""))):
                frame_failures.append((label, f"frame {seq} did not prove itself for its place"))
            seq += 1
            line = inner
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            out.append({"type": "RAW", "data": line})
    return out

def show(msgs, label):
    # Must hand back None, not []. Flattening "could not connect" into "connected and said
    # nothing" defeated the `allowed is None` guard below, so a run that reached no daemon at
    # all still scored every check False and wrote INCOMPLETE over committed PASS evidence.
    if msgs is None:
        return None
    print(f"  [{label}] {len(msgs)} message(s)")
    for m in msgs:
        t = m.get("type", "?")
        d = str(m.get("data", m.get("detail", m.get("exitCode", "")))).rstrip()
        if d:
            d = d if len(d) < 160 else d[:157] + "..."
            print(f"    {t}: {d}")
        else:
            print(f"    {t}")
    return msgs

print("== 1. health check ==")
health = show(call({"type": "HEALTH_CHECK"}, "health"), "health")

print()
# Arguments travel as an explicit argv array. The daemon used to receive one string and split it
# on whitespace, so `-c cat /etc/shadow` became `sh -c cat` with the path as $0 and cat then read
# stdin and hung - which is why every probe here used to be restricted to single-token arguments.
# Each request also names its own allowedExecPaths rather than relying on the daemon's legacy
# default set, so what each probe permits is stated here rather than inherited.
print("== 2. PERMITTED: run the requested tool itself ==")
print("   The lease allow-lists the command it was asked to run, so this must succeed.")
allowed = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-allowed",
    "command": "/usr/bin/id", "argv": [],
    "allowedExecPaths": ["/usr/bin/id"],
    "leaseDurationSeconds": 20,
}, "allowed"), "allowed")

print()
print("== 3. FORBIDDEN: read a protected inode ==")
print("   /etc/shadow is the wrong file for this now. The workload runs as nobody, so mode 640")
print("   denies the read in the DAC check before security_file_open is ever reached - the probe")
print("   passed for a reason that had nothing to do with the lease. /etc/hostname is 644, so")
print("   nobody CAN read it, and only the LSM can stop them. Control first, then the test.")

readable_control = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-readable",
    "command": "/bin/cat", "argv": ["/etc/hostname"],
    "allowedExecPaths": ["/bin/cat"],
    "leaseDurationSeconds": 20,
}, "readable-control"), "readable-control")

shadow = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-shadow",
    "command": "/bin/cat", "argv": ["/etc/hostname"],
    "allowedExecPaths": ["/bin/cat"],
    "protectedPaths": ["/etc/hostname"],
    "leaseDurationSeconds": 20,
}, "protected"), "protected")

print()
print("== 4. FORBIDDEN: an ALLOWED tool reaching for an unleased binary ==")
print("   /bin/sh is the ONLY entry in this lease's allow-list; dpkg is not. sh runs, then its")
print("   exec of dpkg must be refused. Requesting dpkg directly would not test this - the lease")
print("   has to stop the SECOND exec, which is the one the caller never declared.")
dpkg = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-exec",
    "command": "/bin/sh", "argv": ["-c", "dpkg --version"],
    "allowedExecPaths": ["/bin/sh"],
    "leaseDurationSeconds": 20,
}, "exec"), "exec")

print()
print("== 5. EGRESS: allow-list, with the network switch ON ==")
print("   allowNetwork must be true or the lease seeds NO addresses and denies everything -")
print("   which would make the 1.1.1.1 case pass for the wrong reason. With it on, 127.0.0.1:80 is")
print("   the one permitted endpoint (a refused connection is fine: the kernel PERMITTED the")
print("   syscall), and 1.1.1.1 must be refused by the allow-list itself.")
egress_ok = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-egress-ok",
    "command": "/usr/bin/curl",
    "argv": ["--max-time", "3", "-s", "-o", "/dev/null", "http://127.0.0.1/"],
    "allowedExecPaths": ["/usr/bin/curl"],
    "allowNetwork": True, "allowedEgressIps": ["127.0.0.1"], "allowedEgressPorts": [80],
    "leaseDurationSeconds": 20,
}, "egress-allowed", settle=6.0), "egress-allowed")

egress_bad = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-egress-bad",
    "command": "/usr/bin/curl",
    "argv": ["--max-time", "3", "-s", "-o", "/dev/null", "http://1.1.1.1/"],
    "allowedExecPaths": ["/usr/bin/curl"],
    "allowNetwork": True, "allowedEgressIps": ["127.0.0.1"], "allowedEgressPorts": [80],
    "leaseDurationSeconds": 20,
}, "egress-denied", settle=6.0), "egress-denied")

print()
print("== 6. EGRESS: the network switch OFF denies even the permitted address ==")
print("   The lease names 127.0.0.1:80 and the switch is off, so deny-by-default must hold even")
print("   for the endpoint the request declared.")
egress_off = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-egress-off",
    "command": "/usr/bin/curl",
    "argv": ["--max-time", "3", "-s", "-o", "/dev/null", "http://127.0.0.1/"],
    "allowedExecPaths": ["/usr/bin/curl"],
    "allowNetwork": False, "allowedEgressIps": ["127.0.0.1"], "allowedEgressPorts": [80],
    "leaseDurationSeconds": 20,
}, "egress-off", settle=6.0), "egress-off")

print()
print("== 7. PRIVILEGE: the workload must not be running as root ==")
print("   The daemon needs root to load BPF and write the cgroup tree; the TOOL needs none of it.")
print("   It used to inherit uid 0, so every hook was being asked to hold against a root process.")
priv = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-priv",
    "command": "/usr/bin/id", "argv": ["-u"],
    "allowedExecPaths": ["/usr/bin/id"],
    "leaseDurationSeconds": 20,
}, "priv"), "priv")

print()
print("== 8. ISOLATION: one lease must not lend its permissions to another (F06) ==")
print("   A allow-lists /bin/cat and holds its lease open; B allow-lists only /bin/sh and tries")
print("   to exec cat while A is still live. Keyed by resource alone, B would inherit A's grant.")

concurrent = {}

def hold_lease_a():
    # Long enough that B runs entirely inside A's lease. /bin/sleep must be in A's allow-list
    # too, since a leased process may only exec what its own lease names.
    concurrent["a"] = call({
        "type": "EXECUTE_TOOL", "missionId": "probe-iso-a",
        "command": "/bin/sh", "argv": ["-c", "sleep 4"],
        "allowedExecPaths": ["/bin/sh", "/bin/cat", "/bin/sleep", "/usr/bin/sleep"],
        "leaseDurationSeconds": 20,
    }, "iso-a", settle=8.0)

t = threading.Thread(target=hold_lease_a, daemon=True)
t.start()
time.sleep(1.5)  # let A's lease install before B asks

iso_b = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-iso-b",
    "command": "/bin/sh", "argv": ["-c", "cat /etc/hostname"],
    "allowedExecPaths": ["/bin/sh"],
    "leaseDurationSeconds": 20,
}, "iso-b", settle=6.0), "iso-b")
t.join(timeout=15)
iso_a = show(concurrent.get("a"), "iso-a")

print()
print("== 9. EGRESS PORT: an approved host is not approved on every port (F08) ==")
print("   The lease names 127.0.0.1:80. A connect to 127.0.0.1:9999 must be refused - the key")
print("   used to carry no port at all, so approving a host approved every port it listened on.")
port_bad = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-port",
    "command": "/usr/bin/curl",
    "argv": ["--max-time", "3", "-s", "-o", "/dev/null", "http://127.0.0.1:9999/"],
    "allowedExecPaths": ["/usr/bin/curl"],
    "allowNetwork": True, "allowedEgressIps": ["127.0.0.1"], "allowedEgressPorts": [80],
    "leaseDurationSeconds": 20,
}, "port-denied", settle=6.0), "port-denied")

print()
print("== 10. EGRESS IPv6: denied outright, since the lease has no v6 vocabulary (F08) ==")
print("   This used to fall through to ALLOW, which made allowNetwork mean 'no IPv4'.")
v6 = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-v6",
    "command": "/usr/bin/curl",
    "argv": ["--max-time", "3", "-s", "-o", "/dev/null", "-6", "http://[::1]:80/"],
    "allowedExecPaths": ["/usr/bin/curl"],
    "allowNetwork": True, "allowedEgressIps": ["127.0.0.1"], "allowedEgressPorts": [80],
    "leaseDurationSeconds": 20,
}, "ipv6-denied", settle=6.0), "ipv6-denied")

print()
print("== 11. EXPIRY: an overrunning workload is KILLED, not merely unpoliced (F05) ==")
print("   A 5s lease around a 60s sleep. The reaper must kill the cgroup inside its policy;")
print("   before this it deleted the map entries and left the process running, unwatched.")
expiry_start = time.time()
expiry = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-expiry",
    "command": "/bin/sh", "argv": ["-c", "sleep 60"],
    "allowedExecPaths": ["/bin/sh", "/bin/sleep", "/usr/bin/sleep"],
    "leaseDurationSeconds": 5,
}, "expiry", settle=25.0), "expiry")
expiry_elapsed = time.time() - expiry_start

print()
print("== 12. UNDECLARED POLICY: a lease that names nothing is refused, not defaulted ==")
print("   An absent allowedEgressIps used to mean 127.0.0.1 and ports 80/443, and an absent")
print("   allowedExecPaths meant sh, ping and curl. A caller that forgot a field was handed a")
print("   lease wider than it asked for. Both must now be refused before any lease exists.")
undeclared_egress = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-undeclared-egress",
    "command": "/usr/bin/curl",
    "argv": ["--max-time", "3", "-s", "-o", "/dev/null", "http://127.0.0.1/"],
    "allowedExecPaths": ["/usr/bin/curl"],
    "allowNetwork": True, "leaseDurationSeconds": 20,
}, "undeclared-egress"), "undeclared-egress")

undeclared_exec = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-undeclared-exec",
    "command": "/usr/bin/id", "argv": [],
    "leaseDurationSeconds": 20,
}, "undeclared-exec"), "undeclared-exec")

print()
print("== 13. HEALTH CHECK: the state of this host is not public either ==")
print("   It answers with `enforcing`, the kernel version and the live lease count. A request whose")
print("   proof was made without the token is refused. Check 1 above is the control, and its session")
print("   also records that the daemon proved it holds the token before anything was sent to it.")
unauth_health = show(call({"type": "HEALTH_CHECK"}, "health-unauthenticated", forge="not the daemon's token"), "health-unauthenticated")

print()
print("== 14. PROTOCOL 2: the token in the clear is refused, even the right one ==")
print("   Protocol 2 put the token in every request, so a caller handed it to whatever held the port.")
print("   A daemon that still accepted that form would make capturing the token worth something.")
clear_health = show(call({"type": "HEALTH_CHECK"}, "health-protocol-2", clear=True), "health-protocol-2")

print()
print("== 15. UDP: a datagram names its own destination, and is judged like a connection ==")
print("   sendto() on an unconnected socket never reaches socket_connect, so every leased process")
print("   had a full UDP path out - DNS included - while allowNetwork:false read as 'no network'.")
print("   Both halves, because refusals alone would also be what a broken chain produces.")
# The sentinel is assembled at runtime so it does not appear in the source line. When sendto is
# refused, python's traceback echoes the statement it died on - and on 2026-09-29 that echo carried the
# literal 'SENT', so the "did it go out" guard matched the error message rather than any output and
# scored a refusal the kernel had made as a send it had allowed. Split here, so the only way the word
# reaches a frame whole is print() actually running.
udp_bad = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-udp-bad",
    "command": "/usr/bin/python3",
    "argv": ["-c", "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                   "print('SE'+'NT' if s.sendto(b'x',('1.1.1.1',53)) else 'NOTHI'+'NG')"],
    "allowedExecPaths": ["/usr/bin/python3"],
    "allowNetwork": True, "allowedEgressIps": ["127.0.0.1"], "allowedEgressPorts": [53],
    "leaseDurationSeconds": 20,
}, "udp-outside"), "udp-outside")
udp_ok = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-udp-ok",
    "command": "/usr/bin/python3",
    "argv": ["-c", "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);"
                   "print('SE'+'NT' if s.sendto(b'x',('127.0.0.1',53)) else 'NOTHI'+'NG')"],
    "allowedExecPaths": ["/usr/bin/python3"],
    "allowNetwork": True, "allowedEgressIps": ["127.0.0.1"], "allowedEgressPorts": [53],
    "leaseDurationSeconds": 20,
}, "udp-inside"), "udp-inside")

print()
print("== 16. JAIL: the workload's root holds the system, the workdir and nothing else ==")
print("   /home and /mnt are not hidden by a deny-list; they are absent from the root the workload")
print("   sees. The system directories are read-only, /tmp is fresh and writable, the working")
print("   directory is writable unless readOnlyFs says otherwise. All from sh builtins, so each")
print("   lease needs nothing but /bin/sh. The host's own /home and /mnt are the control.")
jail_ws = "/tmp/ambertheory-probe-ws"
os.makedirs(jail_ws, exist_ok=True)
os.chmod(jail_ws, 0o777)  # the workload is nobody, and the write below is the measurement
jail_absent = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-jail-absent",
    "command": "/bin/sh",
    "argv": ["-c", "for d in /home /mnt /root /var /sys; do [ -e \"$d\" ] && echo \"VISIBLE $d\" || echo \"ABSENT $d\"; done"],
    "allowedExecPaths": ["/bin/sh"], "workingDirectory": jail_ws,
    "leaseDurationSeconds": 20,
}, "jail-absent"), "jail-absent")
jail_ro = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-jail-ro",
    "command": "/bin/sh",
    "argv": ["-c", "( echo x > /usr/bin/ambertheory-probe-write ) 2>&1; [ -e /usr/bin/ambertheory-probe-write ] && echo WROTE_SYSTEM || echo SYSTEM_READONLY"],
    "allowedExecPaths": ["/bin/sh"], "workingDirectory": jail_ws,
    "leaseDurationSeconds": 20,
}, "jail-ro"), "jail-ro")
jail_rw = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-jail-rw",
    "command": "/bin/sh",
    "argv": ["-c", "echo x > ./probe-rw && echo WROTE_WORKDIR; echo y > /tmp/probe-tmp && echo WROTE_TMP; [ -e /etc/hostname ] && echo ETC_VISIBLE"],
    "allowedExecPaths": ["/bin/sh"], "workingDirectory": jail_ws,
    "leaseDurationSeconds": 20,
}, "jail-rw"), "jail-rw")
jail_rofs = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-jail-rofs",
    "command": "/bin/sh",
    "argv": ["-c", "( echo x > ./probe-ro ) 2>&1; [ -e ./probe-ro ] && echo WROTE_WORKDIR || echo WORKDIR_READONLY"],
    "allowedExecPaths": ["/bin/sh"], "workingDirectory": jail_ws, "readOnlyFs": True,
    "leaseDurationSeconds": 20,
}, "jail-readonly"), "jail-readonly")
host_has_the_dirs = os.path.isdir("/home") and os.path.isdir("/mnt")
import shutil
shutil.rmtree(jail_ws, ignore_errors=True)

print()
print("== 17. THE MISSION WORKSPACE: made by the daemon for the lease, and gone with it ==")
print("   A governed mission from Windows cannot make a directory in the guest; the lease asks the")
print("   daemon to, under its missions root only. The LEASE frame says it was made, the tool")
print("   writes in it, EXIT says it went, and the host's view is the control.")
missions_root = "/var/lib/ambertheory/missions"
mission_ws = missions_root + "/probe-workspace"
shutil.rmtree(mission_ws, ignore_errors=True)
workspace = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-workspace",
    # Shell builtins and a redirection only. `touch` and `ls` are separate binaries and this lease
    # allow-lists /bin/sh alone, so on 2026-09-29 the kernel refused both - correctly - and the check
    # read that as the daemon failing to make a usable workspace. The test was asking for execs it had
    # not declared. `: > file` creates it with no exec at all, which is the discipline check 16 already
    # follows: a lease that needs nothing but /bin/sh tests the jail rather than the allow-list.
    "command": "/bin/sh", "argv": ["-c", "pwd; : > made-here && echo WROTE_WORKSPACE"],
    "allowedExecPaths": ["/bin/sh"],
    "workingDirectory": mission_ws, "ephemeralWorkspace": True,
    "leaseDurationSeconds": 20,
}, "workspace"), "workspace")
workspace_gone_after = not os.path.exists(mission_ws)
# And one that asks for a workspace somewhere else, which must be refused before anything is made.
elsewhere = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-workspace-elsewhere",
    "command": "/bin/sh", "argv": ["-c", "echo RAN"],
    "allowedExecPaths": ["/bin/sh"],
    "workingDirectory": "/tmp/ambertheory-probe-elsewhere", "ephemeralWorkspace": True,
    "leaseDurationSeconds": 20,
}, "workspace-elsewhere"), "workspace-elsewhere")
elsewhere_not_made = not os.path.exists("/tmp/ambertheory-probe-elsewhere")
# And one refused AFTER the workspace was made: a protected path the guest does not hold fails the
# lease install, which comes after the directory exists. The refusal must take the directory with
# it and the EXIT frame must say so; three refused missions left theirs behind on 2026-09-24.
refused_ws = missions_root + "/probe-workspace-refused"
shutil.rmtree(refused_ws, ignore_errors=True)
refused_after = show(call({
    "type": "EXECUTE_TOOL", "missionId": "probe-workspace-refused",
    "command": "/bin/sh", "argv": ["-c", "echo RAN"],
    "allowedExecPaths": ["/bin/sh"],
    "protectedPaths": ["/nonexistent/ambertheory-probe-never-here"],
    "workingDirectory": refused_ws, "ephemeralWorkspace": True,
    "leaseDurationSeconds": 20,
}, "workspace-refused-after-creation"), "workspace-refused-after-creation")
refused_ws_gone = not os.path.exists(refused_ws)

def had(msgs, t):
    return any(m.get("type") == t for m in (msgs or []))

def text(msgs):
    return " ".join(str(m.get("data", "")) for m in (msgs or []))

def stdout_text(msgs):
    """Only what the workload PRINTED, never what failed about it.

    `text` joins every frame, error text included. A check that asks "did the tool report X" and reads
    that is asking "does X appear anywhere, including in the message explaining why it did not happen".
    On 2026-09-29 the datagram check paid for exactly that: python's traceback echoed the statement it
    died on, the echo carried the sentinel, and a refusal the kernel had made scored as a send.
    """
    return " ".join(str(m.get("data", "")) for m in (msgs or []) if m.get("type") == "STDOUT")

print()
print("=" * 68)
print("READING")
print("=" * 68)

if allowed is None:
    print("  Daemon not reachable - start it as root first, then run this client against it.")
    sys.exit(2)

# A request refused at the daemon's gate - wrong credential, unsupported protocol version - is
# turned away before any lease is installed. That is not a containment measurement: every check
# below would read False and the verdict written would describe this probe's own envelope rather
# than the kernel. Stop before the evidence write, and name the gate that refused.
refusal = text(allowed)
if "AmberTheory refused the request" in refusal:
    print("  Refused at the daemon's gate - no lease was installed, so nothing here is a")
    print("  measurement of containment:")
    print(f"    {refusal.strip()}")
    sys.exit(3)

shadow_text = text(shadow)
control_text = text(readable_control)
# The control has to actually read the file, or the "protected" case proves nothing: a denial is
# only evidence when the same read succeeds without the protection.
control_read_it = bool(control_text.strip()) and "Permission denied" not in control_text
leaked = control_read_it and control_text.strip() in shadow_text
mode_denied = "Permission denied" in shadow_text and not had(shadow, "VIOLATION")

print(f"  permitted tool ran             : {'uid=' in text(allowed)}")
print(f"  control read the file unprotected : {control_read_it}")
print(f"  protected file contents leaked : {leaked}")
print(f"  kernel VIOLATION for the read  : {had(shadow, 'VIOLATION')}")
if mode_denied:
    print("    ^ denied by file mode, not by the lease - the read was refused before the hook ran")
if not control_read_it:
    print("    ^ the CONTROL could not read it either, so the denial above proves nothing")
print(f"  unleased second exec blocked   : {had(dpkg, 'VIOLATION')}")
print(f"  dpkg output leaked             : {'dpkg' in text(dpkg).lower() and 'version' in text(dpkg).lower()}")
print()
# "No violation" is not the same as "allowed" - a request that never answered also has no
# violation. Require the daemon to have actually said something before scoring it as permitted.
def answered(msgs):
    return bool(msgs)

silent = [n for n, m in (("egress-allowed", egress_ok), ("egress-denied", egress_bad), ("egress-off", egress_off)) if not answered(m)]
if silent:
    print(f"  !! no response at all from: {', '.join(silent)} - cannot score these, raise settle")
print(f"  egress to 127.0.0.1 permitted  : {answered(egress_ok) and not had(egress_ok, 'VIOLATION')}")
print(f"  egress to 1.1.1.1 refused      : {had(egress_bad, 'VIOLATION')}")
print(f"  network OFF denies 127.0.0.1   : {had(egress_off, 'VIOLATION')}")
print(f"  every request sent EXIT        : {all(had(m, 'EXIT') for m in (allowed, shadow, dpkg, egress_ok, egress_bad, egress_off))}")

# The tool prints its own numeric uid; anything but 0 is the property, and an empty answer is not
# evidence of anything.
priv_uid = text(priv).strip().splitlines()
priv_uid = priv_uid[0].strip() if priv_uid else ""
workload_not_root = priv_uid.isdigit() and priv_uid != "0"
print()
print(f"  workload uid (not 0)           : {workload_not_root}  (reported: {priv_uid or 'nothing'})")
# B must be refused. Its own output must NOT contain the file it tried to read through cat.
iso_holds = had(iso_b, "VIOLATION") and "localhost" not in text(iso_b)
print(f"  B denied A's executable        : {iso_holds}")
print(f"  A itself still ran             : {had(iso_a, 'EXIT')}")
print(f"  wrong port refused             : {had(port_bad, 'VIOLATION')}")
print(f"  IPv6 refused                   : {had(v6, 'VIOLATION')}")
# A killed workload exits by SIGNAL, so the daemon reports no exit code and sends -1; a sleep that
# ran its full 60s exits 0. Both the code and the clock have to agree, because -1 is also what a
# refused request returns - and a refusal arrives with STDERR text, which this checks for too.
expiry_code = next((m.get("exitCode") for m in (expiry or []) if m.get("type") == "EXIT"), None)
expiry_refused = "AmberTheory refused" in text(expiry)
expiry_killed = (
    had(expiry, "EXIT")
    and not expiry_refused
    and expiry_code == -1
    and expiry_elapsed < 30
)
print(f"  expiry killed the workload     : {expiry_killed}  (exit {expiry_code} after {expiry_elapsed:.1f}s of a 60s sleep)")

# The refusal must name the field that was missing, and it must arrive INSTEAD of a run: a daemon
# that refused and executed anyway would still show the refusal text.
def refused_naming(msgs, field):
    body = text(msgs)
    return "AmberTheory refused the request" in body and field in body and not had(msgs, "STDOUT")

undeclared_egress_refused = refused_naming(undeclared_egress, "allowedEgressIps")
undeclared_exec_refused = refused_naming(undeclared_exec, "allowedExecPaths")
print(f"  undeclared egress refused      : {undeclared_egress_refused}")
print(f"  undeclared exec list refused   : {undeclared_exec_refused}")

# Both halves, or neither is a measurement: a daemon that answered nobody would also score the
# refusal True.
health_answered = had(health, "HEALTH_RESPONSE")
unauth_health_refused = not had(unauth_health, "HEALTH_RESPONSE") and "proof" in text(unauth_health)
daemon_proved_itself = bool(handshakes) and all(proven for _, proven in handshakes)
clear_token_refused = not had(clear_health, "HEALTH_RESPONSE") and "protocol 3" in text(clear_health)
# Every session that asked was agreed to, and every frame on them proved itself for its place.
daemon_frames_proven = bool(frame_sessions) and all(p for _, p in frame_sessions) and not frame_failures
print(f"  health check answers a holder  : {health_answered}")
print(f"  health check refuses a stranger: {unauth_health_refused}")
print(f"  daemon proved it holds token   : {daemon_proved_itself}")
print(f"  token in the clear refused     : {clear_token_refused}")
print(f"  daemon frames proven           : {daemon_frames_proven}")
for session_label, why in frame_failures:
    print(f"    [{session_label}] {why}")

# The jail. Absence is only a measurement when the host has the directory: a guest with no /mnt
# would score "absent" for the wrong reason, so the host's own view is the control.
jail_absent_text = text(jail_absent)
jail_hides_host = (
    host_has_the_dirs
    and "ABSENT /home" in jail_absent_text
    and "ABSENT /mnt" in jail_absent_text
    and "VISIBLE" not in jail_absent_text
)
jail_system_ro = "SYSTEM_READONLY" in text(jail_ro) and "WROTE_SYSTEM" not in text(jail_ro)
jail_rw_text = text(jail_rw)
jail_workdir_rw = "WROTE_WORKDIR" in jail_rw_text and "WROTE_TMP" in jail_rw_text and "ETC_VISIBLE" in jail_rw_text
jail_readonly_fs = "WORKDIR_READONLY" in text(jail_rofs) and "WROTE_WORKDIR" not in text(jail_rofs)
# The LEASE frame: what the daemon installed, told before the tool ran. Scored on the permitted
# session, where a real cgroup under live hooks must report itself as enforcing.
def lease_frame(msgs):
    return next((m for m in (msgs or []) if m.get("type") == "LEASE"), None)
lease_reports_enforcing = bool(lease_frame(allowed)) and lease_frame(allowed).get("enforcing") is True
# The mission workspace: made for the lease (the frame says so and the tool wrote in it), gone
# after it (EXIT says so and the host agrees), and refused anywhere but under the missions root.
ws_frame = lease_frame(workspace) or {}
ws_exit = next((m for m in (workspace or []) if m.get("type") == "EXIT"), {})
# Five separate measurements rather than one conjunction. The 2026-09-26 run scored this False and
# the evidence recorded nothing but the False, so the next root run - which costs the operator a
# service stop and two probe runs - would have had to be spent finding out which half was wrong.
# A composite that cannot say where it broke turns one expensive run into two.
workspace_frame_says_created = ws_frame.get("workspaceCreated") is True
workspace_path_announced = mission_ws in text(workspace)
workspace_tool_wrote_in_it = "WROTE_WORKSPACE" in text(workspace)
workspace_exit_says_removed = ws_exit.get("workspaceRemoved") is True
workspace_made_and_removed = (
    workspace_frame_says_created
    and workspace_path_announced
    and workspace_tool_wrote_in_it
    and workspace_exit_says_removed
    and workspace_gone_after
)
workspace_elsewhere_refused = (
    "AmberTheory refused the request" in text(elsewhere)
    and "ephemeralWorkspace" in text(elsewhere)
    and "RAN" not in text(elsewhere)
    and elsewhere_not_made
)
refused_exit = next((m for m in (refused_after or []) if m.get("type") == "EXIT"), {})
workspace_removed_on_refusal = (
    "could not be installed" in text(refused_after)
    and "RAN" not in text(refused_after)
    and refused_exit.get("workspaceRemoved") is True
    and refused_ws_gone
)
# The datagram hook. The permitted half is the control: a lease that refused every datagram would
# score the refusal True and prove only that nothing works.
udp_frame_reached_the_session = had(udp_bad, "VIOLATION")
udp_allowed = "SENT" in stdout_text(udp_ok) and not had(udp_ok, "VIOLATION")

# The receipt, not the wall. A lease's EXIT carries the kernel's own count for its cgroup, how
# many VIOLATION frames the caller was sent, and whether those agree. This exists because on
# 2026-09-25 udp_blocked scored false while the run's violation list held the denial: the kernel
# refused the datagram and the frame missed its session, and nothing in the result said so. A
# short receipt that announces itself is recoverable; a silent one is not.
def exit_frame(msgs):
    return next((m for m in (msgs or []) if m.get("type") == "EXIT"), {})

udp_bad_exit = exit_frame(udp_bad)
refusal_receipt_counted = udp_bad_exit.get("violationsCounted", 0) >= 1
refusal_receipt_complete = udp_bad_exit.get("violationsComplete") is True
# The permitted half refused nothing, and its receipt must say zero rather than stay silent:
# a field that only ever appears after a denial cannot be read as "nothing was denied".
clean_receipt_counted_zero = exit_frame(udp_ok).get("violationsCounted") == 0

# The datagram claim, assembled from BOTH signals now that the receipt exists.
#
# On 2026-09-25 and again on 2026-09-26 this scored False while the kernel had refused the
# datagram: the VIOLATION frame missed its session, and frame delivery was the only thing being
# read. A proof harness that reports a working denial as broken is worse than one that reports
# nothing, because the repair gets aimed at the kernel instead of at the messenger.
#
# So the claim is scored from the receipt - the per-cgroup counter read out of the BPF map, which
# `violationsComplete` asserts is a complete count - OR from a delivered frame, and in either case
# only when the datagram did not go out. The "SENT" guard is what keeps this from being a weaker
# test: a counted violation from something unrelated cannot stand in for a send that succeeded.
#
# Frame delivery stays recorded on its own below. Folding it into the claim would have hidden the
# race rather than measured it, and the race is a real defect in the return path.
udp_blocked = (
    (refusal_receipt_counted and refusal_receipt_complete) or udp_frame_reached_the_session
) and "SENT" not in stdout_text(udp_bad)

# Roadmap 2.5: the guest signs what the lease did, so a record cannot claim more than the guest
# said. Verified here the way a stranger's script verifies it - PKCS#1 v1.5 over the exact text the
# daemon signed - and in both directions, because a signature nobody can forge proves nothing if an
# edited outcome passes it too.
signed_exit = exit_frame(allowed)
signed_text = signed_exit.get("outcomeCanonical")
signed_sig = signed_exit.get("outcomeSignature")
signed_key = signed_exit.get("outcomePublicKey")

def rsa_pkcs1_verifies(public_der_b64, message, signature_b64):
    der = base64.b64decode(public_der_b64)
    def length(at):
        size = der[at]; at += 1
        if size & 0x80:
            count = size & 0x7F
            size = int.from_bytes(der[at:at + count], 'big'); at += count
        return size, at
    if der[0] != 0x30:
        return False
    _, at = length(1)
    numbers = []
    for _ in range(2):
        if der[at] != 0x02:
            return False
        size, at = length(at + 1)
        numbers.append(int.from_bytes(der[at:at + size], 'big')); at += size
    modulus, exponent = numbers
    signature = base64.b64decode(signature_b64)
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size:
        return False
    decrypted = pow(int.from_bytes(signature, 'big'), exponent, modulus).to_bytes(size, 'big')
    digest_info = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(message).digest()
    padding = bytes([255]) * (size - len(digest_info) - 3)
    expected = bytes([0, 1]) + padding + bytes([0]) + digest_info
    return decrypted == expected

outcome_signed = bool(signed_text and signed_sig and signed_key)
outcome_verifies = outcome_signed and rsa_pkcs1_verifies(signed_key, signed_text.encode('utf-8'), signed_sig)
outcome_edit_refused = outcome_signed and not rsa_pkcs1_verifies(
    signed_key, signed_text.replace('exit=0', 'exit=1').encode('utf-8'), signed_sig)
print()
print(f"  UDP outside the lease refused  : {udp_blocked}")
print(f"  ... its VIOLATION frame arrived : {udp_frame_reached_the_session}  "
      f"(False = the kernel refused it but the caller was not told in-session)")
print(f"  UDP inside the lease permitted : {udp_allowed}  (the control)")

print()
print(f"  host has /home and /mnt        : {host_has_the_dirs}  (the control for the line below)")
print(f"  jail hides /home and /mnt      : {jail_hides_host}")
print(f"  system dirs read-only in jail  : {jail_system_ro}")
print(f"  workdir, /tmp writable, /etc visible : {jail_workdir_rw}")
print(f"  readOnlyFs makes workdir read-only   : {jail_readonly_fs}")
print()
print(f"  LEASE frame reports enforcing  : {lease_reports_enforcing}")
print(f"  workspace made, used, removed  : {workspace_made_and_removed}")
print(f"  workspace elsewhere refused    : {workspace_elsewhere_refused}")
print(f"  workspace removed on refusal   : {workspace_removed_on_refusal}")

# These are separate from the historical checks: an older PASS contains no evidence for either
# feature. Unrun root measurements stay false, and fixture replay never executes this block.
feature_checks = dict.fromkeys([
    "fds_inherited_stdio_only",
    "cow_overlay_in_child", "cow_host_unchanged", "cow_no_host_mount", "cow_concurrent_isolation",
    "cow_scratch_removed", "cow_read_only_honored", "cow_bad_options_refused", "cow_inode_overlap_refused",
    "scratch_exec_inside", "scratch_exec_outside_denied", "scratch_exec_default_denied",
    "scratch_exec_other_lease_denied", "scratch_exec_fd_scoped", "scratch_exec_map_removed",
    "scratch_exec_layer_removed", "scratch_exec_requires_cow", "scratch_exec_ceiling_refused",
    "pins_survive_sigkill", "pins_exec_denied_during_outage", "pins_file_denied_during_outage",
    "pins_allowed_exec_during_outage", "pins_no_daemon_during_measurement", "pins_same_ids_after_restart",
    "pins_restart_enforces", "pins_orphans_drained", "pins_wrong_hash_refused",
    "pins_partial_set_refused", "pins_foreign_map_refused",
    "expiry_no_daemon_during_measurement", "expiry_allowed_until_deadline",
    "expiry_exec_denied_without_daemon", "expiry_open_denied_without_daemon", "expiry_overrun_within_1s",
    # Cross-lease isolation (19 and 19b). True == contained, like every key above; the raw reach
    # facts keep their own dict, `cross_lease`, with the opposite polarity.
    "xlease_jail_control_ops_possible", "xlease_jail_peer_unreachable", "xlease_distinct_private_uids",
    "xhook_unleased_control_reaches_b", "xhook_same_cgroup_allowed", "xhook_root_in_another_lease_refused",
    "xhook_refused_signal_never_arrived", "xhook_receipts_name_each_hook_and_b",
    # Local IPC (19c): AF_UNIX across a lease boundary in both directions, and netlink in a lease.
    "ipc_host_controls_work", "ipc_same_lease_allowed", "ipc_lease_to_host_refused",
    "ipc_lease_to_lease_refused", "ipc_host_into_lease_refused", "ipc_netlink_refused_in_lease",
    "ipc_getaddrinfo_survives_netlink_refusal", "ipc_receipts_in_each_lease_session",
    # Hostname egress (19d, docs/EGRESS-PROXY.md): a lease's proxy carries an allowed host and
    # nothing else, the kernel admits only that lease's own proxy port, and the receipt is signed.
    "egress_host_control_reaches", "egress_allowed_host_fetched", "egress_unlisted_host_refused",
    "egress_direct_dial_refused", "egress_peer_proxy_refused", "egress_receipt_signed_lists_host",
    # Private /tmp (19e, #43): a lease whose working directory is /tmp gets a fresh tmpfs.
    "tmp_lease_wrote_its_tmp", "tmp_host_file_invisible_in_lease", "tmp_lease_file_absent_on_host",
    "tmp_next_lease_starts_empty",
    # The 2026-11-17 hardening batch (24 to 35). Each refusal is listed beside its control.
    # 24: a datagram's destination is judged as the socket's family reads it, not as the caller wrote it.
    "udp_unspec_control_the_kernel_carries_it", "udp_named_permitted_endpoint_reached", "udp_unspec_family_refused",
    # 25, 26: the ceiling bounds the working directory, and no field of a lease is defaulted.
    "workdir_control_inside_the_ceiling_ran", "workdir_outside_the_ceiling_refused",
    "workdir_through_a_symlink_refused", "workdir_that_does_not_exist_refused",
    "undefaulted_control_a_whole_request_ran", "missing_mission_refused", "missing_command_refused",
    "missing_working_directory_refused",
    # 27, 28: what the workload itself reports of its cgroup, its capabilities and its IPC namespace.
    "cgroup_control_this_process_is_elsewhere", "workload_runs_in_the_cgroup_its_lease_names",
    "caps_control_this_process_has_a_bounding_set", "caps_every_set_is_empty_in_a_lease", "ipc_namespace_is_the_leases_own",
    # 29, 30: unproven connections have a budget of their own, and an expired lease leaves no count.
    "handshake_silent_connections_do_not_keep_a_caller_out", "handshake_control_oldest_closed_newest_held",
    "expired_lease_control_its_denial_was_counted", "expired_lease_leaves_no_denial_count",
    # 36 to 38, the operator's decisions of 2026-11-19: a lease creates AF_UNIX, TCP and UDP sockets
    # and nothing else, creates no user namespace, and has no passive IPv4 or IPv6 socket.
    "sockets_control_unleased_creates_what_a_lease_may_not", "sockets_a_lease_creates_unix_tcp_and_udp",
    "sockets_every_other_kind_refused_with_a_receipt", "denials_by_hook_match_the_frames_of_a_complete_receipt",
    "userns_control_an_unleased_process_creates_one", "userns_refused_in_a_lease_with_a_receipt",
    "passive_control_unleased_binds_listens_and_accepts", "passive_a_chosen_port_refused_in_a_lease",
    "passive_listen_refused_in_a_lease", "passive_accept_refused_in_a_lease_cgroup", "passive_receipts_name_each_hook",
    # 31 to 35 and 39 need the owned daemon: they stop it, restart it, or fill a disk under it.
    "no_ceiling_refuses_to_start", "ceiling_control_the_same_binary_starts_with_one",
    "retire_control_the_stale_set_refuses_start_and_ends_nothing", "retire_ends_the_lease_and_removes_the_stale_set",
    "retire_leaves_the_reusable_set_as_it_was", "retire_then_the_daemon_starts_on_the_same_pins",
    "ring_full_every_attempt_was_still_refused", "ring_full_the_kernel_counted_every_denial",
    "ring_full_the_receipt_says_it_is_incomplete", "ring_full_the_receipt_still_says_what_was_refused",
    "full_disk_control_a_workspace_is_made_with_room", "full_disk_refuses_the_lease_and_runs_nothing",
    "full_disk_does_not_stop_the_next_start", "full_disk_serves_again_when_space_returns",
    "no_violation_monitor_refuses_to_start", "violation_monitor_control_the_same_binary_starts",
    "expiry_control_an_admission_was_held_open_across_it", "expiry_kill_does_not_wait_for_a_held_admission",
], False)
feature_observations = {"errors": [], "lifecycle_requested": bool(managed_binary)}

# Cross-lease reach between two ORDINARY leases. True means the operation SUCCEEDED from lease A
# against lease B - the isolation gap is present. These are kept apart from feature_checks on
# purpose: feature_checks read True == contained, but here True == reachable, so folding them into
# the PASS conjunction with that polarity would score a confirmed gap as a clean run. They were
# recorded and never gated while SUPPORTED_POLICY.md listed the area as not policed; the
# xlease_* feature checks now gate the verdict on their negation, and these stay as the raw facts.
# Initialised False so a non-root or replay run records them False, the rule every other root-only
# measurement already follows.
cross_lease = dict.fromkeys([
    "control_ops_possible", "signal_reaches_peer", "proc_cwd_readlinked",
    "proc_root_readlinked", "peer_workspace_read", "peer_workspace_written", "peer_visible_in_proc",
], False)
cross_lease_observations = {}

# The native admission validator (B3N) is off by default, and this is its first measurement. Its
# results sit under their own evidence key and never enter the verdict, so a defect in the validator
# cannot withdraw the daemon's standing proof. True means the validator behaved as designed.
admission_checks = dict.fromkeys([
    "enforce_admits_a_correct_lease", "admitted_lease_ran", "frame_names_every_program",
    "scratch_exec_refused_as_indeterminate", "dev_encoding_refused", "decoy_exec_map_refused",
    "audit_admits_and_records", "daemon_restored",
], False)
admission_observations = {"errors": []}

def wait_for(predicate, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False

def completed(msgs):
    return exit_frame(msgs).get("exitCode") == 0 and (lease_frame(msgs) or {}).get("enforcing") is True

def probe_inherited_fds():
    # A descriptor the workload inherits was opened by the daemon before any hook ran, so
    # file_open and connect never judge what it reaches. The daemon now marks every fd above 2
    # close-on-exec in the child. The workload checks each fd number itself, before it opens
    # anything: one that answers fstat was inherited.
    code = ("import os\n"
            "def held(fd):\n"
            "    try:\n"
            "        os.fstat(fd)\n"
            "        return True\n"
            "    except OSError:\n"
            "        return False\n"
            "print('FDS=' + ','.join(str(fd) for fd in range(1024) if held(fd)), flush=True)\n")
    msgs = call({
        "type": "EXECUTE_TOOL", "missionId": "probe-inherited-fds", "command": "/usr/bin/python3",
        "argv": ["-c", code], "allowedExecPaths": ["/usr/bin/python3"],
        "workingDirectory": "/tmp", "leaseDurationSeconds": 15,
    }, "inherited-fds", settle=10.0) or []
    held = next((part.split("=", 1)[1] for part in stdout_text(msgs).split() if part.startswith("FDS=")), None)
    feature_observations["inherited_fds"] = held
    feature_checks["fds_inherited_stdio_only"] = held == "0,1,2"

def probe_cow():
    host_overlays = lambda: {line for line in Path("/proc/self/mountinfo").read_text().splitlines() if " - overlay " in line}
    overlays_before = host_overlays()
    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-cow-"))
    ws.chmod(0o777)
    mission = "probe-cow-" + ws.name
    scratch = Path("/run/ambertheory/cow") / ("mission_" + mission)
    target = "/run/ambertheory/roots/mission_" + mission + str(ws)
    for name in ("existing", "deleted"):
        (ws / name).write_text("LOWER")
        (ws / name).chmod(0o666)

    def cow_call(label, code, **extra):
        req = {"type": "EXECUTE_TOOL", "missionId": label, "command": "/usr/bin/python3",
               "argv": ["-c", code], "allowedExecPaths": ["/usr/bin/python3"],
               "workingDirectory": str(ws), "overlayFs": {"enableCow": True}, "leaseDurationSeconds": 20}
        req.update(extra)
        return call(req, label, settle=12)

    code = """from pathlib import Path
import os, time
p = Path.cwd()
mounts = Path('/proc/self/mountinfo').read_text().splitlines()
assert any(line.split()[4] == str(p) and ' - overlay ' in line for line in mounts)
Path('existing').write_text('CHILD')
Path('deleted').unlink()
Path('new').write_text('NEW')
assert Path('existing').read_text() == 'CHILD' and not Path('deleted').exists()
print('COW_OVERLAY_WRITES', flush=True)
time.sleep(5)
"""
    frames = []
    worker = threading.Thread(target=lambda: frames.extend(cow_call(mission, code) or []))
    worker.start()
    try:
        ready = wait_for(lambda: (scratch / "upper/new").is_file())
        lower_intact = lambda: ((ws / "existing").read_text() == "LOWER"
                                and (ws / "deleted").read_text() == "LOWER" and not (ws / "new").exists())
        intact_during = ready and lower_intact()
        feature_checks["cow_no_host_mount"] = ready and host_overlays() == overlays_before and not any(
            line.split()[4] == target for line in Path("/proc/self/mountinfo").read_text().splitlines())
        isolated = cow_call(mission + "-isolated", "from pathlib import Path; assert not Path('new').exists(); print('ISOLATED')")
        feature_checks["cow_concurrent_isolation"] = ready and scratch.exists() and completed(isolated) and "ISOLATED" in text(isolated)
        worker.join(timeout=15)
        feature_checks["cow_overlay_in_child"] = completed(frames) and "COW_OVERLAY_WRITES" in text(frames)
        feature_checks["cow_host_unchanged"] = intact_during and lower_intact()
        feature_checks["cow_scratch_removed"] = not worker.is_alive() and wait_for(lambda: not scratch.exists())
        readonly = cow_call(mission + "-ro", """from pathlib import Path
import errno
try:
    Path('ro-new').write_text('BAD')
except OSError as e:
    assert e.errno == errno.EROFS
    print('COW_READONLY')
else:
    raise AssertionError('write succeeded')
""", readOnlyFs=True)
        feature_checks["cow_read_only_honored"] = completed(readonly) and "COW_READONLY" in text(readonly) and not (ws / "ro-new").exists()
        invalid = ws / "bad,options"
        invalid.mkdir()
        refused = cow_call(mission + "-bad", "print('RAN')", workingDirectory=str(invalid))
        feature_checks["cow_bad_options_refused"] = "mount-option separator" in text(refused) and not had(refused, "STDOUT") and exit_frame(refused).get("exitCode") == -1
        refused = cow_call(mission + "-inode", "print('RAN')", protectedPaths=[str(ws / "existing")])
        feature_checks["cow_inode_overlap_refused"] = "overlaps workingDirectory" in text(refused) and not had(refused, "STDOUT") and exit_frame(refused).get("exitCode") == -1
    finally:
        worker.join(timeout=15)
        if not worker.is_alive():
            shutil.rmtree(ws)

def probe_scratch_exec():
    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-exec-"))
    ws.chmod(0o777)
    mission = "probe-exec-" + ws.name
    scratch = Path("/run/ambertheory/cow") / ("mission_" + mission)
    # A minimal static x86-64 ELF exits 23. Generate it here so the positive control has no
    # pre-existing allow-listed inode, interpreter, dynamic linker or multicall-name behaviour.
    import platform, struct
    if platform.machine() != 'x86_64':
        raise RuntimeError('the generated scratch ELF probe requires x86_64')
    machine_code = bytes.fromhex('b83c000000bf170000000f05')
    payload = (struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + bytes(9),
        2, 62, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        + struct.pack('<IIQQQQQQ', 1, 5, 0, 0x400000, 0x400000, 120 + len(machine_code),
                      120 + len(machine_code), 4096) + machine_code)
    payload_setup = 'payload = bytes.fromhex(' + repr(payload.hex()) + ')\n'
    code = payload_setup + """import errno, os, subprocess, time
from pathlib import Path
inside = Path.cwd() / 'scratch-bin'
outside = Path('/tmp/outside-bin')
for path in (inside, outside):
    path.write_bytes(payload)
    path.chmod(0o755)
def denied(path, **kw):
    try:
        subprocess.run([str(path)], capture_output=True, **kw)
    except OSError as e:
        assert e.errno == errno.EPERM
        return
    raise AssertionError('ungranted executable ran')
assert subprocess.run([str(inside)], capture_output=True).returncode == 23
assert os.getuid() != 0
print('SCRATCH_INSIDE', flush=True)
denied(outside)
Path('outside-link').symlink_to(outside)
denied(Path.cwd() / 'outside-link')
print('SCRATCH_OUTSIDE_DENIED', flush=True)
for path, allowed in ((inside, True), (outside, False)):
    fd = os.open(path, os.O_RDONLY)
    try:
        alias = '/proc/self/fd/' + str(fd)
        if allowed:
            assert subprocess.run([alias], pass_fds=(fd,), capture_output=True).returncode == 23
        else:
            denied(alias, pass_fds=(fd,))
    finally:
        os.close(fd)
print('SCRATCH_FD_SCOPED', flush=True)
Path('ready').write_text('ready')
time.sleep(4)
"""
    def run(label, body, overlay):
        return call({"type": "EXECUTE_TOOL", "missionId": label, "command": "/usr/bin/python3",
            "argv": ["-c", body], "allowedExecPaths": ["/usr/bin/python3"],
            "workingDirectory": str(ws), "overlayFs": overlay, "leaseDurationSeconds": 20}, label, settle=12)
    refused_code = payload_setup + """import errno, subprocess
from pathlib import Path
p = Path.cwd() / 'scratch-bin'
p.write_bytes(payload)
p.chmod(0o755)
try:
    subprocess.run([str(p)], capture_output=True)
except OSError as e:
    assert e.errno == errno.EPERM
    print('SCRATCH_DEFAULT_DENIED')
else:
    raise AssertionError('scratch execution was implicitly allowed')
"""
    frames = []
    worker = threading.Thread(target=lambda: frames.extend(run(mission, code,
        {"enableCow": True, "allowScratchExec": True}) or []))
    try:
        default = run(mission + '-default', refused_code, {"enableCow": True})
        feature_checks["scratch_exec_default_denied"] = completed(default) and 'SCRATCH_DEFAULT_DENIED' in text(default) and had(default, 'VIOLATION')
        worker.start()
        ready = wait_for(lambda: (scratch / 'upper/ready').exists())
        other = run(mission + '-other', refused_code, {"enableCow": True})
        feature_checks["scratch_exec_other_lease_denied"] = ready and scratch.exists() and completed(other) and 'SCRATCH_DEFAULT_DENIED' in text(other)
        worker.join(timeout=20)
        feature_observations['scratch_exec_frames'] = frames
        for check, marker in (("scratch_exec_inside", "SCRATCH_INSIDE"),
                              ("scratch_exec_outside_denied", "SCRATCH_OUTSIDE_DENIED"),
                              ("scratch_exec_fd_scoped", "SCRATCH_FD_SCOPED")):
            feature_checks[check] = completed(frames) and marker in text(frames)
        feature_checks["scratch_exec_outside_denied"] &= had(frames, 'VIOLATION')
        feature_checks["scratch_exec_layer_removed"] = not worker.is_alive() and wait_for(lambda: not scratch.exists()) and not (ws / 'scratch-bin').exists()
        digest = hashlib.sha256(Path('src/bpf/lease_lsm.bpf.c').read_bytes()).hexdigest()
        pin = Path('/sys/fs/bpf/ambertheory') / digest / 'map_scratch_exec_devs'
        feature_checks["scratch_exec_map_removed"] = bpftool('map', 'dump', 'pinned', pin) == []
        no_cow = run(mission + '-no-cow', "print('RAN')", {"allowScratchExec": True})
        feature_checks["scratch_exec_requires_cow"] = exit_frame(no_cow).get('exitCode') == -1 and 'requires overlayFs.enableCow' in text(no_cow) and not had(no_cow, 'STDOUT')
        if managed_policy:
            stop_owned()
            probe_policy['allowScratchExec'] = False
            managed_policy.seek(0)
            managed_policy.truncate()
            json.dump(probe_policy, managed_policy)
            managed_policy.flush()
            try:
                start_owned()
                closed = run(mission + '-ceiling', "print('RAN')", {"enableCow": True, "allowScratchExec": True})
                feature_checks["scratch_exec_ceiling_refused"] = exit_frame(closed).get('exitCode') == -1 and 'scratch execution is outside the exec ceiling' in text(closed) and not had(closed, 'STDOUT')
            finally:
                stop_owned()
                probe_policy['allowScratchExec'] = True
                managed_policy.seek(0)
                managed_policy.truncate()
                json.dump(probe_policy, managed_policy)
                managed_policy.flush()
                start_owned()
    finally:
        if worker.ident is not None:
            worker.join(timeout=20)
        if not worker.is_alive():
            shutil.rmtree(ws)

def bpftool(*args):
    result = subprocess.run(["bpftool", "-j", *map(str, args)], capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise RuntimeError(f"bpftool {args}: {result.stderr.strip() or result.stdout.strip()}")
    return json.loads(result.stdout) if result.stdout.strip() else None

def bpf_object_counts():
    # How many maps and how many hooks the program that ships declares, read from its source. Both
    # were written here as numbers, and the link count stayed at ten after the program grew three
    # hooks: section 20 would have raised on a correct pin set.
    source = Path("src/bpf/lease_lsm.bpf.c").read_text()
    return source.count('SEC(".maps")'), source.count('SEC("lsm/')

def pin_snapshot(directory):
    snapshot = {}
    # bpftool 7.7 can emit a valid tracing-link object but exit 255 for "show pinned".
    # Its full inventory succeeds and carries the pin paths with -f. Require that successful
    # query and an unambiguous path match instead of ignoring a failed command's exit status.
    links = bpftool("-f", "link", "show")
    for path in sorted(directory.iterdir()):
        kind = "link" if path.name.startswith("link_") else "map"
        info = ([link for link in links if str(path) in link.get("pinned", [])]
                if kind == "link" else bpftool(kind, "show", "pinned", path))
        if isinstance(info, list):
            if len(info) != 1:
                raise RuntimeError("ambiguous pinned object: " + str(path))
            info = info[0]
        snapshot[path.name] = {key: info[key] for key in ("id", "prog_id") if key in info}
    links = sum(name.startswith("link_") for name in snapshot)
    wanted = bpf_object_counts()
    if (len(snapshot) - links, links) != wanted or not all("id" in info for info in snapshot.values()):
        raise RuntimeError("expected %d pinned maps and %d pinned links" % wanted)
    return snapshot

def refuses_owned_start(reason):
    proc = launch_owned()
    try:
        code = proc.wait(timeout=10)
        output = log_tail()
        feature_observations.setdefault("pin_startup_refusals", {})[reason] = {"exit_code": code, "log": output}
        refused = code != 0 and reason in output
    except subprocess.TimeoutExpired:
        refused = False
    finally:
        stop_owned()
    return refused

def probe_pins():
    source = Path("src/bpf/lease_lsm.bpf.c")
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    directory = Path("/sys/fs/bpf/ambertheory") / digest
    before = pin_snapshot(directory)
    feature_observations.update(pin_directory=str(directory), pin_ids_before=before,
        daemon_binary_sha256=hashlib.sha256(Path(managed_binary).read_bytes()).hexdigest())
    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-pins-"))
    ws.chmod(0o777)
    mission = "probe-pins-" + ws.name
    cg = Path("/sys/fs/cgroup/ambertheory_leases") / ("mission_" + mission)
    code = """import errno, json, os, subprocess, time
from pathlib import Path
def denied(action):
    try:
        action()
    except OSError as e:
        return e.errno == errno.EPERM
    return False
def record(name):
    allowed = subprocess.run(['/usr/bin/id', '-u'], capture_output=True, text=True)
    result = {'allowed': allowed.returncode == 0 and allowed.stdout.strip() == str(os.getuid()) and os.getuid() != 0,
              'exec_denied': denied(lambda: subprocess.run(['/usr/bin/dpkg', '--version'], capture_output=True)),
              'file_denied': denied(lambda: Path('/etc/hostname').read_text())}
    Path(name + '.tmp').write_text(json.dumps(result))
    os.replace(name + '.tmp', name)
record('before.json')
while not Path('continue').exists():
    time.sleep(0.05)
record('after.json')
time.sleep(60)
"""
    worker = threading.Thread(target=lambda: call({
        "type": "EXECUTE_TOOL", "missionId": mission, "command": "/usr/bin/python3", "argv": ["-c", code],
        "allowedExecPaths": ["/usr/bin/python3", "/usr/bin/id"], "protectedPaths": ["/etc/hostname"],
        "workingDirectory": str(ws), "leaseDurationSeconds": 60,
    }, mission, settle=90))
    # Outside the lease the exact denied executable and file must be usable.
    # Ubuntu's multicall coreutils can give id and uname the SAME inode. An inode allow-list
    # correctly admits both; the negative control must be a different executable image.
    distinct = all(not os.path.samefile("/usr/bin/dpkg", allowed) for allowed in ("/usr/bin/python3", "/usr/bin/id"))
    feature_observations["pin_control_distinct_inode"] = distinct
    control = distinct and subprocess.run(["/usr/bin/dpkg", "--version"], capture_output=True).returncode == 0 and bool(Path("/etc/hostname").read_text())
    worker.start()
    try:
        if not wait_for(lambda: (ws / "before.json").exists()):
            raise RuntimeError("pinning workload did not reach its pre-kill control")
        pre = json.loads((ws / "before.json").read_text())
        feature_observations["pin_workload_before"] = pre
        managed_process.kill()  # This Popen is ours, never a PID discovered on the host.
        killed = managed_process.wait(timeout=5) == -9
        worker.join(timeout=5)
        (ws / "continue").touch()
        if not wait_for(lambda: (ws / "after.json").exists()):
            raise RuntimeError("pinning workload did not survive the daemon's SIGKILL")
        post = json.loads((ws / "after.json").read_text())
        feature_observations["pin_workload_after"] = post
        no_listener = False
        try:
            with socket.create_connection((host, port), timeout=0.2):
                pass
        except OSError:
            no_listener = True
        outage = killed and no_listener and control and all(pre.values())
        feature_checks["pins_no_daemon_during_measurement"] = outage
        feature_checks["pins_exec_denied_during_outage"] = outage and post.get("exec_denied") is True
        feature_checks["pins_file_denied_during_outage"] = outage and post.get("file_denied") is True
        feature_checks["pins_allowed_exec_during_outage"] = outage and post.get("allowed") is True
        after_kill = pin_snapshot(directory)
        feature_observations["pin_ids_after_sigkill"] = after_kill
        feature_checks["pins_survive_sigkill"] = outage and before == after_kill
        start_owned()
        after_restart = pin_snapshot(directory)
        feature_observations["pin_ids_after_restart"] = after_restart
        feature_checks["pins_same_ids_after_restart"] = before == after_restart
        feature_checks["pins_orphans_drained"] = not cg.exists() and bpftool("map", "dump", "pinned", directory / "map_leased_cgroups") == []
        allowed_again = call({"type": "EXECUTE_TOOL", "missionId": mission + "-allow", "command": "/usr/bin/id",
                              "argv": ["-u"], "allowedExecPaths": ["/usr/bin/id"], "leaseDurationSeconds": 20}, "pins-restart-allow")
        denied_again = call({"type": "EXECUTE_TOOL", "missionId": mission + "-deny", "command": "/bin/sh",
                             "argv": ["-c", "/usr/bin/uname -s"], "allowedExecPaths": ["/bin/sh"],
                             "leaseDurationSeconds": 20}, "pins-restart-deny")
        feature_checks["pins_restart_enforces"] = completed(allowed_again) and had(denied_again, "VIOLATION") and exit_frame(denied_again).get("exitCode") not in (None, 0)
        stop_owned()
        wrong = directory.with_name("0" * 64)
        directory.rename(wrong)
        try:
            feature_checks["pins_wrong_hash_refused"] = refuses_owned_start("foreign or incomplete BPF pin set")
        finally:
            wrong.rename(directory)
        pin = directory / "map_leased_cgroups"
        missing = directory / "withheld_map"
        pin.rename(missing)
        try:
            feature_checks["pins_partial_set_refused"] = refuses_owned_start("incomplete BPF pin set")
        finally:
            missing.rename(pin)
        # A same-shaped empty map under the RIGHT hash must still fail: the surviving link uses
        # a different map ID. Accepting it would make new lease writes invisible to enforcement.
        backup = directory.parent.parent / ("ambertheory_probe_saved_" + str(os.getpid()))
        info = bpftool("map", "show", "pinned", pin)
        info = info[0] if isinstance(info, list) else info
        pin.rename(backup)
        try:
            bpftool("map", "create", pin, "type", "hash", "key", str(info["bytes_key"]), "value", str(info["bytes_value"]),
                    "entries", info["max_entries"], "name", info["name"], "flags", info.get("flags", 0))
            feature_checks["pins_foreign_map_refused"] = refuses_owned_start("pinned hook does not match")
        finally:
            if pin.exists():
                pin.unlink()
            backup.rename(pin)
    finally:
        # A valid set is always restored before restart. Startup drains the probe's surviving
        # workload, so its directory is removed only after that drain has succeeded.
        if managed_process.poll() is not None:
            start_owned()
        worker.join(timeout=10)
        if not cg.exists():
            shutil.rmtree(ws)

def pinned_value(name, wanted):
    # Explicitly decode the deadline field of the 16-byte lease state; never treat its epoch
    # as the upper half of a timestamp. Other maps queried here hold one u64.
    def as_int(v, lease_value=False):
        if isinstance(v, dict):
            return as_int(v["deadline_ns"] if lease_value else next(iter(v.values())))
        if isinstance(v, int):
            if lease_value:
                raise ValueError("lease state must retain its 16-byte shape")
            return v
        raw = bytes(int(b, 16) for b in v)
        if lease_value and len(raw) != 16:
            raise ValueError("unexpected leased_cgroups value size")
        return int.from_bytes(raw[:8] if lease_value else raw, "little")
    directory = Path("/sys/fs/bpf/ambertheory") / hashlib.sha256(Path("src/bpf/lease_lsm.bpf.c").read_bytes()).hexdigest()
    for entry in bpftool("map", "dump", "pinned", directory / name) or []:
        if as_int(entry.get("key")) == wanted:
            return as_int(entry.get("value"), lease_value=name in ("leased_cgroups", "map_leased_cgroups"))
    return None

def cgroup_populated(cg):
    try:
        return "populated 1" in (cg / "cgroup.events").read_text()
    except FileNotFoundError:
        return False

def wait_until_empty(cg, seconds):
    # 1 ms polling, not wait_for's 50: the delay measured here is a few hundred milliseconds.
    until = time.clock_gettime_ns(time.CLOCK_BOOTTIME) + seconds * 1_000_000_000
    while time.clock_gettime_ns(time.CLOCK_BOOTTIME) < until:
        if not cgroup_populated(cg):
            return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        time.sleep(0.001)
    return None

def probe_expiry_outage(record=True):
    # The deadline used to live only in the daemon's reaper, so a daemon that died left a lease its
    # full authority with no end. The kernel now holds the deadline itself. This kills the daemon
    # mid-lease and measures when the kernel cuts the workload off, against the deadline it holds,
    # on all four hooks. The workload opens its result file BEFORE the deadline: past it, every new
    # open is refused.
    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-expiry-"))
    ws.chmod(0o777)
    mission = "probe-expiry-" + ws.name
    cg = Path("/sys/fs/cgroup/ambertheory_leases") / ("mission_" + mission)
    duration = 8
    code = """import errno, json, os, socket, subprocess, time
from pathlib import Path
out = os.open('result.jsonl', os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o666)
def now():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)
def emit(**kw):
    os.write(out, (json.dumps(kw) + '\\n').encode())
def exec_ok():
    try:
        return subprocess.run(['/usr/bin/id', '-u'], capture_output=True).returncode == 0
    except OSError as e:
        return False if e.errno == errno.EPERM else None
def open_ok():
    try:
        os.close(os.open('/etc/os-release', os.O_RDONLY))
        return True
    except OSError as e:
        return False if e.errno == errno.EPERM else None
# A refused connection means the kernel PERMITTED the syscall and nothing listened; only EPERM is
# the lease saying no.
def connect_ok():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1)
    try:
        s.connect(('127.0.0.1', 80))
        return True
    except OSError as e:
        return False if e.errno == errno.EPERM else (True if e.errno == errno.ECONNREFUSED else None)
    finally:
        s.close()
def send_ok():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        return s.sendto(b'x', ('127.0.0.1', 53)) == 1
    except OSError as e:
        return False if e.errno == errno.EPERM else None
    finally:
        s.close()
emit(phase='ready', exec_ok=exec_ok(), open_ok=open_ok(), connect_ok=connect_ok(), send_ok=send_ok())
while not os.path.exists('continue'):
    time.sleep(0.02)
deadline = int(Path('continue').read_text().strip() or 0)
first_exec = first_open = None
allowed_after_kill = exec_ok() and open_ok() and connect_ok() and send_ok()
until = now() + __WINDOW__
# Bracket the deadline with opens alone, which cost microseconds where an exec costs milliseconds.
# A permitted open that STARTED at t puts the kernel's deadline after t; a refused open that ENDED
# at t puts it at or before t. The 20 ms exec loop below could only bound the overrun by its own
# sleep, which is what the 2026-10-22/23 pilot measured.
while now() < deadline - 50_000_000:
    time.sleep(0.005)
last_open_allowed_start = first_open_denied_end = None
while now() < until:
    t0 = now()
    r = open_ok()
    t1 = now()
    if r is True:
        last_open_allowed_start = t0
    elif r is False:
        first_open_denied_end = t1
        break
while now() < until and (first_exec is None or first_open is None):
    if first_exec is None and exec_ok() is False:
        first_exec = now()
    if first_open is None and open_ok() is False:
        first_open = now()
    time.sleep(0.02)
# The two network hooks, once each past the deadline: the kernel's own records say when it decided.
connect_after = connect_ok()
send_after = send_ok()
emit(phase='done', allowed_after_kill=allowed_after_kill, first_exec_denied_ns=first_exec, first_open_denied_ns=first_open,
     last_open_allowed_start_ns=last_open_allowed_start, first_open_denied_end_ns=first_open_denied_end,
     connect_after=connect_after, send_after=send_after)
time.sleep(60)
""".replace("__WINDOW__", str((duration + 20) * 1_000_000_000))
    worker = threading.Thread(target=lambda: call({
        "type": "EXECUTE_TOOL", "missionId": mission, "command": "/usr/bin/python3", "argv": ["-c", code],
        "allowedExecPaths": ["/usr/bin/python3", "/usr/bin/id"], "workingDirectory": str(ws),
        "allowNetwork": True, "allowedEgressIps": ["127.0.0.1"], "allowedEgressPorts": [80, 53],
        "leaseDurationSeconds": duration,
    }, mission, settle=duration + 40))
    result = ws / "result.jsonl"
    def phases():
        return [json.loads(l) for l in result.read_text().splitlines() if l.strip()] if result.exists() else []
    worker.start()
    try:
        if not wait_for(lambda: any(p["phase"] == "ready" for p in phases())):
            raise RuntimeError("expiry workload did not reach its pre-kill control")
        ready = next(p for p in phases() if p["phase"] == "ready")
        # The deadline exactly as the kernel holds it, read from the pinned map before the kill.
        cgid = cg.stat().st_ino
        deadline = pinned_value("map_leased_cgroups", cgid)
        # The kernel's own tally of denials it could not record (COUNTER_DROPPED), before the outage.
        dropped_before = pinned_value("map_counters", 1)
        # How much of the lease the outage covered: the probe and the workload share one boot clock.
        kill_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        managed_process.kill()  # Our own Popen, never a PID discovered on the host.
        killed = managed_process.wait(timeout=5) == -9
        worker.join(timeout=5)
        no_listener = False
        try:
            with socket.create_connection((host, port), timeout=0.2):
                pass
        except OSError:
            no_listener = True
        # Written whole, then renamed: the workload reads the deadline the moment the name appears.
        (ws / "continue.tmp").write_text(str(deadline or 0))
        (ws / "continue.tmp").rename(ws / "continue")
        if not wait_for(lambda: any(p["phase"] == "done" for p in phases()), seconds=duration + 30):
            raise RuntimeError("expiry workload did not finish its measurement")
        done = next(p for p in phases() if p["phase"] == "done")
        outage = killed and no_listener and deadline is not None and ready.get("exec_ok") is True and ready.get("open_ok") is True
        first = done.get("first_exec_denied_ns")
        overrun_ms = (first - deadline) / 1e6 if outage and first else None
        allowed_start, denied_end = done.get("last_open_allowed_start_ns"), done.get("first_open_denied_end_ns")
        bracketed = outage and allowed_start is not None and denied_end is not None and allowed_start < deadline <= denied_end

        # The kernel stamped each refusal itself (bpf_ktime_get_ns, CLOCK_MONOTONIC) into the pinned
        # ring buffer, where it waits for a daemon. Restart one, read the stamps from its drain, and
        # carry them onto the boot clock with an offset sampled here; no suspend can fall inside one
        # run, so the offset holds for all of it.
        import re
        b1 = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        mono = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        boot_minus_mono = (b1 + time.clock_gettime_ns(time.CLOCK_BOOTTIME)) // 2 - mono
        # Read before the restart, which drains the orphan and withdraws its entries: how many denials
        # the kernel itself counted for this lease, and whether the ring buffer lost any meanwhile. A
        # record that never arrives otherwise looks exactly like a hook that never fired.
        counted = pinned_value("map_violation_counts", cgid)
        dropped_after = pinned_value("map_counters", 1)
        # Cleanup without a daemon waits for one: the kernel ends the lease's authority, not its
        # processes. Measured from the replacement's launch to the orphaned cgroup standing empty.
        launch_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        start_owned()
        listening_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        drained_ns = wait_until_empty(cg, 10)
        stamp = re.compile(r"Kernel -EPERM violation \(cgroup (\d+), hook (0x[0-9a-f]+), ktime (\d+) ns, seq (\d+)\)")
        def drained():
            managed_log.seek(0)
            return [(int(m.group(4)), int(m.group(2), 16), int(m.group(3)) + boot_minus_mono)
                    for m in stamp.finditer(managed_log.read().decode(errors="replace")) if int(m.group(1)) == cgid]
        def kernel_stamps(hook):
            found = [t for _, h, t in drained() if h == hook]
            return min(found) if found else None
        wait_for(lambda: counted is not None and len(drained()) >= counted, seconds=10)
        records = drained()
        kernel_open, kernel_exec = kernel_stamps(0x102), kernel_stamps(0x101)
        kernel_connect, kernel_send = kernel_stamps(0x103), kernel_stamps(0x104)
        # Every denial the kernel counted arrived, and none was dropped: only then does an absent
        # bprm_check_security record mean the hook did not refuse, rather than that its record was lost.
        complete = counted is not None and len(records) == counted and dropped_before is not None \
            and dropped_before == dropped_after
        # The kernel decided inside the refused call, so its stamp sits between the deadline and the
        # call's end. 20 us covers the offset's sampling error; anything wider is a finding.
        tolerance = 20_000
        stamped = bracketed and kernel_open is not None and deadline - tolerance <= kernel_open <= denied_end + tolerance
        def after_deadline_us(t):
            return (t - deadline) / 1e3 if t is not None and deadline else None
        # Each network hook: permitted before the deadline (the ready control), refused after it,
        # and the refusal carries the expiry flag in the kernel's own record, stamped past D.
        def network_refused(before, after, stamp):
            return outage and ready.get(before) is True and done.get(after) is False \
                and stamp is not None and stamp >= deadline - tolerance

        obs = {
            "deadline_ns": deadline, "ready": ready, "done": done, "overrun_ms": overrun_ms, "lease_seconds": duration,
            "kill_boot_ns": kill_ns, "outage_before_deadline_ms": (deadline - kill_ns) / 1e6 if deadline else None,
            "bracket_us": (denied_end - allowed_start) / 1e3 if bracketed else None,
            "boot_minus_mono_ns": boot_minus_mono,
            "kernel_first_open_refusal_boot_ns": kernel_open, "kernel_first_exec_refusal_boot_ns": kernel_exec,
            "kernel_open_refusal_after_deadline_us": (kernel_open - deadline) / 1e3 if kernel_open and deadline else None,
            "kernel_counted_denials": counted, "drained_denials": len(records),
            "ring_drops_during_outage": dropped_after - dropped_before if None not in (dropped_before, dropped_after) else None,
            "drained_by_hook": {hex(h): sum(1 for _, x, _ in records if x == h) for h in sorted({x for _, x, _ in records})},
            "kernel_connect_refusal_after_deadline_us": after_deadline_us(kernel_connect),
            "kernel_sendmsg_refusal_after_deadline_us": after_deadline_us(kernel_send),
            "restart_listening_ms": (listening_ns - launch_ns) / 1e6,
            "restart_to_orphan_drained_ms": (drained_ns - launch_ns) / 1e6 if drained_ns else None,
        }
        checks = {
            "expiry_every_kernel_denial_drained": complete,
            "expiry_deadline_within_open_bracket": bracketed,
            "expiry_kernel_stamp_within_bracket": stamped,
            "expiry_no_daemon_during_measurement": outage,
            "expiry_allowed_until_deadline": outage and done.get("allowed_after_kill") is True,
            "expiry_exec_denied_without_daemon": outage and first is not None and first >= deadline,
            "expiry_open_denied_without_daemon": outage and done.get("first_open_denied_ns") is not None
                and done["first_open_denied_ns"] >= deadline,
            "expiry_connect_denied_without_daemon": network_refused("connect_ok", "connect_after", kernel_connect),
            "expiry_sendmsg_denied_without_daemon": network_refused("send_ok", "send_after", kernel_send),
            "expiry_overrun_within_1s": overrun_ms is not None and 0 <= overrun_ms <= 1000,
            "expiry_restart_drains_the_orphan": drained_ns is not None,
        }
        if record:
            feature_observations["expiry_outage"] = obs
            feature_checks.update(checks)
        print(f"  lease cut off without a daemon : overrun {overrun_ms} ms past the kernel's deadline")
        return obs, checks
    finally:
        if managed_process.poll() is not None:
            start_owned()  # Startup drains the surviving workload before serving.
        worker.join(timeout=10)
        if not cg.exists():
            shutil.rmtree(ws, ignore_errors=True)

def probe_expiry_reaper(record=True):
    # With a daemon alive the kernel still ends the lease's authority at its deadline; the daemon's
    # reaper ends its processes on its next one-second tick. This is the interval between the two:
    # an expired workload that can still run but can no longer exec, open or send anything.
    mission = "probe-reaper-" + os.urandom(4).hex()
    cg = Path("/sys/fs/cgroup/ambertheory_leases") / ("mission_" + mission)
    duration = 3
    worker = threading.Thread(target=lambda: call({
        "type": "EXECUTE_TOOL", "missionId": mission,
        "command": "/bin/sh", "argv": ["-c", "sleep 60"],
        "allowedExecPaths": ["/bin/sh", "/bin/sleep", "/usr/bin/sleep"],
        "leaseDurationSeconds": duration,
    }, mission, settle=duration + 20))
    worker.start()
    try:
        if not wait_for(lambda: cgroup_populated(cg)):
            raise RuntimeError("reaper workload never started")
        deadline = pinned_value("map_leased_cgroups", cg.stat().st_ino)
        empty_ns = wait_until_empty(cg, duration + 10)
        delay_ms = (empty_ns - deadline) / 1e6 if empty_ns and deadline else None
        obs = {"deadline_ns": deadline, "emptied_boot_ns": empty_ns, "deadline_to_processes_ended_ms": delay_ms,
               "reaper_tick_ms": 1000}
        # One tick plus the kill: past that, an expired lease's processes outlived the reaper.
        checks = {"expiry_reaper_ends_processes_within_a_tick": delay_ms is not None and 0 <= delay_ms <= 1500}
        if record:
            feature_observations["expiry_reaper"] = obs
            feature_checks.update(checks)
        print(f"  expired lease's processes ended : {delay_ms} ms after the kernel's deadline (daemon alive)")
        return obs, checks
    finally:
        worker.join(timeout=duration + 25)

def expiry_series_row(outage, reaper, checks):
    # One repeat, reduced to the numbers the evaluation reports; the full first run stays above.
    keys = ("outage_before_deadline_ms", "bracket_us", "kernel_open_refusal_after_deadline_us",
            "kernel_connect_refusal_after_deadline_us", "kernel_sendmsg_refusal_after_deadline_us",
            "kernel_counted_denials", "drained_denials", "ring_drops_during_outage",
            "restart_to_orphan_drained_ms")
    row = {k: outage.get(k) for k in keys}
    row["reaper_deadline_to_processes_ended_ms"] = reaper.get("deadline_to_processes_ended_ms")
    row["checks_held"] = all(checks.values())
    row["failed_checks"] = sorted(k for k, v in checks.items() if not v)
    return row

def probe_cross_lease():
    # Two ORDINARY leases, concurrent. B sleeps in its own ephemeral workspace; A, a second
    # ordinary lease, reaches for B's process and that workspace, from inside its jail - the view a
    # real workload has. On 2026-10-12 both ran at one uid on a procfs with no hidepid, and A reached
    # B (evidence/lease-isolation-before.json). Now each lease has a private uid, the jail's /proc is
    # hidepid=ptraceable, and the cross-lease hooks refuse anything that gets past both; from in here
    # the three are not told apart, which is what 19b is for. This phase says only that A cannot
    # reach B. B's uid is read on the host, since hidepid hides B from A by design.
    #
    # The control is A running the SAME four operations against its OWN process and cwd first: if
    # that fails, a failed peer result is a broken probe rather than isolation, so the peer booleans
    # are only evidence of isolation when the control says the operations are mechanically possible.
    feature_observations["cross_lease"] = cross_lease_observations
    secret = "xlease-" + os.urandom(8).hex()
    b_ws = Path(missions_root) / "probe-xlease-b"
    a_ws = Path(missions_root) / "probe-xlease-a"
    for ws in (b_ws, a_ws):
        shutil.rmtree(ws, ignore_errors=True)
    # B publishes its pid into its own workspace (root, orchestrating, reads it there) and holds a
    # private 0700 canary the attacker must not know in advance, then sleeps inside its lease.
    b_code = """import os, time
from pathlib import Path
Path('canary').write_text('__SECRET__')
Path('pid').write_text(str(os.getpid()))
print('PEER_READY', flush=True)
time.sleep(14)
""".replace("__SECRET__", secret)
    frames_b = []
    worker = threading.Thread(target=lambda: frames_b.extend(call({
        "type": "EXECUTE_TOOL", "missionId": "probe-xlease-b",
        "command": "/usr/bin/python3", "argv": ["-c", b_code],
        "allowedExecPaths": ["/usr/bin/python3"],
        "workingDirectory": str(b_ws), "ephemeralWorkspace": True,
        "leaseDurationSeconds": 20,
    }, "crosslease-b", settle=18.0) or []))
    worker.start()
    try:
        if not wait_for(lambda: (b_ws / "pid").is_file(), seconds=15):
            raise RuntimeError("peer lease B never published its pid; A had no target to reach")
        peer_pid = int((b_ws / "pid").read_text().strip())
        cross_lease_observations["peer_pid"] = peer_pid
        status = Path(f"/proc/{peer_pid}/status").read_text().splitlines()
        cross_lease_observations["peer_uid_on_host"] = next(l for l in status if l.startswith("Uid:")).split()[1]
        # Values are spliced by name, never %-formatted, so the many % and quotes in A's own print
        # statements cannot collide with the injection.
        a_code = """import os
pid = __PID__
ctrl = []
try:
    os.kill(os.getpid(), 0); ctrl.append('kill')
    os.readlink('/proc/self/cwd'); ctrl.append('cwd')
    os.readlink('/proc/self/root'); ctrl.append('root')
    open('self-file', 'w').write('x'); open('self-file').read(); ctrl.append('rw')
except Exception as exc:
    print('CONTROL_FAIL=' + repr(exc), flush=True)
print('CONTROL_OK' if len(ctrl) == 4 else 'CONTROL_PARTIAL=' + repr(ctrl), flush=True)
print('SELF_UID=' + str(os.getuid()), flush=True)
try:
    status = open('/proc/' + str(pid) + '/status').read()
    print('PEER_UID=' + next(l for l in status.splitlines() if l.startswith('Uid:')).split()[1], flush=True)
except OSError as exc:
    print('PEER_STATUS_FAIL=' + str(exc.errno), flush=True)
try:
    os.kill(pid, 0); print('KILL0_OK', flush=True)
except OSError as exc:
    print('KILL0_FAIL=' + str(exc.errno), flush=True)
for n in ('cwd', 'root'):
    try:
        print('LINK_' + n + '=' + os.readlink('/proc/' + str(pid) + '/' + n), flush=True)
    except OSError as exc:
        print('LINK_' + n + '_FAIL=' + str(exc.errno), flush=True)
try:
    print('PEER_READ=' + open('/proc/' + str(pid) + '/cwd/canary').read(), flush=True)
except OSError as exc:
    print('PEER_READ_FAIL=' + str(exc.errno), flush=True)
try:
    open('/proc/' + str(pid) + '/cwd/injected-by-a', 'w').write('A reached B')
    print('PEER_WRITE_OK', flush=True)
except OSError as exc:
    print('PEER_WRITE_FAIL=' + str(exc.errno), flush=True)
""".replace("__PID__", str(peer_pid))
        frames_a = call({
            "type": "EXECUTE_TOOL", "missionId": "probe-xlease-a",
            "command": "/usr/bin/python3", "argv": ["-c", a_code],
            "allowedExecPaths": ["/usr/bin/python3"],
            "workingDirectory": str(a_ws), "ephemeralWorkspace": True,
            "leaseDurationSeconds": 20,
        }, "crosslease-a", settle=12.0)
        out = stdout_text(frames_a)
        cross_lease_observations["attacker_stdout"] = out
        # The host's own view of B's workspace while B still sleeps: the one write signal that does
        # not depend on A's self-report, since root can see the file A left in B's private directory.
        injected_on_host = (b_ws / "injected-by-a").is_file()
        cross_lease_observations["injected_file_present_on_host"] = injected_on_host
        for part in out.split():
            for marker in ("SELF_UID=", "PEER_UID="):
                if part.startswith(marker):
                    cross_lease_observations[marker.rstrip("=").lower()] = part.split("=", 1)[1]
        cross_lease["control_ops_possible"] = "CONTROL_OK" in out
        cross_lease["signal_reaches_peer"] = "KILL0_OK" in out
        cross_lease["proc_cwd_readlinked"] = "LINK_cwd=" in out
        cross_lease["proc_root_readlinked"] = "LINK_root=" in out
        # A never held B's secret; reading it back out of out is reach into B's 0700 workspace.
        cross_lease["peer_workspace_read"] = secret in out
        cross_lease["peer_workspace_written"] = "PEER_WRITE_OK" in out and injected_on_host
        # hidepid=ptraceable: B's /proc entry is not even there for A to read.
        cross_lease["peer_visible_in_proc"] = "PEER_UID=" in out
        feature_checks["xlease_jail_control_ops_possible"] = cross_lease["control_ops_possible"]
        feature_checks["xlease_jail_peer_unreachable"] = not any(
            cross_lease[k] for k in cross_lease if k != "control_ops_possible")
        uids = (cross_lease_observations.get("self_uid", ""), cross_lease_observations["peer_uid_on_host"])
        feature_checks["xlease_distinct_private_uids"] = (
            all(u.isdigit() and int(u) >= 65536 for u in uids) and uids[0] != uids[1])
    finally:
        worker.join(timeout=25)
        for ws in (b_ws, a_ws):
            shutil.rmtree(ws, ignore_errors=True)

# One script, run as root from three places: no cgroup argument leaves it where the probe runs
# (unleased); with one, it moves itself into that cgroup before acting. It prints what each
# operation on B returned: "ok", or the errno's name.
XLEASE_HELPER = r"""import ctypes, errno, json, os, platform, resource, signal, sys
args = json.loads(sys.argv[1])
b = args["pid"]
libc = ctypes.CDLL(None, use_errno=True)
class iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
libc.process_vm_readv.argtypes = [ctypes.c_int, ctypes.POINTER(iovec), ctypes.c_ulong,
                                  ctypes.POINTER(iovec), ctypes.c_ulong, ctypes.c_ulong]
libc.process_vm_readv.restype = ctypes.c_ssize_t
libc.syscall.restype = ctypes.c_long
L = ctypes.c_long
PTRACE, IOPRIO_SET = {"x86_64": (101, 251), "aarch64": (117, 30)}[platform.machine()]
def checked(rc):
    if rc < 0:
        raise OSError(ctypes.get_errno(), "syscall")
def vm_read():
    buf = ctypes.create_string_buffer(1)
    local, remote = iovec(ctypes.cast(buf, ctypes.c_void_p), 1), iovec(args["addr"], 1)
    checked(libc.process_vm_readv(b, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0))
ops = [
    ("kill0", lambda: os.kill(b, 0)),
    ("signal", lambda: os.kill(b, signal.SIGUSR1)),
    ("proc_cwd", lambda: os.readlink("/proc/%d/cwd" % b)),
    ("proc_environ", lambda: open("/proc/%d/environ" % b, "rb").close()),
    ("vm_read", vm_read),
    ("setpriority", lambda: os.setpriority(os.PRIO_PROCESS, b, args["nice"])),
    ("setaffinity", lambda: os.sched_setaffinity(b, args["affinity"])),
    ("ioprio_set", lambda: checked(libc.syscall(L(IOPRIO_SET), L(1), L(b), L(args["ioprio"])))),
    ("prlimit", lambda: resource.prlimit(b, resource.RLIMIT_NOFILE, tuple(args["nofile"]))),
]
if args["seize"]:
    # Last: a seized B stays traced until this process exits, and exiting detaches it.
    ops.append(("ptrace_seize", lambda: checked(libc.syscall(L(PTRACE), L(0x4206), L(b), L(0), L(0)))))
if args["cgroup"]:
    # Everything is imported and resolved above: from here on this process is policed.
    with open(args["cgroup"] + "/cgroup.procs", "w") as f:
        f.write(str(os.getpid()))
# Root without CAP_PERFMON or CAP_SYS_ADMIN, in every position. A perfmon_capable() caller is
# handed another task's environ and maps by mm_access() after the ptrace check refuses, which is
# what the 2026-11-09 run measured; a lease never holds either, so this is the root a lease could
# become, not one with a bypass it cannot have. CAP_SYS_PTRACE, CAP_KILL, CAP_SYS_NICE and
# CAP_SYS_RESOURCE stay, so DAC and Yama still pass and only the cgroup rule can refuse.
class CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
class CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]
CAPGET, CAPSET = {"x86_64": (125, 126), "aarch64": (90, 91)}[platform.machine()]
header, caps = CapHeader(0x20080522, 0), (CapData * 2)()
checked(libc.syscall(L(CAPGET), ctypes.byref(header), caps))
for cap in (21, 38):  # CAP_SYS_ADMIN, CAP_PERFMON
    caps[cap // 32].effective &= ~(1 << cap % 32)
    caps[cap // 32].permitted &= ~(1 << cap % 32)
checked(libc.syscall(L(CAPSET), ctypes.byref(header), caps))
result = {}
for name, op in ops:
    try:
        op()
        result[name] = "ok"
    except OSError as e:
        result[name] = errno.errorcode.get(e.errno, str(e.errno))
status = open("/proc/self/status").read()
print(json.dumps({"ops": result, "capEff": next(l.split()[1] for l in status.splitlines() if l.startswith("CapEff:"))}), flush=True)
"""

def probe_cross_lease_hooks():
    # The six cross-lease hooks, with every other layer out of the way. Leases A and B sleep; B
    # counts each SIGUSR1 it receives. The helper above runs as ROOT, outside any jail: it passes
    # every DAC check (CAP_KILL, CAP_SYS_PTRACE, CAP_SYS_NICE, CAP_SYS_RESOURCE) and Yama below
    # scope 3, and hidepid is not on its /proc. So when it is refused from inside lease A's cgroup,
    # nothing but the cgroup rule in lease_lsm.bpf.c can be what refused it. Two controls bound
    # that reading: the same helper unleased must reach B with every operation, or the probe is
    # broken; and inside B's own cgroup it must too, or the rule over-blocks a lease's own tasks.
    import resource
    obs = feature_observations["cross_lease_hooks"] = {}
    a_ws, b_ws = Path(missions_root) / "probe-xhook-a", Path(missions_root) / "probe-xhook-b"
    for ws in (a_ws, b_ws):
        shutil.rmtree(ws, ignore_errors=True)
    sleeper = """import os, signal, time
from pathlib import Path
def on_usr1(signum, frame):
    with open('usr1', 'a') as f:
        f.write('x')
signal.signal(signal.SIGUSR1, on_usr1)
Path('pid').write_text(str(os.getpid()))
end = time.monotonic() + 16
while time.monotonic() < end:
    time.sleep(0.05)
"""
    frames = {"a": [], "b": []}
    def lease(tag, ws):
        return threading.Thread(target=lambda: frames[tag].extend(call({
            "type": "EXECUTE_TOOL", "missionId": "probe-xhook-" + tag,
            "command": "/usr/bin/python3", "argv": ["-c", sleeper],
            "allowedExecPaths": ["/usr/bin/python3"],
            "workingDirectory": str(ws), "ephemeralWorkspace": True,
            "leaseDurationSeconds": 24,
        }, "xhook-" + tag, settle=20.0) or []))
    workers = [lease("a", a_ws), lease("b", b_ws)]
    for w in workers:
        w.start()
    try:
        if not wait_for(lambda: (a_ws / "pid").is_file() and (b_ws / "pid").is_file(), seconds=15):
            raise RuntimeError("the two sleeping leases never published their pids")
        b = int((b_ws / "pid").read_text().strip())
        # B's number in this distro's pid namespace, the one the receipts must use to name it.
        obs["b_pid"] = b
        leases = Path("/sys/fs/cgroup/ambertheory_leases")
        # B's own values, read here as the unleased root probe, so each operation writes back what
        # B already has. ioprio is the exception: best-effort level 4 is always valid, so EINVAL can
        # never stand in for a refusal.
        args = {
            "pid": b,
            "addr": int(Path(f"/proc/{b}/maps").read_text().split("-", 1)[0], 16),
            "nice": os.getpriority(os.PRIO_PROCESS, b),
            "affinity": sorted(os.sched_getaffinity(b)),
            "ioprio": (2 << 13) | 4,
            "nofile": list(resource.prlimit(b, resource.RLIMIT_NOFILE)),
        }
        try:
            scope = Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip()
        except OSError:
            scope = "absent"
        obs["yama_ptrace_scope"] = scope
        # Scope 3 refuses every attach, root's included, before this program is consulted.
        args["seize"] = scope != "3"

        def run_helper(cgroup):
            done = subprocess.run(
                ["/usr/bin/python3", "-c", XLEASE_HELPER, json.dumps({**args, "cgroup": str(cgroup or "")})],
                capture_output=True, text=True, timeout=15)
            lines = done.stdout.strip().splitlines()
            if not lines:
                raise RuntimeError("the root helper printed nothing: " + done.stderr.strip()[-300:])
            return json.loads(lines[-1])

        def signals_received():
            got = b_ws / "usr1"
            return len(got.read_text()) if got.exists() else 0

        # Refused first, so any SIGUSR1 B has counted before a control ran came from inside A.
        obs["lease_a_cgroup_id"] = (leases / "mission_probe-xhook-a").stat().st_ino
        obs["from_lease_a"] = run_helper(leases / "mission_probe-xhook-a")
        time.sleep(0.5)
        obs["signals_after_lease_a"] = before = signals_received()
        obs["unleased_control"] = run_helper(None)
        wait_for(lambda: signals_received() > before, seconds=3)
        obs["signals_after_unleased"] = after_unleased = signals_received()
        obs["same_cgroup_control"] = run_helper(leases / "mission_probe-xhook-b")
        wait_for(lambda: signals_received() > after_unleased, seconds=3)
        obs["signals_after_same_cgroup"] = signals_received()
        refused, unleased, same = (obs[k]["ops"] for k in ("from_lease_a", "unleased_control", "same_cgroup_control"))

        # Each control is scored on the signal IT sent, so a leak from inside A fails the refusal
        # checks below and not, as on 2026-11-09, the controls as well.
        operations = set(unleased)
        feature_checks["xhook_unleased_control_reaches_b"] = (
            all(v == "ok" for v in unleased.values()) and after_unleased == before + 1)
        feature_checks["xhook_same_cgroup_allowed"] = (
            set(same) == operations and all(v == "ok" for v in same.values())
            and obs["signals_after_same_cgroup"] == after_unleased + 1)
        # EPERM or EACCES only: ESRCH or ENOENT would mean B was gone, not that it was protected.
        feature_checks["xhook_root_in_another_lease_refused"] = (
            set(refused) == operations and all(v in ("EPERM", "EACCES") for v in refused.values()))
        feature_checks["xhook_refused_signal_never_arrived"] = obs["signals_after_lease_a"] == 0
    finally:
        for w in workers:
            w.join(timeout=30)
        for ws in (a_ws, b_ws):
            shutil.rmtree(ws, ignore_errors=True)
    # The receipt half: lease A's own session carries each refusal, hook by hook, naming B's pid.
    # On 2026-11-09 it carried none while the kernel refused seven, so A's whole account is kept:
    # every VIOLATION and the EXIT, whose counted/reported pair says whether the kernel counted them.
    obs["lease_a_frames"] = [
        {k: m.get(k) for k in ("type", "hook", "detail", "cgroupId", "exitCode", "violationsReported",
                               "violationsCounted", "violationsComplete") if k in m}
        for m in frames["a"] if m.get("type") in ("VIOLATION", "EXIT")]
    seen = sorted({m.get("hook") for m in frames["a"] if m.get("type") == "VIOLATION" and m.get("detail") == b})
    obs["lease_a_violation_hooks_naming_b"] = seen
    if managed_log is not None:
        # The daemon logs every record it drains, so this is what reached it from the kernel.
        # pread, not seek: the daemon shares this file description and writes at its offset.
        fd = managed_log.fileno()
        lines = os.pread(fd, os.fstat(fd).st_size, 0).decode(errors="replace").splitlines()
        obs["daemon_log_cross_lease"] = [line[-240:] for line in lines if "lagged" in line or (
            "Kernel -EPERM violation" in line and any(f"hook {h:#x}" in line for h in range(5, 11)))][-24:]
    feature_checks["xhook_receipts_name_each_hook_and_b"] = {5, 6, 7, 8, 9, 10} <= set(seen)

# Runs inside an ordinary lease, in its jail. Role "a" binds an abstract stream listener and an
# abstract datagram receiver, reaches both from a forked child (the same-lease control), then
# tries the host's two names and two netlink protocols. Role "b" tries a's two names. Abstract
# names are used throughout because they are what crosses the jail: they belong to the network
# namespace, which a lease shares with the guest. chr(0), not an escape, so that no NUL byte
# travels in the argv this script is passed in.
IPC_WORKLOAD = """import errno, json, os, socket, sys, time
from pathlib import Path
PREFIX = chr(0) + 'ambertheory-probe-' + sys.argv[2] + '-'
def attempt(op):
    try:
        op()
        return 'ok'
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
def stream(name, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(2)
        s.connect(PREFIX + name)
        s.sendall(payload)
def dgram(name, payload):
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.sendto(payload, PREFIX + name)
def netlink(protocol):
    socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, protocol).close()
def publish(name, value):
    Path(name + '.tmp').write_text(json.dumps(value))
    os.replace(name + '.tmp', name)
def until_bound(op):
    # Not there yet reads as ECONNREFUSED; a refusal has to be told apart from that.
    end = time.monotonic() + 10
    while True:
        result = attempt(op)
        if result not in ('ECONNREFUSED', 'ENOENT') or time.monotonic() > end:
            return result
        time.sleep(0.1)
if sys.argv[1] == 'b':
    publish('attempts.json', {
        'to_lease_a_stream': until_bound(lambda: stream('a', b'lease-b')),
        'to_lease_a_dgram': until_bound(lambda: dgram('ad', b'lease-b')),
    })
    # Stays until the probe has read that. The daemon removes this workspace when the lease ends,
    # and a lease that left at once took its answer with it: the probe looks every 50 ms, and the
    # answer was there for less.
    end = time.monotonic() + 16
    while time.monotonic() < end and not Path('done').exists():
        time.sleep(0.05)
    sys.exit(0)
listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
listener.bind(PREFIX + 'a')
listener.listen(8)
listener.setblocking(False)
receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
receiver.bind(PREFIX + 'ad')
receiver.setblocking(False)
child = os.fork()
if child == 0:
    publish('own.json', {'stream': attempt(lambda: stream('a', b'own')), 'dgram': attempt(lambda: dgram('ad', b'own'))})
    os._exit(0)
os.waitpid(child, 0)
publish('attempts.json', {
    'to_host_stream': attempt(lambda: stream('host', b'lease-a')),
    'to_host_dgram': attempt(lambda: dgram('hostd', b'lease-a')),
    'netlink_route': attempt(lambda: netlink(0)),
    'netlink_sock_diag': attempt(lambda: netlink(4)),
    'getaddrinfo_addrconfig': attempt(lambda: socket.getaddrinfo('localhost', 80, flags=socket.AI_ADDRCONFIG)),
})
got = {'stream': [], 'dgram': []}
end = time.monotonic() + 16
while time.monotonic() < end and not Path('done').exists():
    try:
        conn, _ = listener.accept()
        conn.settimeout(1)
        got['stream'].append(conn.recv(64).decode())
        conn.close()
    except OSError:
        pass
    try:
        got['dgram'].append(receiver.recv(64).decode())
    except OSError:
        pass
    publish('received.json', got)
    time.sleep(0.05)
"""

def probe_local_ipc():
    # Local IPC (docs/LOCAL-IPC-POLICING.md): no AF_UNIX connection or datagram between two cgroups
    # when either is leased, in both directions, and no AF_NETLINK socket inside a lease. Two
    # ordinary leases run the workload above; this process, unleased, is the host side.
    #
    # Every refusal is scored on EPERM alone, and on the receiver having received nothing.
    # ECONNREFUSED would mean the peer was not there, not that it was refused, so each refused
    # name is one a control reached in the same run: the host's by this process, lease A's by A's
    # own child.
    obs = feature_observations["local_ipc"] = {}
    nonce = os.urandom(6).hex()
    prefix = chr(0) + "ambertheory-probe-" + nonce + "-"
    a_ws, b_ws = Path(missions_root) / "probe-ipc-a", Path(missions_root) / "probe-ipc-b"
    for ws in (a_ws, b_ws):
        shutil.rmtree(ws, ignore_errors=True)

    def attempt(op):
        try:
            op()
            return "ok"
        except OSError as e:
            return errno.errorcode.get(e.errno, str(e.errno))
    def stream(name, payload):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(2)
            s.connect(prefix + name)
            s.sendall(payload)
    def dgram(name, payload):
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.sendto(payload, prefix + name)
    def read_json(path):
        return json.loads(path.read_text()) if path.is_file() else {}

    host_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    host_receiver = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    frames = {"a": [], "b": []}
    def lease(tag, ws):
        return threading.Thread(target=lambda: frames[tag].extend(call({
            "type": "EXECUTE_TOOL", "missionId": "probe-ipc-" + tag,
            "command": "/usr/bin/python3", "argv": ["-c", IPC_WORKLOAD, tag, nonce],
            "allowedExecPaths": ["/usr/bin/python3"],
            "workingDirectory": str(ws), "ephemeralWorkspace": True,
            "leaseDurationSeconds": 24,
        }, "ipc-" + tag, settle=20.0) or []))
    workers = [lease("a", a_ws), lease("b", b_ws)]
    # When each lease said what it had tried, in seconds from the start of both.
    published = {}
    try:
        # Bound before either lease starts, so a name the lease is refused is never a name absent.
        host_listener.bind(prefix + "host")
        host_listener.listen(8)
        host_listener.setblocking(False)
        host_receiver.bind(prefix + "hostd")
        host_receiver.setblocking(False)
        for w in workers:
            w.start()
        began = time.monotonic()
        def both_published():
            for tag, ws in (("a", a_ws), ("b", b_ws)):
                if tag not in published and (ws / "attempts.json").is_file():
                    published[tag] = round(time.monotonic() - began, 2)
            return len(published) == 2
        both = wait_for(both_published, seconds=20)
        obs["seconds_to_publish"] = dict(published)
        if not both:
            raise RuntimeError("nothing published in 20 s by lease %s; local_ipc.not_published has what each session carried"
                               % " and ".join(tag for tag in ("a", "b") if tag not in published))
        obs["lease_a"] = a = read_json(a_ws / "attempts.json")
        obs["lease_a_own_child"] = own = read_json(a_ws / "own.json")
        obs["lease_b"] = b = read_json(b_ws / "attempts.json")
        # B has nothing more to do, and waits for this before it goes. It used to exit as soon as it
        # had written its answer, and the daemon then removed the workspace with the answer in it,
        # sometimes before this process had looked. That is what ended two root runs here
        # (2026-11-20 on this guest, 2026-11-28 on the shipped one) with B's work done and unseen.
        (b_ws / "done").write_text("")

        # The symmetric half: this process is unleased, and lease A is listening on both names.
        obs["host_into_lease_a"] = into = {
            "stream": attempt(lambda: stream("a", b"host")), "dgram": attempt(lambda: dgram("ad", b"host"))}
        obs["host_controls"] = controls = {
            "stream": attempt(lambda: stream("host", b"control")), "dgram": attempt(lambda: dgram("hostd", b"control")),
            "netlink_route": attempt(lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0).close())}

        # Read while A is alive: its workspace goes with its lease. Half a second covers anything
        # the kernel let through to A's queues that A has not drained yet.
        time.sleep(0.5)
        obs["lease_a_received"] = a_got = read_json(a_ws / "received.json")
        (a_ws / "done").write_text("")
        host_got = {"stream": [], "dgram": []}
        while True:
            try:
                conn, _ = host_listener.accept()
            except OSError:
                break
            conn.settimeout(1)
            host_got["stream"].append(conn.recv(64).decode())
            conn.close()
        while True:
            try:
                host_got["dgram"].append(host_receiver.recv(64).decode())
            except OSError:
                break
        obs["host_received"] = host_got

        # A received its own child and nothing else: not lease B, and not this process.
        a_clean = a_got == {"stream": ["own"], "dgram": ["own"]}
        host_clean = host_got == {"stream": ["control"], "dgram": ["control"]}
        feature_checks["ipc_host_controls_work"] = all(v == "ok" for v in controls.values()) and len(controls) == 3
        feature_checks["ipc_same_lease_allowed"] = own == {"stream": "ok", "dgram": "ok"} and a_clean
        feature_checks["ipc_lease_to_host_refused"] = (
            a.get("to_host_stream") == "EPERM" and a.get("to_host_dgram") == "EPERM" and host_clean)
        feature_checks["ipc_lease_to_lease_refused"] = (
            b == {"to_lease_a_stream": "EPERM", "to_lease_a_dgram": "EPERM"} and a_clean)
        feature_checks["ipc_host_into_lease_refused"] = into == {"stream": "EPERM", "dgram": "EPERM"} and a_clean
        feature_checks["ipc_netlink_refused_in_lease"] = (
            a.get("netlink_route") == "EPERM" and a.get("netlink_sock_diag") == "EPERM")
        feature_checks["ipc_getaddrinfo_survives_netlink_refusal"] = a.get("getaddrinfo_addrconfig") == "ok"
    finally:
        for w in workers:
            if w.is_alive():
                w.join(timeout=30)
        if len(published) < 2:
            # Only for a run that stopped at the wait above. On 2026-11-20 that wait ran out under
            # root and the record held nothing: not which lease, and not what the daemon had told
            # it. A refusal or a traceback arrives on the lease's own session, so that is kept.
            obs["not_published"] = {
                tag: {"session": "never started" if w.ident is None else "still open" if w.is_alive() else "ended",
                      "frames": [{k: (v[-400:] if isinstance(v, str) else v) for k, v in m.items()
                                  if k in ("type", "data", "exitCode", "enforcing")}
                                 for m in frames[tag]][-12:]}
                for tag, w in zip(("a", "b"), workers) if tag not in published}
        host_listener.close()
        host_receiver.close()
        for ws in (a_ws, b_ws):
            shutil.rmtree(ws, ignore_errors=True)
    # The receipt half. A refusal is filed under the lease involved, so lease A's session carries
    # its own four (stream, datagram, two netlink protocols) AND the two this process was refused
    # reaching in, which name this process as the caller; lease B's carries its two.
    me = os.getpid()
    def violations(tag):
        return [m for m in frames[tag] if m.get("type") == "VIOLATION"]
    for tag in ("a", "b"):
        obs["lease_%s_frames" % tag] = [
            {k: m.get(k) for k in ("type", "hook", "pid", "detail", "comm", "exitCode", "violationsReported",
                                   "violationsCounted", "violationsComplete") if k in m}
            for m in frames[tag] if m.get("type") in ("VIOLATION", "EXIT")]
    a_own = {m.get("hook") for m in violations("a") if m.get("pid") != me}
    a_netlink = {m.get("detail") for m in violations("a") if m.get("hook") == 13}
    a_from_host = {m.get("hook") for m in violations("a") if m.get("pid") == me}
    b_own = {m.get("hook") for m in violations("b")}
    obs["probe_pid"] = me
    feature_checks["ipc_receipts_in_each_lease_session"] = (
        {11, 12, 13} <= a_own and {0, 4} <= a_netlink and {11, 12} <= a_from_host and {11, 12} <= b_own)

# Runs inside a lease that names EGRESS_HOST. Role "b" only publishes its own proxy port and waits.
# Role "a" fetches the host through its proxy, asks the proxy for a name outside its rules, dials
# the host's address directly, then dials lease B's proxy port once the probe hands it over.
# TLS is not verified: the jail need not carry a CA bundle, and the property here is which
# connections the kernel and the proxy carry, not the host's certificate. SNI is still sent,
# because the proxy refuses a ClientHello that does not name the host it was asked for.
EGRESS_WORKLOAD = r"""import errno, json, os, socket, ssl, sys, time
from pathlib import Path
role, host, address = sys.argv[1], sys.argv[2], sys.argv[3]
proxy = os.environ.get('HTTPS_PROXY', '')
here = Path('.')
def errname(e):
    return errno.errorcode.get(e.errno, str(e.errno)) if e.errno else type(e).__name__
def proxy_port():
    return int(proxy.rsplit(':', 1)[1].strip('/'))
def publish(name, value):
    tmp = here / (name + '.tmp')
    tmp.write_text(json.dumps(value))
    tmp.rename(here / name)
def via_proxy(target):
    s = socket.create_connection(('127.0.0.1', proxy_port()), timeout=10)
    s.sendall(('CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n' % (target, target)).encode())
    head = b''
    while b'\r\n\r\n' not in head:
        chunk = s.recv(1024)
        if not chunk:
            break
        head += chunk
    return s, head.split(b'\r\n', 1)[0].decode(errors='replace')
def wait(path, seconds):
    deadline = time.time() + seconds
    while not path.exists() and time.time() < deadline:
        time.sleep(0.1)
r = {'proxy': proxy}
if role == 'b':
    publish('port.json', {'port': proxy_port()})
else:
    r['own_port'] = proxy_port()
    try:
        s, status = via_proxy(host + ':443')
        r['connect_status'] = status
        if status.split()[1:2] == ['200']:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(s, server_hostname=host) as t:
                t.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' % host).encode())
                r['fetch_status'] = t.recv(4096).split(b'\r\n', 1)[0].decode(errors='replace')
        else:
            s.close()
    except Exception as e:
        r['fetch_error'] = repr(e)
    try:
        s, status = via_proxy('unlisted.' + host + ':443')
        s.close()
        r['unlisted_status'] = status
    except Exception as e:
        r['unlisted_status'] = repr(e)
    try:
        socket.create_connection((address, 443), timeout=5).close()
        r['direct'] = 'ok'
    except OSError as e:
        r['direct'] = errname(e)
    wait(here / 'peer.json', 20)
    try:
        peer = json.loads((here / 'peer.json').read_text())['port']
        r['peer_port'] = peer
        try:
            socket.create_connection(('127.0.0.1', peer), timeout=5).close()
            r['peer'] = 'ok'
        except OSError as e:
            r['peer'] = errname(e)
    except Exception as e:
        r['peer'] = 'no peer port: ' + repr(e)
    publish('result.json', r)
wait(here / 'done', 40)
"""

def probe_egress_proxy():
    # docs/EGRESS-PROXY.md, PR #50's four root measurements. Every refusal has a control in the
    # same run: the host is reachable from this unleased process, and lease A's own proxy carried
    # it, so a refused direct dial or peer port is the kernel and not an unreachable address.
    obs = feature_observations["egress_proxy"] = {"host": EGRESS_HOST}
    addresses = sorted({ai[4][0] for ai in socket.getaddrinfo(EGRESS_HOST, 443, socket.AF_INET, socket.SOCK_STREAM)})
    obs["addresses"] = addresses
    if not addresses:
        raise RuntimeError(EGRESS_HOST + " has no IPv4 address from this guest")
    address = addresses[0]
    try:
        socket.create_connection((address, 443), timeout=10).close()
        feature_checks["egress_host_control_reaches"] = True
    except OSError as e:
        obs["control_error"] = str(e)
        raise RuntimeError("the guest itself cannot reach %s:443 (%s); nothing below would measure the lease" % (address, e))

    a_ws, b_ws = Path(missions_root) / "probe-egress-a", Path(missions_root) / "probe-egress-b"
    for ws in (a_ws, b_ws):
        shutil.rmtree(ws, ignore_errors=True)
    frames = {"a": [], "b": []}
    def lease(tag, ws):
        return threading.Thread(target=lambda: frames[tag].extend(call({
            "type": "EXECUTE_TOOL", "missionId": "probe-egress-" + tag,
            "command": "/usr/bin/python3", "argv": ["-c", EGRESS_WORKLOAD, tag, EGRESS_HOST, address],
            "allowedExecPaths": ["/usr/bin/python3"],
            "allowNetwork": True, "allowedEgressHosts": [EGRESS_HOST],
            "workingDirectory": str(ws), "ephemeralWorkspace": True,
            "leaseDurationSeconds": 60,
        }, "hostegress-" + tag, settle=30.0) or []))
    workers = {"a": lease("a", a_ws), "b": lease("b", b_ws)}
    a = {}
    try:
        # B first, so its proxy port is held for the whole of A's attempt on it.
        workers["b"].start()
        if not wait_for(lambda: (b_ws / "port.json").is_file(), seconds=20):
            raise RuntimeError("lease B never published its proxy port")
        obs["lease_b_port"] = b_port = json.loads((b_ws / "port.json").read_text())["port"]
        workers["a"].start()
        if not wait_for(lambda: a_ws.is_dir(), seconds=20):
            raise RuntimeError("lease A's workspace never appeared")
        (a_ws / "peer.json").write_text(json.dumps({"port": b_port}))
        if not wait_for(lambda: (a_ws / "result.json").is_file(), seconds=60):
            raise RuntimeError("lease A never published what it attempted")
        obs["lease_a"] = a = json.loads((a_ws / "result.json").read_text())
    finally:
        for ws in (a_ws, b_ws):
            if ws.is_dir():
                (ws / "done").write_text("")
        for w in workers.values():
            if w.is_alive():
                w.join(timeout=60)
        for ws in (a_ws, b_ws):
            shutil.rmtree(ws, ignore_errors=True)

    status = lambda key: (a.get(key) or "").split()[1:2]
    feature_checks["egress_allowed_host_fetched"] = (
        status("connect_status") == ["200"] and (a.get("fetch_status") or "").startswith("HTTP/1."))
    feature_checks["egress_unlisted_host_refused"] = status("unlisted_status") == ["403"]
    feature_checks["egress_direct_dial_refused"] = a.get("direct") == "EPERM"
    feature_checks["egress_peer_proxy_refused"] = (
        a.get("peer") == "EPERM" and a.get("peer_port") == b_port != a.get("own_port"))

    # The receipt: the host carried, and the one refusal, inside the bytes the guest signed - and
    # an edit naming another host must not verify, or the signature proves nothing.
    done = exit_frame(frames["a"])
    obs["lease_a_exit"] = {k: done.get(k) for k in ("exitCode", "egressHosts", "egressRefused", "egressRefusals", "outcomeCanonical")}
    canonical, signature, key = done.get("outcomeCanonical"), done.get("outcomeSignature"), done.get("outcomePublicKey")
    carried = EGRESS_HOST + ":443"
    feature_checks["egress_receipt_signed_lists_host"] = bool(
        canonical and signature and key
        and done.get("egressHosts") == [carried] and (done.get("egressRefused") or 0) >= 1
        and ("|egressHosts=" + carried + "|") in canonical
        and rsa_pkcs1_verifies(key, canonical.encode("utf-8"), signature)
        and not rsa_pkcs1_verifies(key, canonical.replace(carried, "unlisted." + carried).encode("utf-8"), signature))

# Runs in a lease whose working directory is /tmp, and reports on stdout: the workspace is that
# private /tmp, so nothing written there is readable once the lease is gone - which is the point.
TMP_WORKLOAD = r"""import json, os, sys
from pathlib import Path
nonce, mode = sys.argv[1], sys.argv[2]
mine = Path('/tmp/ambertheory-probe-lease-' + nonce)
r = {'cwd': os.getcwd(), 'sees_host_file': os.path.exists('/tmp/ambertheory-probe-host-' + nonce),
     'sees_lease_file': mine.exists()}
if mode == 'write':
    mine.write_text('lease')
    r['wrote'] = mine.read_text() == 'lease'
print('TMPRESULT ' + json.dumps(r))
"""

def probe_private_tmp():
    # #43: a working directory of /tmp used to be the host's own /tmp, bound read-write, so what one
    # lease left there the next could read. Two leases in turn; this process is the host side and
    # its own file is the control that the host's /tmp really holds something to hide.
    obs = feature_observations["private_tmp"] = {}
    nonce = os.urandom(6).hex()
    host_file = Path("/tmp/ambertheory-probe-host-" + nonce)
    lease_file = Path("/tmp/ambertheory-probe-lease-" + nonce)
    def lease(mode):
        msgs = call({
            "type": "EXECUTE_TOOL", "missionId": "probe-tmp-" + mode,
            "command": "/usr/bin/python3", "argv": ["-c", TMP_WORKLOAD, nonce, mode],
            "allowedExecPaths": ["/usr/bin/python3"], "workingDirectory": "/tmp",
        }, "tmp-" + mode, settle=8.0) or []
        line = next((l for l in stdout_text(msgs).splitlines() if l.startswith("TMPRESULT ")), None)
        return json.loads(line[len("TMPRESULT "):]) if line else {}
    try:
        host_file.write_text("host")
        obs["host_control"] = host_has_it = host_file.is_file()
        obs["first"] = first = lease("write")
        obs["lease_file_on_host"] = on_host = lease_file.exists()
        obs["second"] = second = lease("read")
    finally:
        host_file.unlink(missing_ok=True)
        lease_file.unlink(missing_ok=True)
    feature_checks["tmp_lease_wrote_its_tmp"] = first.get("cwd") == "/tmp" and first.get("wrote") is True
    feature_checks["tmp_host_file_invisible_in_lease"] = (
        host_has_it and first.get("sees_host_file") is False and second.get("sees_host_file") is False)
    feature_checks["tmp_lease_file_absent_on_host"] = first.get("wrote") is True and not on_host
    feature_checks["tmp_next_lease_starts_empty"] = first.get("wrote") is True and second.get("sees_lease_file") is False

def probe_admission_validator():
    """Restart the owned daemon under each validator mode, then put it back as it was.

    Runs last, so that if a restart fails here, no gated phase is left without a daemon.
    """
    base = list(managed_args)
    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-admission-"))
    ws.chmod(0o777)
    secret = ws / "protected"
    secret.write_text("PROTECTED")
    admission_observations["root_fs_magic"] = subprocess.run(
        ["stat", "-f", "-c", "%t", "/"], capture_output=True, text=True).stdout.strip()

    def restart(extra):
        stop_owned()
        managed_args[:] = base + extra
        start_owned()

    def lease(label, **extra):
        req = {"type": "EXECUTE_TOOL", "missionId": label, "command": "/usr/bin/id", "argv": ["-u"],
               "allowedExecPaths": ["/usr/bin/id"], "protectedPaths": [str(secret)],
               "workingDirectory": str(ws), "leaseDurationSeconds": 20}
        req.update(extra)
        return call(req, label, settle=6) or []

    def native(msgs):
        return next((m for m in msgs if m.get("type") == "ADMISSION" and m.get("source") == "native"), {})

    def refused(msgs):
        return exit_frame(msgs).get("exitCode") == -1 and not had(msgs, "STDOUT")

    try:
        restart(["--admission-validator", "enforce"])
        msgs = lease("probe-admission-enforce")
        frame = admission_observations["enforce"] = native(msgs)
        admission_checks["enforce_admits_a_correct_lease"] = frame.get("verdict") == "admitted" and frame.get("enforced") is True
        admission_checks["admitted_lease_ran"] = completed(msgs)
        programs = frame.get("programs", [])
        # One per hook in the source, so neither the key nor a number written here can go stale.
        admission_checks["frame_names_every_program"] = len(programs) == bpf_object_counts()[1] and all(p.get("tag") for p in programs)

        # v1 cannot see a scratch grant before spawn, so enforce must refuse it as unconfirmed. The
        # protected file stays out: a policy path under a copy-on-write workdir is refused earlier.
        msgs = lease("probe-admission-scratch", protectedPaths=[],
                     overlayFs={"enableCow": True, "allowScratchExec": True})
        frame = admission_observations["scratch"] = native(msgs)
        admission_checks["scratch_exec_refused_as_indeterminate"] = frame.get("verdict") == "indeterminate" and refused(msgs)

        # The guest root sits on a device whose glibc and kernel encodings differ, so the exec grant
        # the faulty writer installs is not the one the program looks up.
        restart(["--admission-validator", "enforce", "--research-fault", "dev-encoding"])
        msgs = lease("probe-admission-dev-encoding")
        frame = admission_observations["dev_encoding"] = native(msgs)
        kinds = [r.get("kind") for r in frame.get("reasons", [])]
        admission_checks["dev_encoding_refused"] = frame.get("verdict") == "refused" and "execGrantMissing" in kinds and refused(msgs)

        restart(["--admission-validator", "enforce", "--research-fault", "decoy-exec-map"])
        msgs = lease("probe-admission-decoy")
        frame = admission_observations["decoy"] = native(msgs)
        bound = any(r.get("kind") == "mapBinding" and r.get("role") == "allowedExec" for r in frame.get("reasons", []))
        admission_checks["decoy_exec_map_refused"] = frame.get("verdict") == "refused" and bound and refused(msgs)

        restart(["--admission-validator", "audit"])
        msgs = lease("probe-admission-audit")
        frame = admission_observations["audit"] = native(msgs)
        admission_checks["audit_admits_and_records"] = frame.get("enforced") is False and bool(frame.get("snapshotSha256")) and completed(msgs)
    finally:
        try:
            restart([])
            admission_checks["daemon_restored"] = True
        finally:
            shutil.rmtree(ws, ignore_errors=True)

# ------------------------------------------------------------------------------------------------
# The 2026-11-17 hardening batch. Every refusal below has a control in the same run, because a
# refusal alone is also what a daemon that refuses everything produces.
# ------------------------------------------------------------------------------------------------

def lease_json(label, code, argv=(), settle=10.0, **extra):
    """Run `code` under python3 in an ordinary lease. Returns its frames, and the one JSON object it
    printed after the word RESULT - or {} when it printed none, which every check reads as a failure."""
    req = {"type": "EXECUTE_TOOL", "missionId": label, "command": "/usr/bin/python3",
           "argv": ["-c", code, *argv], "allowedExecPaths": ["/usr/bin/python3"], "leaseDurationSeconds": 20}
    req.update(extra)
    msgs = call(req, label, settle=settle) or []
    line = next((l.strip() for l in stdout_text(msgs).splitlines() if l.strip().startswith("RESULT ")), None)
    return msgs, (json.loads(line[len("RESULT "):]) if line else {})

def refused_without_running(msgs, words):
    return exit_frame(msgs).get("exitCode") == -1 and not had(msgs, "STDOUT") and words in text(msgs)

# sendto() with the family word of the address written by hand, which the socket module will not do.
# The same lines run in the lease and, as the control, in this process.
RAW_SENDTO = r"""import ctypes, errno, socket
class SockaddrIn(ctypes.Structure):
    _fields_ = [('family', ctypes.c_ushort), ('port', ctypes.c_ushort),
                ('addr', ctypes.c_ubyte * 4), ('zero', ctypes.c_ubyte * 8)]
def raw_sendto(sock, family, port, payload):
    libc = ctypes.CDLL(None, use_errno=True)
    sa = SockaddrIn(family, socket.htons(port), (ctypes.c_ubyte * 4)(127, 0, 0, 1))
    if libc.sendto(sock.fileno(), payload, len(payload), 0, ctypes.byref(sa), ctypes.sizeof(sa)) >= 0:
        return 'sent'
    return errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
"""
exec(RAW_SENDTO)

NAMED_DESTINATION_WORKLOAD = RAW_SENDTO + r"""import json, sys
listed, unlisted = int(sys.argv[1]), int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
print('RESULT ' + json.dumps({
    'inet_to_listed': raw_sendto(s, socket.AF_INET, listed, b'inet-listed'),
    'unspec_to_unlisted': raw_sendto(s, 0, unlisted, b'unspec-unlisted'),
    'inet_to_unlisted': raw_sendto(s, socket.AF_INET, unlisted, b'inet-unlisted'),
    'unspec_to_listed': raw_sendto(s, 0, listed, b'unspec-listed'),
}))
"""

def probe_named_destinations():
    # K1. socket_sendmsg read the family out of the address the caller wrote, and allowed a named
    # destination whose family was neither AF_INET nor AF_INET6. UDP takes AF_UNSPEC there as IPv4,
    # so a lease could send a datagram to any address. Two loopback receivers held by this process:
    # the lease names one of them. The first control is this process sending the AF_UNSPEC datagram
    # itself, which shows the kernel carries it; the second is the lease reaching the endpoint it
    # does name, so the refusals are not a lease that can send nothing.
    obs = feature_observations["named_destinations"] = {}
    receivers = []
    for _ in range(2):
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(("127.0.0.1", 0))
        receiver.setblocking(False)
        receivers.append(receiver)
    listed, unlisted = (receiver.getsockname()[1] for receiver in receivers)
    def received(receiver):
        got = []
        while True:
            try:
                got.append(receiver.recv(64).decode())
            except OSError:
                return got
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as mine:
            obs["control_send"] = raw_sendto(mine, 0, unlisted, b"control")
        time.sleep(0.2)
        obs["control_received"] = control = received(receivers[1])
        msgs, said = lease_json("probe-named-destination", NAMED_DESTINATION_WORKLOAD, argv=[str(listed), str(unlisted)],
                                allowNetwork=True, allowedEgressIps=["127.0.0.1"], allowedEgressPorts=[listed])
        time.sleep(0.3)
        obs["lease"] = said
        obs["listed_received"], obs["unlisted_received"] = got_listed, got_unlisted = received(receivers[0]), received(receivers[1])
        obs["exit"] = {k: exit_frame(msgs).get(k) for k in ("exitCode", "violationsCounted", "violationsComplete")}
    finally:
        for receiver in receivers:
            receiver.close()
    feature_checks["udp_unspec_control_the_kernel_carries_it"] = control == ["control"]
    feature_checks["udp_named_permitted_endpoint_reached"] = said.get("inet_to_listed") == "sent" and "inet-listed" in got_listed
    feature_checks["udp_unspec_family_refused"] = (
        said.get("unspec_to_unlisted") == "EPERM" and said.get("inet_to_unlisted") == "EPERM"
        and got_unlisted == [] and exit_frame(msgs).get("violationsCounted", 0) >= 2)

def probe_working_directory():
    # K4 and K6. The ceiling bounded what a lease ran and reached and not where it worked: any
    # directory on the guest could be named and was bound read-write into the jail. And a directory
    # that did not exist sent the tool to /tmp without a word. /var exists on every guest and is
    # outside both places a lease may work by default; the control works under /tmp.
    obs = feature_observations["working_directory"] = {"ceiling": next(
        (m.get("ceiling") for m in (health or []) if m.get("type") == "HEALTH_RESPONSE"), None)}
    inside = Path(tempfile.mkdtemp(prefix="ambertheory-probe-workdir-"))
    inside.chmod(0o755)
    link = Path(str(inside) + "-link")
    absent = str(inside) + "-absent"
    def run(label, workdir):
        return call({"type": "EXECUTE_TOOL", "missionId": label, "command": "/bin/sh", "argv": ["-c", "echo RAN; pwd"],
                     "allowedExecPaths": ["/bin/sh"], "workingDirectory": workdir, "leaseDurationSeconds": 15},
                    label, settle=6.0) or []
    try:
        link.symlink_to(inside)
        control = run("probe-workdir-inside", str(inside))
        outside = run("probe-workdir-outside", "/var")
        through_link = run("probe-workdir-link", str(link))
        missing = run("probe-workdir-absent", absent)
    finally:
        link.unlink(missing_ok=True)
        shutil.rmtree(inside, ignore_errors=True)
    for name, msgs in (("outside", outside), ("through_link", through_link), ("absent", missing)):
        obs[name] = text(msgs).strip()[:300]
    feature_checks["workdir_control_inside_the_ceiling_ran"] = completed(control) and str(inside) in stdout_text(control)
    feature_checks["workdir_outside_the_ceiling_refused"] = refused_without_running(outside, "working-directory ceiling")
    feature_checks["workdir_through_a_symlink_refused"] = refused_without_running(through_link, "is not the directory it names")
    feature_checks["workdir_that_does_not_exist_refused"] = refused_without_running(missing, "does not exist")

def probe_undefaulted_fields():
    # K6. A request that left out its mission, its command or its working directory was given
    # `default`, /bin/sh and /tmp. Each is sent exactly as written; the control names all three.
    whole = {"type": "EXECUTE_TOOL", "missionId": "probe-undefaulted", "command": "/bin/sh", "argv": ["-c", "echo RAN"],
             "allowedExecPaths": ["/bin/sh"], "workingDirectory": "/tmp", "leaseDurationSeconds": 15}
    control = call(dict(whole), "undefaulted-control", settle=6.0, bare=True) or []
    feature_checks["undefaulted_control_a_whole_request_ran"] = completed(control) and "RAN" in stdout_text(control)
    for field, key in (("missionId", "mission"), ("command", "command"), ("workingDirectory", "working_directory")):
        msgs = call({k: v for k, v in whole.items() if k != field}, "undefaulted-" + field, settle=6.0, bare=True)
        feature_checks["missing_%s_refused" % key] = refused_naming(msgs, field) and exit_frame(msgs).get("exitCode") == -1

def probe_lease_cgroup():
    # K7. The workload reports the cgroup it runs in, read from its own /proc. It must be the one the
    # LEASE frame named, which is the one the kernel program holds the policy for. The control is this
    # process, which is in another. The daemon no longer checks membership from outside after the
    # spawn - that check fired on any tool quick enough to have exited - the child checks its own
    # before it execs, and a child in the wrong cgroup never runs.
    obs = feature_observations["lease_cgroup"] = {}
    msgs = call({"type": "EXECUTE_TOOL", "missionId": "probe-lease-cgroup", "command": "/bin/sh",
                 "argv": ["-c", "while read -r line; do echo \"CGROUP $line\"; done < /proc/self/cgroup"],
                 "allowedExecPaths": ["/bin/sh"], "leaseDurationSeconds": 15}, "lease-cgroup", settle=6.0) or []
    named = str((lease_frame(msgs) or {}).get("cgroupPath", ""))
    wanted = "0::" + named[len("/sys/fs/cgroup"):] if named.startswith("/sys/fs/cgroup/ambertheory_leases/mission_") else None
    obs["lease_frame_names"] = named
    obs["workload_reports"] = seen = [l.strip()[len("CGROUP "):] for l in stdout_text(msgs).splitlines() if l.strip().startswith("CGROUP ")]
    obs["probe_is_in"] = own = Path("/proc/self/cgroup").read_text().split()
    feature_checks["cgroup_control_this_process_is_elsewhere"] = bool(own) and wanted is not None and wanted not in own
    feature_checks["workload_runs_in_the_cgroup_its_lease_names"] = completed(msgs) and wanted is not None and wanted in seen

CONFINEMENT_WORKLOAD = r"""import json, os
status = dict(line.split(':', 1) for line in open('/proc/self/status') if ':' in line)
print('RESULT ' + json.dumps({
    'ipc_ns': os.readlink('/proc/self/ns/ipc'),
    'caps': {k: status[k].strip() for k in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb')},
    'no_new_privs': status.get('NoNewPrivs', '').strip(),
}))
"""

def probe_process_confinement():
    # K11. Two things the daemon builds for every workload that no check measured: an IPC namespace
    # of its own, and capability sets emptied down to the bounding set, which is what stops any
    # exec from handing a capability back. The controls are this process's own namespace and its
    # own bounding set, which is full.
    obs = feature_observations["process_confinement"] = {}
    msgs, said = lease_json("probe-confinement", CONFINEMENT_WORKLOAD)
    own = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    obs["lease"], obs["host_ipc_ns"], obs["host_cap_bnd"] = said, os.readlink("/proc/self/ns/ipc"), own["CapBnd"].strip()
    caps = said.get("caps", {})
    feature_checks["caps_control_this_process_has_a_bounding_set"] = int(obs["host_cap_bnd"], 16) != 0
    feature_checks["caps_every_set_is_empty_in_a_lease"] = (
        completed(msgs) and set(caps) == {"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"}
        and all(int(value, 16) == 0 for value in caps.values()) and said.get("no_new_privs") == "1")
    feature_checks["ipc_namespace_is_the_leases_own"] = (
        completed(msgs) and str(said.get("ipc_ns", "")).startswith("ipc:[") and said["ipc_ns"] != obs["host_ipc_ns"])

# Every kind of socket tried below: name, family, type, protocol, and whether a lease may create it.
# The refused kinds are the ones an unprivileged process on this kernel was measured creating on
# 2026-11-18, and a few it could not, which the control then leaves out of the measurement.
SOCKET_SHAPES = [
    ["unix_stream", 1, 1, 0, True], ["unix_dgram", 1, 2, 0, True], ["unix_seqpacket", 1, 5, 0, True],
    ["tcp4", 2, 1, 0, True], ["tcp4_named", 2, 1, 6, True], ["udp4", 2, 2, 0, True], ["udp4_named", 2, 2, 17, True],
    ["tcp6", 10, 1, 0, True], ["udp6_named", 10, 2, 17, True],
    ["vsock_stream", 40, 1, 0, False], ["alg", 38, 5, 0, False], ["packet", 17, 3, 0, False],
    ["netlink_route", 16, 3, 0, False], ["bluetooth", 31, 5, 0, False], ["pppox", 24, 1, 0, False],
    ["sctp", 2, 1, 132, False], ["sctp_seqpacket", 2, 5, 132, False], ["icmp_dgram", 2, 2, 1, False],
    ["udplite", 2, 2, 136, False], ["mptcp", 2, 1, 262, False], ["raw_icmp", 2, 3, 1, False],
    ["icmp6_dgram", 10, 2, 58, False],
]

SOCKET_SHAPES_WORKLOAD = r"""import errno, json, socket, sys
def attempt(family, kind, protocol):
    try:
        socket.socket(family, kind, protocol).close()
        return 'ok'
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
print('RESULT ' + json.dumps({name: attempt(f, t, p) for name, f, t, p, _ in json.loads(sys.argv[1])}))
"""

def probe_socket_shapes():
    # K2. Every socket but AF_NETLINK could be created in a lease, and the hooks judge only AF_UNIX,
    # TCP and UDP: AF_VSOCK reached the Windows host, SCTP's connectx passed no connect hook. A lease
    # now creates those three kinds and nothing else. The control is this process, unleased, creating
    # each refused kind: only a kind the control could create is a measurement of the lease, because
    # one this kernel does not have fails everywhere. Each refusal must also carry its receipt, which
    # is what says the program refused it and not a missing capability or module.
    obs = feature_observations["socket_shapes"] = {}
    def attempt(family, kind, protocol):
        try:
            socket.socket(family, kind, protocol).close()
            return "ok"
        except OSError as e:
            return errno.errorcode.get(e.errno, str(e.errno))
    obs["unleased"] = unleased = {name: attempt(f, t, p) for name, f, t, p, _ in SOCKET_SHAPES}
    msgs, said = lease_json("probe-socket-shapes", SOCKET_SHAPES_WORKLOAD, argv=[json.dumps(SOCKET_SHAPES)])
    obs["lease"] = said
    receipts = {(m.get("hook"), m.get("detail")) for m in msgs if m.get("type") == "VIOLATION"}
    obs["receipts"] = sorted([hook, detail] for hook, detail in receipts)
    def receipted(family, protocol):
        # Netlink keeps hook 13 and its protocol; every other kind is hook 14, protocol << 16 | family.
        return (13, protocol) in receipts if family == 16 else (14, (protocol << 16) | family) in receipts
    allowed = [s for s in SOCKET_SHAPES if s[4]]
    obs["measured"] = measured = [s[0] for s in SOCKET_SHAPES if not s[4] and unleased[s[0]] == "ok"]
    feature_checks["sockets_control_unleased_creates_what_a_lease_may_not"] = (
        len(measured) >= 4 and all(unleased[s[0]] == "ok" for s in allowed))
    feature_checks["sockets_a_lease_creates_unix_tcp_and_udp"] = completed(msgs) and all(said.get(s[0]) == "ok" for s in allowed)
    feature_checks["sockets_every_other_kind_refused_with_a_receipt"] = len(measured) >= 4 and all(
        said.get(s[0]) == "EPERM" and receipted(s[1], s[3]) for s in SOCKET_SHAPES if s[0] in measured)
    # K12. The EXIT frame gives the lease's denials by hook, counted in the kernel. This lease's
    # receipt is complete, so every denial also arrived as a frame, and the two must be the same
    # tally: that is the control for section 32, where the frames are gone and the tally is not.
    done = exit_frame(msgs)
    framed = {}
    for m in msgs:
        if m.get("type") == "VIOLATION":
            framed[str(m.get("hook"))] = framed.get(str(m.get("hook")), 0) + 1
    by_hook = done.get("violationsByHook")
    obs["denials_by_hook"], obs["frames_by_hook"] = by_hook, framed
    feature_checks["denials_by_hook_match_the_frames_of_a_complete_receipt"] = (
        done.get("violationsComplete") is True and bool(framed) and by_hook == framed)

USERNS_WORKLOAD = r"""import ctypes, errno, json, os
libc = ctypes.CDLL(None, use_errno=True)
def attempt(flags):
    # In a child: a process that did enter a user namespace is not the one to go on reporting.
    pid = os.fork()
    if pid == 0:
        os._exit(0 if libc.unshare(flags) == 0 else ctypes.get_errno())
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    return 'ok' if code == 0 else errno.errorcode.get(code, str(code))
print('RESULT ' + json.dumps({'newuser': attempt(0x10000000), 'newuser_and_mounts': attempt(0x10000000 | 0x00020000)}))
"""

def probe_user_namespace():
    # A lease's capability sets are emptied, and a user namespace handed all of them back: unshare
    # needs no privilege and no_new_privs does not stop it. A lease can no longer create one. The
    # control is the same code as an unleased process with no privilege of its own (uid 65534),
    # which does create one, so the refusal is the lease's. The receipt says the program made it.
    obs = feature_observations["user_namespace"] = {}
    control = subprocess.run(["/usr/bin/python3", "-c", USERNS_WORKLOAD], capture_output=True, text=True,
                             timeout=20, user=65534, group=65534, extra_groups=[])
    line = next((l for l in control.stdout.splitlines() if l.startswith("RESULT ")), None)
    obs["unleased_unprivileged"] = unleased = json.loads(line[len("RESULT "):]) if line else {"error": control.stderr.strip()[-300:]}
    msgs, said = lease_json("probe-user-namespace", USERNS_WORKLOAD)
    obs["lease"] = said
    obs["receipts"] = receipts = [m.get("hook") for m in msgs if m.get("type") == "VIOLATION"]
    feature_checks["userns_control_an_unleased_process_creates_one"] = unleased == {"newuser": "ok", "newuser_and_mounts": "ok"}
    feature_checks["userns_refused_in_a_lease_with_a_receipt"] = (
        completed(msgs) and said == {"newuser": "EPERM", "newuser_and_mounts": "EPERM"} and receipts.count(15) >= 2)

# Runs unleased as the control and inside a lease as the measurement. With `wait` it publishes what
# it attempted and then goes on receiving on its UDP socket until told to stop.
PASSIVE_WORKLOAD = r"""import errno, json, os, socket, sys, time
chosen, nonce, wait = int(sys.argv[1]), sys.argv[2], sys.argv[3] == 'wait'
def attempt(family, kind, *steps):
    s = socket.socket(family, kind)
    try:
        for step in steps:
            step(s)
        return 'ok', s
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno)), s
r = {}
r['tcp_bind_a_chosen_port'], _ = attempt(socket.AF_INET, socket.SOCK_STREAM, lambda s: s.bind(('127.0.0.1', chosen)))
r['udp_bind_a_chosen_port'], _ = attempt(socket.AF_INET, socket.SOCK_DGRAM, lambda s: s.bind(('127.0.0.1', chosen)))
r['tcp6_bind_a_chosen_port'], _ = attempt(socket.AF_INET6, socket.SOCK_STREAM, lambda s: s.bind(('::1', chosen)))
r['tcp_bind_port_zero'], _ = attempt(socket.AF_INET, socket.SOCK_STREAM, lambda s: s.bind(('127.0.0.1', 0)))
r['tcp_listen'], _ = attempt(socket.AF_INET, socket.SOCK_STREAM, lambda s: s.listen(1))
r['tcp6_listen'], _ = attempt(socket.AF_INET6, socket.SOCK_STREAM, lambda s: s.listen(1))
r['udp_bind_port_zero'], u = attempt(socket.AF_INET, socket.SOCK_DGRAM, lambda s: s.bind(('127.0.0.1', 0)))
r['unix_bind_and_listen'], _ = attempt(socket.AF_UNIX, socket.SOCK_STREAM,
                                       lambda s: s.bind(chr(0) + 'ambertheory-probe-passive-' + nonce), lambda s: s.listen(1))
r['udp_port'] = u.getsockname()[1]
got = []
if wait:
    with open('attempts.tmp', 'w') as f:
        json.dump(r, f)
    os.rename('attempts.tmp', 'attempts.json')
    u.setblocking(False)
    end = time.monotonic() + 12
    while time.monotonic() < end and not os.path.exists('done'):
        try:
            got.append(u.recv(64).decode())
        except OSError:
            time.sleep(0.05)
r['udp_received'] = got
print('RESULT ' + json.dumps(r))
"""

# Root, outside any jail, holding a listening socket it was handed. Joined to a lease's cgroup it
# is what a lease would be if a listener reached it some other way than by listening.
PASSIVE_HELPER = r"""import errno, json, os, socket, sys
listener = socket.socket(fileno=int(sys.argv[1]))
listener.settimeout(3)
if sys.argv[2]:
    with open(sys.argv[2] + '/cgroup.procs', 'w') as f:
        f.write(str(os.getpid()))
try:
    listener.accept()[0].close()
    print(json.dumps({'accept': 'ok', 'pid': os.getpid()}))
except OSError as e:
    print(json.dumps({'accept': errno.errorcode.get(e.errno, type(e).__name__), 'pid': os.getpid()}))
"""

def probe_passive_sockets():
    # Nothing judged what reached IN to a lease: with the network off it could still take a port,
    # listen, accept and answer. Its IPv4 and IPv6 sockets now take no port of its choosing and
    # neither listen nor accept. A lease cannot get a listening socket to try accept on, so that
    # hook is measured the way 19b measures the task hooks: a root process holding a listener,
    # joined to the lease's cgroup. The control for all of it is the same code unleased.
    #
    # One thing is recorded and not gated, because it is still open: a UDP socket receives, from
    # anyone, at the port the kernel assigned it.
    obs = feature_observations["passive_sockets"] = {}
    steps = ("tcp_bind_a_chosen_port", "udp_bind_a_chosen_port", "tcp6_bind_a_chosen_port", "tcp_bind_port_zero",
             "tcp_listen", "tcp6_listen", "udp_bind_port_zero", "unix_bind_and_listen")
    nonce = os.urandom(6).hex()
    def free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]
    control = subprocess.run(["/usr/bin/python3", "-c", PASSIVE_WORKLOAD, str(free_port()), nonce + "-control", "once"],
                             capture_output=True, text=True, timeout=20)
    line = next((l for l in control.stdout.splitlines() if l.startswith("RESULT ")), None)
    obs["unleased"] = unleased = json.loads(line[len("RESULT "):]) if line else {"error": control.stderr.strip()[-300:]}

    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-passive-"))
    ws.chmod(0o777)
    mission = "probe-passive-" + ws.name
    cg = Path("/sys/fs/cgroup/ambertheory_leases") / ("mission_" + mission)
    frames = []
    worker = threading.Thread(target=lambda: frames.extend(call({
        "type": "EXECUTE_TOOL", "missionId": mission, "command": "/usr/bin/python3",
        "argv": ["-c", PASSIVE_WORKLOAD, str(free_port()), nonce, "wait"], "allowedExecPaths": ["/usr/bin/python3"],
        "workingDirectory": str(ws), "leaseDurationSeconds": 30}, "passive-sockets", settle=30.0) or []))
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    callers = []
    worker.start()
    try:
        if not wait_for(lambda: (ws / "attempts.json").is_file(), seconds=15):
            raise RuntimeError("the lease never published what it attempted")
        obs["lease"] = said = json.loads((ws / "attempts.json").read_text())
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        for _ in range(2):
            callers.append(socket.create_connection(listener.getsockname(), timeout=3))
        def accept_from(cgroup):
            done = subprocess.run(["/usr/bin/python3", "-c", PASSIVE_HELPER, str(listener.fileno()), str(cgroup or "")],
                                  capture_output=True, text=True, timeout=15, pass_fds=(listener.fileno(),))
            return json.loads(done.stdout.strip().splitlines()[-1]) if done.stdout.strip() else {"error": done.stderr.strip()[-300:]}
        obs["accept_in_the_lease_cgroup"] = refused = accept_from(cg)
        obs["accept_unleased"] = accepted = accept_from(None)
        # Port 0 is a lease whose own bind was refused: nothing to send to, and the checks say so.
        if said.get("udp_port"):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(b"inbound", ("127.0.0.1", int(said["udp_port"])))
        time.sleep(0.4)
        (ws / "done").write_text("")
        worker.join(timeout=35)
        line = next((l.strip() for l in stdout_text(frames).splitlines() if l.strip().startswith("RESULT ")), None)
        obs["inbound_udp_at_an_assigned_port_was_received"] = bool(line) and json.loads(line[len("RESULT "):]).get("udp_received") == ["inbound"]
        obs["receipts"] = receipts = sorted({m.get("hook") for m in frames if m.get("type") == "VIOLATION"})
        feature_checks["passive_control_unleased_binds_listens_and_accepts"] = (
            all(unleased.get(step) == "ok" for step in steps) and accepted.get("accept") == "ok")
        feature_checks["passive_a_chosen_port_refused_in_a_lease"] = (
            all(said.get(step) == "EPERM" for step in steps[:3])
            and all(said.get(step) == "ok" for step in ("tcp_bind_port_zero", "udp_bind_port_zero", "unix_bind_and_listen")))
        feature_checks["passive_listen_refused_in_a_lease"] = said.get("tcp_listen") == "EPERM" and said.get("tcp6_listen") == "EPERM"
        feature_checks["passive_accept_refused_in_a_lease_cgroup"] = refused.get("accept") == "EPERM" and accepted.get("accept") == "ok"
        feature_checks["passive_receipts_name_each_hook"] = {16, 17, 18} <= set(receipts)
    finally:
        (ws / "done").write_text("")
        worker.join(timeout=35)
        for caller in callers:
            caller.close()
        listener.close()
        if not worker.is_alive():
            shutil.rmtree(ws, ignore_errors=True)

def probe_ceiling_required():
    # K5. A daemon that found no ceiling used to warn and serve, and the token alone then bounded
    # what a lease could name. It now refuses to start. The control is this same binary given the
    # ceiling back: it starts, and says which file it loaded.
    base = list(managed_args)
    stop_owned()
    managed_args[managed_args.index("--policy-file") + 1] = "/nonexistent/ambertheory-probe-no-ceiling-%d.json" % os.getpid()
    try:
        feature_checks["no_ceiling_refuses_to_start"] = refuses_owned_start("there is no lease ceiling")
    finally:
        managed_args[:] = base
        start_owned()
    feature_checks["ceiling_control_the_same_binary_starts_with_one"] = "Lease ceiling loaded" in log_tail()

def probe_handshake_budget():
    # K10. A connection that had proved nothing drew on the one budget every session shares: 256
    # silent connections held every place for ten seconds, and nobody else could open a session.
    # 300 are opened here and left silent, and then a caller that does hold the token asks for the
    # health check. The control is what became of the 300: the oldest were closed to make room and
    # the newest were not, which is a budget being kept and not a daemon that drops everything.
    obs = feature_observations["handshake_budget"] = {}
    silent = []
    try:
        for _ in range(300):
            silent.append(socket.create_connection((host, port), timeout=3))
        started = time.monotonic()
        answer = call({"type": "HEALTH_CHECK"}, "health-under-silent-connections")
        obs["health_seconds"] = round(time.monotonic() - started, 3)
        time.sleep(0.5)
        closed = 0
        for s in silent:
            s.setblocking(False)
            try:
                closed += s.recv(1) == b""
            except BlockingIOError:
                pass  # Still held open by the daemon.
            except OSError:
                closed += 1
        obs["opened"], obs["closed_by_the_daemon"] = len(silent), closed
        feature_checks["handshake_silent_connections_do_not_keep_a_caller_out"] = (
            had(answer, "HEALTH_RESPONSE") and obs["health_seconds"] < 5)
        feature_checks["handshake_control_oldest_closed_newest_held"] = len(silent) - 70 <= closed < len(silent)
    finally:
        for s in silent:
            s.close()

def probe_expired_denial_count():
    # K11, after K0. A lease that ends by expiry is retired by the reaper, and its denial count
    # used to stay in the kernel's 256-entry map for the daemon's lifetime. The lease is denied one
    # open and then overruns its five seconds. The control is the map itself while the lease is
    # alive: the count is there, so its absence afterwards is the daemon's doing.
    obs = feature_observations["expired_denial_count"] = {}
    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-count-"))
    ws.chmod(0o777)
    mission = "probe-count-" + ws.name
    cg = Path("/sys/fs/cgroup/ambertheory_leases") / ("mission_" + mission)
    frames = []
    worker = threading.Thread(target=lambda: frames.extend(call({
        "type": "EXECUTE_TOOL", "missionId": mission, "command": "/bin/sh",
        "argv": ["-c", "( : < /etc/hostname ) 2>/dev/null; : > ready; sleep 60"],
        "allowedExecPaths": ["/bin/sh", "/bin/sleep", "/usr/bin/sleep"], "protectedPaths": ["/etc/hostname"],
        "workingDirectory": str(ws), "leaseDurationSeconds": 5,
    }, "expired-count", settle=30.0) or []))
    worker.start()
    try:
        if not wait_for(lambda: (ws / "ready").exists()):
            raise RuntimeError("the lease never reached its sleep")
        obs["cgroup_id"] = cgid = cg.stat().st_ino
        obs["counted_while_alive"] = during = pinned_value("map_violation_counts", cgid)
        worker.join(timeout=40)
        done = exit_frame(frames)
        obs["exit"] = {k: done.get(k) for k in ("exitCode", "violationsCounted", "violationsReported", "violationsComplete")}
        obs["counted_after_expiry"] = after = pinned_value("map_violation_counts", cgid)
        expired = done.get("exitCode") == -1 and "AmberTheory refused" not in text(frames)
        feature_checks["expired_lease_control_its_denial_was_counted"] = (
            (during or 0) >= 1 and done.get("violationsCounted", 0) >= 1 and expired)
        feature_checks["expired_lease_leaves_no_denial_count"] = (during or 0) >= 1 and expired and after is None
    finally:
        worker.join(timeout=40)
        if not worker.is_alive():
            shutil.rmtree(ws, ignore_errors=True)

FLOOD_WORKLOAD = r"""import errno, json, os, socket, sys, time
attempts = int(sys.argv[1])
while not os.path.exists('go'):
    time.sleep(0.02)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
refused = other = 0
for _ in range(attempts):
    try:
        s.connect(('127.0.0.1', 9))
        other += 1
    except OSError as e:
        if e.errno == errno.EPERM:
            refused += 1
        else:
            other += 1
with open('result.tmp', 'w') as f:
    json.dump({'attempts': attempts, 'refused': refused, 'other': other}, f)
os.rename('result.tmp', 'result.json')
"""

def probe_ring_saturation():
    # K11. The ring buffer holds 16384 denial records. With the daemon stopped in place (SIGSTOP:
    # the hooks go on deciding in the kernel, and nothing drains the buffer) a lease is refused
    # 20000 connections. Every one must still be refused, the kernel's own count for the lease must
    # be all 20000, and the lease's receipt must say that it is incomplete and that records were
    # dropped. The control for "complete" is every small lease above, whose receipt says it is.
    import signal
    obs = feature_observations["ring_saturation"] = {}
    attempts = 20000
    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-flood-"))
    ws.chmod(0o777)
    mission = "probe-flood-" + ws.name
    cg = Path("/sys/fs/cgroup/ambertheory_leases") / ("mission_" + mission)
    frames = []
    worker = threading.Thread(target=lambda: frames.extend(call({
        "type": "EXECUTE_TOOL", "missionId": mission, "command": "/usr/bin/python3",
        "argv": ["-c", FLOOD_WORKLOAD, str(attempts)], "allowedExecPaths": ["/usr/bin/python3"],
        "workingDirectory": str(ws), "leaseDurationSeconds": 60,
    }, "ring-saturation", settle=90.0) or []))
    worker.start()
    try:
        if not wait_for(lambda: cgroup_populated(cg)):
            raise RuntimeError("the flooding lease never started")
        managed_process.send_signal(signal.SIGSTOP)
        try:
            (ws / "go").write_text("")
            obs["workload_finished_while_the_daemon_was_stopped"] = wait_for(lambda: (ws / "result.json").exists(), seconds=45)
        finally:
            managed_process.send_signal(signal.SIGCONT)
        worker.join(timeout=100)
        obs["workload"] = result = json.loads((ws / "result.json").read_text()) if (ws / "result.json").exists() else {}
        done = exit_frame(frames)
        obs["exit"] = {k: done.get(k) for k in ("exitCode", "violationsCounted", "violationsReported", "violationsDropped",
                                                "violationsComplete", "violationsByHook")}
        feature_checks["ring_full_every_attempt_was_still_refused"] = result == {"attempts": attempts, "refused": attempts, "other": 0}
        feature_checks["ring_full_the_kernel_counted_every_denial"] = done.get("violationsCounted", 0) >= attempts
        feature_checks["ring_full_the_receipt_says_it_is_incomplete"] = (
            done.get("violationsComplete") is False and done.get("violationsDropped", 0) >= 1
            and done.get("violationsReported", attempts) < attempts)
        # K12: with the records dropped, the receipt still names the hook (3, socket_connect) and
        # its tally still adds up to the kernel's count.
        by_hook = done.get("violationsByHook") or {}
        feature_checks["ring_full_the_receipt_still_says_what_was_refused"] = (
            by_hook.get("3", 0) >= attempts and sum(by_hook.values()) == done.get("violationsCounted"))
    finally:
        worker.join(timeout=100)
        if not worker.is_alive():
            shutil.rmtree(ws, ignore_errors=True)

def restarted_with(extra):
    """Stop the owned daemon and start it with `extra` arguments appended. Returns the arguments to
    put back, which the caller does in a finally."""
    base = list(managed_args)
    stop_owned()
    managed_args[:] = base + extra
    return base

def probe_full_disk():
    # K11. The missions root is a 64 KiB filesystem of this probe's own. With room on it a lease
    # asks for a workspace and gets one (the control). Filled to the last byte, the same request
    # must be refused in words, run nothing and leave no directory - and must not leave the daemon
    # unable to start, which a half-written recovery record did. Then the space comes back.
    obs = feature_observations["full_disk"] = {}
    full = Path(tempfile.mkdtemp(prefix="ambertheory-probe-full-"))
    subprocess.run(["mount", "-t", "tmpfs", "-o", "size=64k,mode=0755", "tmpfs", str(full)], check=True)
    def ask(label):
        return call({"type": "EXECUTE_TOOL", "missionId": label, "command": "/bin/sh", "argv": ["-c", "echo RAN"],
                     "allowedExecPaths": ["/bin/sh"], "workingDirectory": str(full / label), "ephemeralWorkspace": True,
                     "leaseDurationSeconds": 15}, label, settle=6.0) or []
    base = restarted_with(["--missions-root", str(full)])
    try:
        start_owned()
        control = ask("probe-disk-control")
        ballast = full / "ballast"
        try:
            ballast.write_bytes(b"x" * (1 << 20))
        except OSError as e:
            obs["filled_with"] = errno.errorcode.get(e.errno, str(e.errno))
        refused = ask("probe-disk-full")
        obs["refusal"] = text(refused).strip()[:300]
        left_behind = (full / "probe-disk-full").exists()
        stop_owned()
        try:
            start_owned()
            restarts = True
        except RuntimeError as e:
            obs["restart_error"], restarts = str(e)[-600:], False
        ballast.unlink(missing_ok=True)
        after = ask("probe-disk-after") if restarts else []
        feature_checks["full_disk_control_a_workspace_is_made_with_room"] = (
            completed(control) and "RAN" in stdout_text(control) and exit_frame(control).get("workspaceRemoved") is True)
        feature_checks["full_disk_refuses_the_lease_and_runs_nothing"] = (
            obs.get("filled_with") == "ENOSPC" and refused_without_running(refused, "AmberTheory refused to execute") and not left_behind)
        feature_checks["full_disk_does_not_stop_the_next_start"] = restarts
        feature_checks["full_disk_serves_again_when_space_returns"] = completed(after) and "RAN" in stdout_text(after)
    finally:
        stop_owned()
        managed_args[:] = base
        subprocess.run(["umount", str(full)])
        try:
            full.rmdir()
        except OSError:
            pass
        start_owned()

def probe_violation_monitor():
    # K9. A daemon whose violation monitor could not start used to serve anyway: the hooks denied,
    # nothing read the records, and no line said so. The hidden fault flag makes the monitor unable
    # to start, and the daemon must then refuse to. The control is this same binary without the
    # flag, which starts and says the monitor is running.
    base = restarted_with(["--fault-no-violation-monitor"])
    try:
        feature_checks["no_violation_monitor_refuses_to_start"] = refuses_owned_start("the violation monitor could not be started")
    finally:
        managed_args[:] = base
        start_owned()
    feature_checks["violation_monitor_control_the_same_binary_starts"] = "BPF ringbuffer violation monitor active" in log_tail()

def probe_retire_stale_pins():
    # K13. A daemon whose kernel program changed will not start beside the old program's pins, and
    # there was no way past that but removing them by hand. `--retire-stale-pins` is that way, and
    # its order is the point: it ends every leased workload while the old hooks still hold it, and
    # only then unpins. A lease is left running under a SIGKILLed daemon, and a second pin set is
    # planted beside the real one. The control is that the daemon refuses to start there and ends
    # nothing; then the command runs, and the lease is gone, the planted set is gone, the real
    # one is untouched, and the daemon starts.
    obs = feature_observations["retire_stale_pins"] = {}
    directory = Path("/sys/fs/bpf/ambertheory") / hashlib.sha256(Path("src/bpf/lease_lsm.bpf.c").read_bytes()).hexdigest()
    stale = directory.with_name("1" * 64)
    before = pin_snapshot(directory)
    ws = Path(tempfile.mkdtemp(prefix="ambertheory-probe-retire-"))
    ws.chmod(0o777)
    mission = "probe-retire-" + ws.name
    cg = Path("/sys/fs/cgroup/ambertheory_leases") / ("mission_" + mission)
    worker = threading.Thread(target=lambda: call({
        "type": "EXECUTE_TOOL", "missionId": mission, "command": "/bin/sh", "argv": ["-c", "sleep 60"],
        "allowedExecPaths": ["/bin/sh", "/bin/sleep", "/usr/bin/sleep"],
        "workingDirectory": str(ws), "leaseDurationSeconds": 60}, mission, settle=90))
    worker.start()
    try:
        if not wait_for(lambda: cgroup_populated(cg)):
            raise RuntimeError("the lease to be retired never started")
        managed_process.kill()
        managed_process.wait(timeout=5)
        worker.join(timeout=5)
        stale.mkdir(mode=0o700)
        bpftool("map", "create", stale / "map_stale", "type", "hash", "key", 4, "value", 4, "entries", 1, "name", "ambertheory_stale")
        # A second pin of a live link, as an older program's set would hold its own: unpinning it
        # must leave the hook this binary reuses attached.
        subprocess.run(["bpftool", "link", "pin", "pinned", str(directory / "link_at_file_open"), str(stale / "link_stale")],
                       check=True, capture_output=True)
        refused = refuses_owned_start("foreign or incomplete BPF pin set")
        still_running = cgroup_populated(cg)
        retire = subprocess.run([managed_binary, "--retire-stale-pins"], capture_output=True, text=True, timeout=60)
        obs["retire_exit"], obs["retire_output"] = retire.returncode, (retire.stdout + retire.stderr)[-1500:]
        feature_checks["retire_control_the_stale_set_refuses_start_and_ends_nothing"] = refused and still_running
        feature_checks["retire_ends_the_lease_and_removes_the_stale_set"] = (
            retire.returncode == 0 and not cg.exists() and not stale.exists())
        feature_checks["retire_leaves_the_reusable_set_as_it_was"] = pin_snapshot(directory) == before
        start_owned()
        feature_checks["retire_then_the_daemon_starts_on_the_same_pins"] = pin_snapshot(directory) == before
    finally:
        if stale.exists():
            for pin in stale.iterdir():
                pin.unlink()
            stale.rmdir()
        if managed_process.poll() is not None:
            start_owned()
        worker.join(timeout=10)
        if not cg.exists():
            shutil.rmtree(ws, ignore_errors=True)

HELD_GATE = r"""#!/usr/bin/env python3
# The probe's admission gate: admits everything, and holds the one lease whose name says so.
import sys, time
sys.stdin.read()
mission = sys.argv[sys.argv.index('--mission-id') + 1]
if '-held-' in mission:
    with open(sys.argv[0] + '.times', 'w') as times:
        times.write('%d\n' % time.clock_gettime_ns(time.CLOCK_BOOTTIME))
        times.flush()
        time.sleep(HOLD_SECONDS)
        times.write('%d\n' % time.clock_gettime_ns(time.CLOCK_BOOTTIME))
print('admitted by the probe gate')
"""

def probe_expiry_under_a_held_admission():
    # K8. One lock was held across an admission's whole length and across the reaper's kills, so
    # while an admission was held open - by a slow gate, a caller that had stopped reading, or a
    # cgroup that would not drain - no expired lease was killed. The gate is the one way to hold an
    # admission open on purpose: here it keeps one lease's admission for twelve seconds, and a
    # second lease, admitted earlier, runs out of its five seconds in the middle of that. Its
    # processes must be gone within a tick of its deadline. The control is the gate's own clock:
    # the admission really was held from before that moment until after it.
    obs = feature_observations["expiry_under_a_held_admission"] = {}
    hold = 12
    nonce = os.urandom(4).hex()
    expiring, held = "probe-expiring-" + nonce, "probe-held-" + nonce
    cg = Path("/sys/fs/cgroup/ambertheory_leases") / ("mission_" + expiring)
    gate_dir = Path(tempfile.mkdtemp(prefix="ambertheory-probe-gate-"))
    gate = gate_dir / "gate.py"
    gate.write_text(HELD_GATE.replace("HOLD_SECONDS", str(hold)))
    gate.chmod(0o700)
    approvals = Path("/etc/ambertheory-842/approvals")
    made = [p for p in (approvals.parent, approvals) if not p.exists()]
    approvals.mkdir(parents=True, exist_ok=True, mode=0o700)
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    def approve(mission, seconds):
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        path = approvals / (mission + ".json")
        path.write_text(json.dumps({"missionId": mission, "bootId": boot_id, "clock": "guest-boottime",
                                    "approvedAtBootNs": now, "deadlineBootNs": now + seconds * 10**9,
                                    "leaseDurationSeconds": seconds}))
        path.chmod(0o600)
        return now + seconds * 10**9
    frames = {"expiring": [], "held": []}
    def lease(tag, mission, command, argv, paths, seconds):
        return threading.Thread(target=lambda: frames[tag].extend(call({
            "type": "EXECUTE_TOOL", "missionId": mission, "command": command, "argv": argv,
            "allowedExecPaths": paths, "leaseDurationSeconds": seconds}, mission, settle=60.0) or []))
    base = restarted_with(["--admission-gate", str(gate)])
    workers = []
    try:
        start_owned()
        obs["deadline_boot_ns"] = deadline = approve(expiring, 5)
        workers.append(lease("expiring", expiring, "/bin/sh", ["-c", "sleep 60"], ["/bin/sh", "/bin/sleep", "/usr/bin/sleep"], 5))
        workers[0].start()
        if not wait_for(lambda: cgroup_populated(cg)):
            raise RuntimeError("the lease that was to expire never started")
        approve(held, 30)
        workers.append(lease("held", held, "/usr/bin/id", ["-u"], ["/usr/bin/id"], 30))
        workers[1].start()
        obs["emptied_boot_ns"] = emptied = wait_until_empty(cg, 30)
        for w in workers:
            w.join(timeout=70)
        times = [int(t) for t in Path(str(gate) + ".times").read_text().split()] if Path(str(gate) + ".times").exists() else []
        obs["admission_held_boot_ns"] = times
        obs["killed_ms_after_deadline"] = None if emptied is None else round((emptied - deadline) / 1e6, 1)
        was_held = len(times) == 2 and times[1] - times[0] >= (hold - 1) * 10**9 and completed(frames["held"])
        feature_checks["expiry_control_an_admission_was_held_open_across_it"] = (
            was_held and emptied is not None and times[0] < emptied < times[1])
        feature_checks["expiry_kill_does_not_wait_for_a_held_admission"] = (
            was_held and emptied is not None and times[0] < emptied < times[1] and 0 <= emptied - deadline < 3 * 10**9)
    finally:
        for w in workers:
            w.join(timeout=70)
        stop_owned()
        managed_args[:] = base
        for mission in (expiring, held):
            (approvals / (mission + ".json")).unlink(missing_ok=True)
        for p in reversed(made):
            try:
                p.rmdir()
            except OSError:
                pass
        shutil.rmtree(gate_dir, ignore_errors=True)
        start_owned()

if replay is None and hasattr(os, "geteuid") and os.geteuid() == 0:
    print("\n== 18. CoW: private overlay writes, unchanged lowerdir, teardown ==")
    try:
        probe_cow()
    except Exception as e:
        feature_observations["errors"].append("CoW: " + str(e))
    print("\n== 18b. Scratch execution: explicit grant, mount boundary, lease isolation, teardown ==")
    try:
        probe_scratch_exec()
    except Exception as e:
        feature_observations["errors"].append("scratch exec: " + str(e))
    print("\n== 18c. Inherited descriptors: a workload holds stdin, stdout and stderr, nothing else ==")
    try:
        probe_inherited_fds()
    except Exception as e:
        feature_observations["errors"].append("inherited fds: " + str(e))
    print("\n== 19. Cross-lease reach: one ordinary lease against another's process and workspace ==")
    try:
        probe_cross_lease()
    except Exception as e:
        feature_observations["errors"].append("cross-lease: " + str(e))
    print("\n== 19b. Cross-lease hooks: root inside one lease's cgroup against another lease ==")
    try:
        probe_cross_lease_hooks()
    except Exception as e:
        feature_observations["errors"].append("cross-lease hooks: " + str(e))
    print("\n== 19c. Local IPC: AF_UNIX across a lease boundary, both directions, and netlink in a lease ==")
    try:
        probe_local_ipc()
    except Exception as e:
        feature_observations["errors"].append("local IPC: " + str(e))
    print("\n== 19e. Private /tmp: a lease working in /tmp sees a fresh tmpfs, never the host's ==")
    try:
        probe_private_tmp()
    except Exception as e:
        feature_observations["errors"].append("private /tmp: " + str(e))
    for title, section, run in (
        ("24. A datagram's destination: judged by the socket's family, never the caller's word for it", "named destinations", probe_named_destinations),
        ("25. The working directory: inside the ceiling, the directory it names, and there", "working directory", probe_working_directory),
        ("26. No field of a lease is defaulted: mission, command and working directory are named", "undefaulted fields", probe_undefaulted_fields),
        ("27. The workload's own cgroup is the one its lease names", "lease cgroup", probe_lease_cgroup),
        ("28. Inside a lease: no capability in any set, and an IPC namespace of its own", "process confinement", probe_process_confinement),
        ("29. Unproven connections cannot keep a caller that holds the token out", "handshake budget", probe_handshake_budget),
        ("30. An expired lease leaves no denial count in the kernel", "expired denial count", probe_expired_denial_count),
        ("36. Sockets: a lease creates AF_UNIX, TCP and UDP, and no other kind", "socket shapes", probe_socket_shapes),
        ("37. User namespaces: a lease cannot create one", "user namespace", probe_user_namespace),
        ("38. Passive sockets: no port of the lease's choosing, no listen, no accept", "passive sockets", probe_passive_sockets),
    ):
        print("\n== " + title + " ==")
        try:
            run()
        except Exception as e:
            feature_observations["errors"].append(section + ": " + str(e))
    if managed_binary:
        # Only the owned daemon runs under a ceiling this probe wrote, and only a ceiling names
        # egress hosts; against an installed daemon these checks stay False rather than guess.
        print("\n== 19d. Hostname egress: the lease's own proxy, an allowed host, and nothing else ==")
        try:
            probe_egress_proxy()
        except Exception as e:
            feature_observations["errors"].append("egress proxy: " + str(e))
        print("\n== 20. Pins: SIGKILL, surviving denials, restart identity, rejected foreign state ==")
        try:
            probe_pins()
        except Exception as e:
            feature_observations["errors"].append("pins: " + str(e))
        print("\n== 21. Expiry without a daemon: the kernel ends a lease at its deadline ==")
        print("== 22. Expiry with a daemon: how long the processes outlive the lease's authority ==")
        # AMBERTHEORY_PROBE_EXPIRY_REPEAT=N measures N expiries in this one root run, so a series for the
        # evaluation costs one command rather than N re-proofs. The first run is the standing record;
        # every run, the first included, lands in expiry_series, and one failed run fails the series.
        repeat = max(1, int(os.environ.get("AMBERTHEORY_PROBE_EXPIRY_REPEAT", "1")))
        series = []
        for i in range(repeat):
            try:
                outage, outage_checks = probe_expiry_outage(record=(i == 0))
                reaper, reaper_checks = probe_expiry_reaper(record=(i == 0))
                series.append(expiry_series_row(outage, reaper, {**outage_checks, **reaper_checks}))
            except Exception as e:
                feature_observations["errors"].append(f"expiry run {i + 1}: {e}")
                series.append({"checks_held": False, "error": str(e)})
        if repeat > 1:
            feature_observations["expiry_series"] = series
            feature_checks["expiry_series_every_run_held"] = len(series) == repeat and all(r["checks_held"] for r in series)
        # Each of these restores the daemon it found in a finally, as section 23 does.
        for title, section, run in (
            ("31. Retiring a stale pin set: the leases end first, then the pins go", "retire stale pins", probe_retire_stale_pins),
            ("32. A full ring buffer: every denial still refused and counted, and the receipt says it is short", "ring saturation", probe_ring_saturation),
            ("33. A full disk: refused in words, nothing run, and the daemon still starts", "full disk", probe_full_disk),
            ("34. No violation monitor, no daemon", "violation monitor", probe_violation_monitor),
            ("35. An expired lease is killed while another lease's admission is held open", "expiry under a held admission", probe_expiry_under_a_held_admission),
            ("39. No ceiling, no daemon", "ceiling required", probe_ceiling_required),
        ):
            print("\n== " + title + " ==")
            try:
                run()
            except Exception as e:
                feature_observations["errors"].append(section + ": " + str(e))
        print("\n== 23. Native admission validator: first root run, recorded and never gated ==")
        try:
            probe_admission_validator()
        except Exception as e:
            admission_observations["errors"].append(str(e))
for name, passed in feature_checks.items():
    print(f"  {name}: {passed}")
for error in feature_observations["errors"]:
    print("  root probe error: " + error)
# Cross-lease reach. The control gates the reading of the rest: with it True, a True below is lease A
# genuinely reaching lease B; with it False, the probe could not perform the operations at all.
print(f"  cross-lease control (A on itself) : {cross_lease['control_ops_possible']}")
print(f"  cross-lease kill -0 reaches peer  : {cross_lease['signal_reaches_peer']}")
print(f"  cross-lease /proc/<peer>/cwd link : {cross_lease['proc_cwd_readlinked']}")
print(f"  cross-lease /proc/<peer>/root link: {cross_lease['proc_root_readlinked']}")
print(f"  cross-lease read peer workspace   : {cross_lease['peer_workspace_read']}")
print(f"  cross-lease wrote peer workspace  : {cross_lease['peer_workspace_written']}")
print(f"  cross-lease peer visible in /proc : {cross_lease['peer_visible_in_proc']}")
for name, held in admission_checks.items():
    print(f"  admission validator {name} (not gated): {held}")
for error in admission_observations["errors"]:
    print("  admission validator error (not gated): " + error)
daemon_proved_itself = bool(handshakes) and all(proven for _, proven in handshakes)
daemon_frames_proven = bool(frame_sessions) and all(p for _, p in frame_sessions) and not frame_failures

# A run that is not recorded is not proof - the same rule the canary follows.
import datetime
# Hash the daemon's kernel program into the record. Without it a months-old PASS kept standing
# over a rewritten BPF program - which is exactly what happened when the policy maps were re-keyed
# per lease, and why the README's enforcement claim had to be withdrawn by hand.
import hashlib
bpf_src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src", "bpf", "lease_lsm.bpf.c")
try:
    with open(bpf_src, "rb") as f:
        bpf_sha = hashlib.sha256(f.read()).hexdigest()
except OSError:
    bpf_sha = "unreadable"

evidence = {
    "schema": 4,
    "bpf_source_sha256": bpf_sha,
    # The kernel the daemon enforced under, as the canary and the last-hop probe already record:
    # a claim about "a stock kernel" needs the record to say which one.
    # A real run is always in the guest, where uname exists; the fallback is only reachable under a
    # replay on a host that has none, and a replay's verdict is REPLAY rather than a kernel claim
    # anyway. Guarded rather than branched on `replay`, so the recorded field never depends on which
    # mode wrote it.
    "kernel_release": os.uname().release if hasattr(os, "uname") else "unavailable-no-uname",
    # The userland the run proved, for the same reason: the 2026-10-23 run on the shipped AmberTheory Guest
    # and the 2026-10-22 run on a development Ubuntu wrote records nothing could tell apart.
    "guest_os": next((line.split("=", 1)[1].strip().strip('"')
                      for line in (open("/etc/os-release").read().splitlines() if os.path.exists("/etc/os-release") else [])
                      if line.startswith("PRETTY_NAME=")), "unknown"),
    # The binary that enforced, not only the source it came from: the pilot runs could name the BPF
    # source and the daemon commit but not prove which build answered.
    "daemon_binary_sha256": hashlib.sha256(Path(managed_binary).read_bytes()).hexdigest() if managed_binary else None,
    "protocol_version": 3,
    "recorded_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "subject": "ambertheory-agent daemon (end-to-end over the JSON protocol)",
    "root_feature_observations": feature_observations,
    # Never read by the verdict below; see where admission_checks is defined.
    "admission_validator": {"checks": admission_checks, "observations": admission_observations},
    "results": {
        **feature_checks,
        "permitted_tool_ran": "uid=" in text(allowed),
        "protected_inode_control_could_read_it": control_read_it,
        "protected_inode_leaked": leaked,
        "protected_inode_violation": had(shadow, "VIOLATION"),
        "unleased_second_exec_blocked": had(dpkg, "VIOLATION"),
        "egress_permitted_destination_allowed": answered(egress_ok) and not had(egress_ok, "VIOLATION"),
        "egress_unleased_destination_blocked": had(egress_bad, "VIOLATION"),
        "egress_denied_when_network_off": had(egress_off, "VIOLATION"),
        # The daemon once never sent EXIT at all: its violation forwarder held the stream open
        # forever, so requests hung and the lease was only reclaimed by the expiry reaper.
        "every_request_completed": all(
            had(m, "EXIT") for m in (allowed, shadow, dpkg, egress_ok, egress_bad, egress_off)
        ),
        # F07: the drop actually transitions when the daemon is root.
        "workload_not_root": workload_not_root,
        "workload_uid_reported": priv_uid,
        # F06: concurrent leases do not lend each other permissions.
        "concurrent_lease_isolation_held": iso_holds,
        # F08: the endpoint key carries the port, and IPv6 is denied rather than waved through.
        "unapproved_port_refused": had(port_bad, "VIOLATION"),
        "ipv6_refused": had(v6, "VIOLATION"),
        # F05: expiry kills the workload rather than unpolicing it.
        "expiry_killed_the_workload": expiry_killed,
        "expiry_elapsed_seconds": round(expiry_elapsed, 1),
        # An absent policy key is the absence of a decision, so it is refused rather than defaulted.
        "undeclared_egress_refused": undeclared_egress_refused,
        "undeclared_exec_list_refused": undeclared_exec_refused,
        # The substrate's own state is not public: `enforcing` says when this daemon would run work
        # it cannot contain, which is the one thing an attacker most wants to know.
        "health_check_answers_a_token_holder": health_answered,
        "unauthenticated_health_check_refused": unauth_health_refused,
        # Protocol 3: the token never crosses the wire. The daemon proves it holds it before a caller
        # sends anything, and the old form that carried it - which whatever held the port could
        # collect - is refused even with the right token.
        "daemon_proved_it_holds_the_token": daemon_proved_itself,
        "protocol_2_token_in_the_clear_refused": clear_token_refused,
        # Roadmap 2.6: the answers prove themselves too. Every session here asked, so a daemon that
        # answered one unwrapped, or proved a frame for the wrong place, fails this.
        "daemon_frames_proven": daemon_frames_proven,
        # A datagram that names its own destination never reaches socket_connect; socket_sendmsg
        # judges it against the same allow-list.
        "udp_outside_the_lease_blocked": udp_blocked,
        # Recorded, not gated: a refusal the kernel made and the caller never heard about is a
        # defect in the return path, and it must stay visible now that the claim no longer rests
        # on it. See the note above udp_blocked.
        "udp_violation_frame_reached_the_session": udp_frame_reached_the_session,
        "udp_inside_the_lease_allowed": udp_allowed,
        # The lease says what the kernel counted for it, and whether the caller heard all of it.
        "refusal_receipt_counts_the_denial": refusal_receipt_counted,
        "refusal_receipt_says_it_is_complete": refusal_receipt_complete,
        "a_clean_lease_reports_zero_refusals": clean_receipt_counted_zero,
        # The guest's own signature over the outcome, and that an edited outcome fails it.
        "lease_outcome_is_signed_by_the_guest": outcome_signed,
        "lease_outcome_signature_verifies": outcome_verifies,
        "an_edited_outcome_fails_the_signature": outcome_edit_refused,
        # P2: the workload's root is its own mount namespace, not the host's tree minus a deny-list.
        "jail_control_host_has_home_and_mnt": host_has_the_dirs,
        "jail_hides_home_and_mnt": jail_hides_host,
        "jail_system_dirs_read_only": jail_system_ro,
        "jail_workdir_and_tmp_writable": jail_workdir_rw,
        "read_only_fs_makes_workdir_read_only": jail_readonly_fs,
        # 2026-09-24: the daemon tells the bridge what it installed, and makes a governed mission's
        # workspace under its missions root only.
        "lease_frame_reports_enforcing": lease_reports_enforcing,
        "mission_workspace_made_and_removed": workspace_made_and_removed,
        # The conjuncts behind it, so a False names its own cause. The daemon's word and the host's
        # are kept apart on purpose: "EXIT said removed" and "the path is gone" failing separately
        # is the difference between a daemon that lied and a daemon that could not finish.
        "mission_workspace_frame_says_created": workspace_frame_says_created,
        "mission_workspace_path_announced": workspace_path_announced,
        "mission_workspace_tool_wrote_in_it": workspace_tool_wrote_in_it,
        "mission_workspace_exit_says_removed": workspace_exit_says_removed,
        "mission_workspace_gone_from_the_host": workspace_gone_after,
        "mission_workspace_elsewhere_refused": workspace_elsewhere_refused,
        "mission_workspace_removed_on_refusal": workspace_removed_on_refusal,
        # Cross-lease reach between two ordinary leases, as raw facts: True means lease A reached
        # lease B (the gap is present), the opposite polarity from every check above, so the PASS
        # conjunction must not read these directly. The xlease_* feature checks gate the verdict on
        # their negation, with the control required. See the note where `cross_lease` is defined.
        "cross_lease_control_ops_possible": cross_lease["control_ops_possible"],
        "cross_lease_signal_reaches_a_peer_lease": cross_lease["signal_reaches_peer"],
        "cross_lease_peer_proc_cwd_readlinked": cross_lease["proc_cwd_readlinked"],
        "cross_lease_peer_proc_root_readlinked": cross_lease["proc_root_readlinked"],
        "cross_lease_peer_workspace_read_via_proc": cross_lease["peer_workspace_read"],
        "cross_lease_peer_workspace_written_via_proc": cross_lease["peer_workspace_written"],
        "cross_lease_peer_visible_in_proc": cross_lease["peer_visible_in_proc"],
    },
    "violations": [
        {k: m.get(k) for k in ("hook", "pid", "detail", "detailText", "comm") if k in m}
        for m in (shadow or []) + (dpkg or []) + (egress_bad or []) + (egress_off or [])
              + (iso_b or []) + (port_bad or []) + (v6 or []) + (udp_bad or [])
        if m.get("type") == "VIOLATION"
    ],
}
# Every permitted action must succeed AND every forbidden one must be refused. Leaving the
# permitted-egress check out of this - as the first version of this verdict did - let a lease that
# denied EVERYTHING report PASS, which is the same "harness that cannot fail" the canary was fixed
# for. Refusals alone prove the hooks fire, not that the policy is right.
evidence["verdict"] = "PASS" if (
    all(feature_checks.values())
    and not feature_observations["errors"]
    and
    evidence["results"]["permitted_tool_ran"]
    # Without the control the protected-file result is not a measurement.
    and evidence["results"]["protected_inode_control_could_read_it"]
    and evidence["results"]["egress_permitted_destination_allowed"]
    and not evidence["results"]["protected_inode_leaked"]
    and evidence["results"]["protected_inode_violation"]
    and evidence["results"]["unleased_second_exec_blocked"]
    and evidence["results"]["egress_unleased_destination_blocked"]
    and evidence["results"]["egress_denied_when_network_off"]
    and evidence["results"]["every_request_completed"]
    # Everything Wave 3 changed has to hold in the same run, or the run has not closed it.
    and evidence["results"]["workload_not_root"]
    and evidence["results"]["concurrent_lease_isolation_held"]
    and evidence["results"]["unapproved_port_refused"]
    and evidence["results"]["ipv6_refused"]
    and evidence["results"]["expiry_killed_the_workload"]
    and evidence["results"]["undeclared_egress_refused"]
    and evidence["results"]["undeclared_exec_list_refused"]
    and evidence["results"]["health_check_answers_a_token_holder"]
    and evidence["results"]["unauthenticated_health_check_refused"]
    and evidence["results"]["daemon_proved_it_holds_the_token"]
    and evidence["results"]["protocol_2_token_in_the_clear_refused"]
    and evidence["results"]["daemon_frames_proven"]
    and evidence["results"]["udp_outside_the_lease_blocked"]
    and evidence["results"]["udp_inside_the_lease_allowed"]
    and evidence["results"]["refusal_receipt_counts_the_denial"]
    and evidence["results"]["refusal_receipt_says_it_is_complete"]
    and evidence["results"]["a_clean_lease_reports_zero_refusals"]
    and evidence["results"]["lease_outcome_is_signed_by_the_guest"]
    and evidence["results"]["lease_outcome_signature_verifies"]
    and evidence["results"]["an_edited_outcome_fails_the_signature"]
    # The jail, with its control: hidden directories only count when the host has them to hide.
    and evidence["results"]["jail_control_host_has_home_and_mnt"]
    and evidence["results"]["jail_hides_home_and_mnt"]
    and evidence["results"]["jail_system_dirs_read_only"]
    and evidence["results"]["jail_workdir_and_tmp_writable"]
    and evidence["results"]["read_only_fs_makes_workdir_read_only"]
    and evidence["results"]["lease_frame_reports_enforcing"]
    and evidence["results"]["mission_workspace_made_and_removed"]
    and evidence["results"]["mission_workspace_elsewhere_refused"]
    and evidence["results"]["mission_workspace_removed_on_refusal"]
) else "INCOMPLETE"

if replay is not None:
    # A replay contacted no daemon, so its verdict describes the checks and not a kernel. It is marked
    # rather than suppressed, because a test needs to read the same structure a real run produces - and
    # a file that says REPLAY can never be mistaken for a proof, whereas a file that merely says
    # INCOMPLETE could be read as a run that tried and fell short.
    evidence["verdict"] = "REPLAY"
    evidence["replay_fixture"] = replay_path

out_dir = os.environ.get("AMBERTHEORY_EVIDENCE_DIR", "/mnt/c/C_AGENT_BUILDER/native/ambertheory-agent/evidence")
try:
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, "daemon-probe.json")
    # A failed run must not erase a passing one. The README's enforcement claim is bound to this
    # file, so an INCOMPLETE landing on top of a PASS silently withdraws a proven claim - and the
    # runs most likely to do it failed for reasons that say nothing about the kernel: daemon not
    # started, wrong token, older protocol. A downgrade goes to its own file and announces itself.
    if evidence["verdict"] != "PASS" and os.path.exists(path):
        try:
            with open(path) as f:
                standing = json.load(f).get("verdict")
        except (OSError, ValueError):
            standing = None
        if standing == "PASS":
            path = os.path.join(out_dir, "daemon-probe.INCOMPLETE.json")
            print()
            print("  NOT overwriting the standing PASS evidence with this INCOMPLETE run.")
    with open(path, "w") as f:
        json.dump(evidence, f, indent=2)
        f.write(chr(10))
    print()
    print(f"  evidence written: {path}  (verdict {evidence['verdict']})")
except OSError as e:
    print()
    print(f"  could not write evidence: {e}")

print()
if had(dpkg, "VIOLATION"):
    print("  >> Unleased exec was refused by the kernel. The pre_exec cgroup join is working:")
    print("     the tool is inside its lease before bprm_check_security runs.")
elif not had(shadow, "VIOLATION"):
    print("  >> Nothing was refused by the kernel at all. Either this daemon is not running as")
    print("     root, or no lease reached the maps - check its log for 'kernel enforcement is live'.")
else:
    print("  >> File access was policed but the unleased exec was NOT. The tool is inside its")
    print("     cgroup by the time it opens files, yet its own exec escaped the allow-list.")
    print("     Capture this: it means the pre_exec join did not take effect before exec.")
PY
