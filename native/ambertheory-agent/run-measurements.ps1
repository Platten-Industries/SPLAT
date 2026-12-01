#requires -Version 5.1
<#
.SYNOPSIS
    The measurement run in one command: what the lease hooks cost per system call, where a flood's
    denial records go, what a quiet lease is told beside a flooding one, and two injected faults.

.DESCRIPTION
    Three probes, each run as root in the guest, each owning a test daemon of its own and putting
    the installed service back when it ends:

      probe-overhead.py   per-call cost in four arms, with and without the kernel program
      probe-stress.py     flood loss by stage, the quiet lease, and the 2026-10-20 phases again
      probe-faults.py     the daemon killed mid-admission; a cgroup that will not drain

    Before any of them, as the guest's ordinary user: the unit tests in test_measurements.py, the
    overhead instrument's own self-test, and a rehearsal of the whole overhead procedure against a
    daemon that enforces nothing, so that both of its states are the same one. If the instrument
    cannot resolve a known cost on this machine today, or resolves one where nothing differs,
    nothing is stopped and nothing is measured.

    Like reprove-substrate.ps1 this is for your own terminal: the probes stop the installed
    ambertheory-agent unit for their length, and an agent is refused every route to a root daemon.

    The daemon measured is the packaged one when a package is found or named, because that is the
    program that ships: its build manifest ties the binary to this tree's source, and
    probe-stress.py will not run without it. With no package the daemon is built from the tree, as
    reprove-substrate.ps1 builds it, the stress probe is left out, and the summary says so.

    Evidence goes to native\ambertheory-agent\evidence\<UTC date>-measurements, one JSON file per probe
    and run.json over them. Nothing is committed. A probe that does not PASS still writes its file:
    what it recorded up to there is what says why.

    Close what you can first. The overhead probe reports how steady the CPU was and fails itself
    when it was not, and a build or a test run on the host is the usual reason.

.PARAMETER Package
    A directory holding ambertheory-agent and MCP-BUILD-MANIFEST.json, and ambertheory-mcp.exe for the stress
    probe's Windows-bridge phase. Default: dist\v1-proof\<this commit>\mcp, when it is there.

.PARAMETER Only
    Run only these probes: any of overhead, stress, faults.

.PARAMETER SkipBuild
    With no package: use the daemon a previous run built rather than building it again.

.PARAMETER SkipSelfTest
    Do not run the unprivileged controls first. Only for a second run on the same day.

.PARAMETER SkipRehearsal
    Run the unprivileged controls without the rehearsal, which is most of their eight minutes.

.PARAMETER SkipWindowsBridge
    Leave out the stress probe's phase that drives the packaged ambertheory-mcp.exe. That phase refuses
    to run when any source file the package's manifest lists has changed since it was built, a
    probe included; the rest of the stress probe checks only the daemon's own source.

.PARAMETER AllowDirtyTree
    Measure although tracked files under native\ambertheory-agent or src differ from the commit.

.PARAMETER ControlsOnly
    Run the unprivileged controls and stop. Nothing runs as root and the installed service is not
    touched: this is the part of the run that can be tried on any day.

.PARAMETER EvidenceRoot
    Where the run's evidence directory is made. Default: native\ambertheory-agent\evidence.

.PARAMETER Distribution
    The WSL distribution to use; default is WSL's own default.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File native\ambertheory-agent\run-measurements.ps1
#>
[CmdletBinding()]
param(
    [string] $Package,
    [ValidateSet('overhead', 'stress', 'faults')][string[]] $Only = @('overhead', 'stress', 'faults'),
    [switch] $SkipBuild,
    [switch] $SkipSelfTest,
    [switch] $SkipRehearsal,
    [switch] $SkipWindowsBridge,
    [switch] $AllowDirtyTree,
    [switch] $ControlsOnly,
    [string] $EvidenceRoot,
    [string] $Distribution
)

$ErrorActionPreference = 'Stop'
$crate = $PSScriptRoot
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$bpfSource = Join-Path $crate 'src\bpf\lease_lsm.bpf.c'
$utf8 = New-Object System.Text.UTF8Encoding($false)
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { Write-Error 'wsl.exe not found: there is no guest to measure anything in.'; exit 1 }

$wslBase = @()
if ($Distribution) { $wslBase = @('-d', $Distribution) }

function Invoke-Guest([string] $script, [switch] $AsRoot, [switch] $Stream) {
    # From a file, never `sh -c`: Windows PowerShell 5.1 does not escape quotes inside a native
    # argument. stderr is folded into stdout inside the guest, because 2>&1 on a native command
    # here turns ordinary progress output into terminating errors under ErrorActionPreference Stop.
    $file = Join-Path ([System.IO.Path]::GetTempPath()) ('ambertheory-measure-' + [guid]::NewGuid().ToString('N') + '.sh')
    [System.IO.File]::WriteAllText($file, ("exec 2>&1`n" + $script).Replace("`r`n", "`n"), $utf8)
    try {
        $guestFile = (& wsl.exe @wslBase -e wslpath -a $file | Out-String).Trim()
        $user = @()
        if ($AsRoot) { $user = @('-u', 'root') }
        if ($Stream) {
            # A probe runs for minutes; its lines go to the screen as they come.
            & wsl.exe @wslBase @user -e sh $guestFile | ForEach-Object { Write-Host "   $_" }
            return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = '' }
        }
        $output = (& wsl.exe @wslBase @user -e sh $guestFile | Out-String).Trim()
        return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
    }
    finally { Remove-Item $file -Force -ErrorAction SilentlyContinue }
}

function ConvertTo-GuestPath([string] $windowsPath) {
    $guest = (& wsl.exe @wslBase -e wslpath -a $windowsPath | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or -not $guest) { Write-Error "WSL could not resolve $windowsPath"; exit 1 }
    if ($guest.Contains("'")) { Write-Error "refusing a path the guest script would have to unquote: $guest"; exit 1 }
    return $guest
}

function Read-Json([string] $path) {
    if (Test-Path -LiteralPath $path -PathType Leaf) { return Get-Content -LiteralPath $path -Raw | ConvertFrom-Json }
    return $null
}

Write-Host '[1/7] the tree' -ForegroundColor Cyan
$commit = (& git -C $repo rev-parse HEAD).Trim()
$dirty = @(& git -C $repo status --porcelain --untracked-files=no -- native/ambertheory-agent src ':(exclude)native/ambertheory-agent/evidence')
$treeHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $bpfSource).Hash.ToLowerInvariant()
Write-Host "   commit $($commit.Substring(0, 12)), kernel program $($treeHash.Substring(0, 12))"
if ($dirty.Count -gt 0) {
    Write-Host ('   tracked files differ from the commit: ' + ($dirty -join '; '))
    if (-not $AllowDirtyTree) { Write-Error 'A measurement names a commit. Commit or restore these, or pass -AllowDirtyTree to measure the tree as it stands.'; exit 1 }
}

Write-Host '[2/7] the guest' -ForegroundColor Cyan
$guestCrate = ConvertTo-GuestPath $crate
$unitWasActive = $false; $retire = @()
if ($ControlsOnly) {
    $kernel = (Invoke-Guest 'uname -r').Output
    Write-Host "   kernel $kernel; controls only, so nothing is read or changed as root"
}
else {
$state = Invoke-Guest -AsRoot @'
echo "UNIT=$(systemctl is-active ambertheory-agent 2>/dev/null)"
echo "CMDLINE=$(cat /proc/cmdline)"
echo "KERNEL=$(uname -r)"
echo "PINS=$(ls -1 /sys/fs/bpf/ambertheory 2>/dev/null | tr '\n' ' ')"
for events in /sys/fs/cgroup/ambertheory_leases/mission_*/cgroup.events; do
    [ -e "$events" ] || continue
    grep -qx 'populated 0' "$events" || echo "BUSY=$events"
done
for tool in python3 cc openssl bpftool mkfs.ext4 fsfreeze mount umount; do command -v "$tool" >/dev/null || echo "MISSING=$tool"; done
python3 -c 'import sys; print("PYTHON_OK" if sys.version_info >= (3, 9) else "MISSING=python3.9")'
'@
$unitWasActive = ($state.Output -match '(?m)^UNIT=active\s*$')
$kernel = [regex]::Match($state.Output, '(?m)^KERNEL=(\S*)').Groups[1].Value
$missing = @([regex]::Matches($state.Output, '(?m)^MISSING=(\S+)') | ForEach-Object { $_.Groups[1].Value })
if ($missing.Count -gt 0) { Write-Error ('the guest lacks what the probes use: ' + ($missing -join ', ')); exit 1 }
if ($state.Output -match '(?m)^BUSY=(\S+)') { Write-Error "a lease is running ($($Matches[1])); the probes stop the installed service, so they do not start while one is."; exit 1 }
$lsm = @([regex]::Match($state.Output, '(?m)^CMDLINE=(.*)$').Groups[1].Value -split '\s+' | Where-Object { $_.StartsWith('lsm=') } | ForEach-Object { $_.Substring(4) -split ',' })
if ($lsm -notcontains 'bpf') { Write-Error 'bpf is not on the guest kernel''s boot line, so no kernel program can attach. `ambertheory-mcp provision --apply`, then `wsl --shutdown`.'; exit 1 }
# The test daemon will not start beside another kernel program's pins, and the probes retire only a
# set they are told is the installed one, with the installed unit there to pin it again afterwards.
$pins = @([regex]::Match($state.Output, '(?m)^PINS=(.*)$').Groups[1].Value -split '\s+' | Where-Object { $_ })
$foreign = @($pins | Where-Object { $_ -ne $treeHash })
if ($foreign.Count -gt 1) { Write-Error ('more than one foreign pin set under /sys/fs/bpf/ambertheory: ' + ($foreign -join ', ')); exit 1 }
if ($foreign.Count -eq 1) {
    if (-not $unitWasActive) { Write-Error "pins of another kernel program are left ($($foreign[0].Substring(0, 12))) and no installed unit is running to pin them again. With the daemon stopped: ambertheory-agent --retire-stale-pins"; exit 1 }
    $retire = @('--retire-idle-pins', $foreign[0])
}
Write-Host ("   kernel {0}; installed unit {1}; pins: {2}" -f $kernel, $(if ($unitWasActive) { 'active' } else { 'not active' }), $(if ($pins.Count) { ($pins | ForEach-Object { $_.Substring(0, 12) }) -join ', ' } else { 'none' }))
}

Write-Host '[3/7] the daemon to measure' -ForegroundColor Cyan
if (-not $Package) {
    $candidate = Join-Path $repo ('dist\v1-proof\' + $commit.Substring(0, 12) + '\mcp')
    if ((Test-Path (Join-Path $candidate 'ambertheory-agent')) -and (Test-Path (Join-Path $candidate 'MCP-BUILD-MANIFEST.json'))) { $Package = $candidate }
}
$manifest = $null; $mcpExe = $null
if ($Package) {
    $Package = (Resolve-Path -LiteralPath $Package).Path
    $daemonFile = Join-Path $Package 'ambertheory-agent'
    $manifestFile = Join-Path $Package 'MCP-BUILD-MANIFEST.json'
    if (-not (Test-Path $daemonFile) -or -not (Test-Path $manifestFile)) { Write-Error "$Package holds no ambertheory-agent with its MCP-BUILD-MANIFEST.json"; exit 1 }
    $bin = ConvertTo-GuestPath $daemonFile
    $manifest = ConvertTo-GuestPath $manifestFile
    if (Test-Path (Join-Path $Package 'ambertheory-mcp.exe')) { $mcpExe = ConvertTo-GuestPath (Join-Path $Package 'ambertheory-mcp.exe') }
    $daemonSource = 'package'
    Write-Host "   the packaged daemon in $Package"
}
else {
    $daemonSource = 'built from the tree'
    if (-not $SkipBuild) {
        Write-Host '   no package: building the daemon in the guest, as reprove-substrate.ps1 does'
        $build = Invoke-Guest (@'
set -e
cd '__CRATE__'
export EXTRA_CFLAGS=-Wno-error CFLAGS=-Wno-error
export CARGO_TARGET_DIR="$HOME/.cache/ambertheory-agent-target"
CARGO="$(command -v cargo || echo "$HOME/.cargo/bin/cargo")"
touch build.rs src/bpf/lease_lsm.bpf.c
"$CARGO" build --release
echo "BIN=$CARGO_TARGET_DIR/release/ambertheory-agent"
'@).Replace('__CRATE__', $guestCrate)
        if ($build.ExitCode -ne 0) { Write-Host (($build.Output -split "`n" | Select-Object -Last 15) -join "`n"); Write-Error "the daemon build failed (exit $($build.ExitCode))"; exit 1 }
        $bin = [regex]::Match($build.Output, 'BIN=(\S+)').Groups[1].Value
    }
    else { $bin = (Invoke-Guest 'echo "$HOME/.cache/ambertheory-agent-target/release/ambertheory-agent"').Output }
    if ((Invoke-Guest ("test -x '{0}' && echo OK" -f $bin)).Output -ne 'OK') { Write-Error "no executable daemon at $bin in the guest"; exit 1 }
    if ($Only -contains 'stress') {
        Write-Host '   probe-stress.py is left out: it measures only a daemon whose build manifest names this source.' -ForegroundColor Yellow
        $Only = @($Only | Where-Object { $_ -ne 'stress' })
    }
}
$daemonSha = (Invoke-Guest ("sha256sum '{0}' | cut -c1-64" -f $bin)).Output
Write-Host "   daemon $bin ($($daemonSha.Substring(0, 12)), $daemonSource)"

$stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
if (-not $EvidenceRoot) { $EvidenceRoot = Join-Path $crate 'evidence' }
$evidence = Join-Path $EvidenceRoot "$stamp-measurements"
$suffix = 1
while ((Test-Path $evidence) -and (Get-ChildItem -LiteralPath $evidence -Force | Select-Object -First 1)) { $suffix++; $evidence = Join-Path $EvidenceRoot "$stamp-measurements-$suffix" }
New-Item -ItemType Directory -Path $evidence -Force | Out-Null
$guestEvidence = ConvertTo-GuestPath $evidence
Write-Host "   evidence: $evidence"

$summary = [ordered]@{ schema = 1; recordedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); commit = $commit
    treeClean = ($dirty.Count -eq 0); bpfSourceSha256 = $treeHash; kernelRelease = $kernel; daemonSha256 = $daemonSha
    daemonSource = $daemonSource; selfTest = $null; probes = [ordered]@{} }

function Save-Summary { [System.IO.File]::WriteAllText((Join-Path $evidence 'run.json'), (($summary | ConvertTo-Json -Depth 6) + "`n"), $utf8) }

Write-Host '[4/7] the instrument''s own controls, as the guest''s ordinary user' -ForegroundColor Cyan
if ($SkipSelfTest) { Write-Host '   skipped' }
else {
    # Run from a copy in the guest's own filesystem: the unit tests write bytecode beside themselves,
    # and nothing here should write under the repository.
    $controls = Invoke-Guest -Stream (@'
set -e
work="$HOME/.cache/ambertheory-measure-controls"
rm -rf "$work" && mkdir -p "$work/src/bpf"
cd '__CRATE__'
cp -f *.py *.c "$work"/ && cp -f src/*.rs "$work/src/" && cp -f src/bpf/* "$work/src/bpf/"
cd "$work"
# With the installed ceiling to read, the daemon itself is driven too, unprivileged and enforcing
# nothing: a lease's frames, what a caller holds when the daemon dies under it, and the rehearsal.
if [ -r /etc/ambertheory/policy.json ]; then export AMBERTHEORY_TEST_DAEMON='__BIN__'; fi
python3 -m unittest test_measurements > unit.log 2>&1 || { tail -40 unit.log; exit 7; }
tail -3 unit.log
if [ -n "${AMBERTHEORY_TEST_DAEMON:-}" ]; then
    python3 probe-overhead.py --self-test --mock-daemon '__BIN__' __REHEARSE__ --output '__EVIDENCE__/overhead-self-test.json'
else
    echo 'no lease ceiling in this guest, so no daemon can be driven unprivileged: the self-test alone'
    python3 probe-overhead.py --self-test --output '__EVIDENCE__/overhead-self-test.json'
fi
'@).Replace('__CRATE__', $guestCrate).Replace('__EVIDENCE__', $guestEvidence).Replace('__BIN__', $bin).Replace('__REHEARSE__', $(if ($SkipRehearsal) { '' } else { '--rehearse' }))
    $self = Read-Json (Join-Path $evidence 'overhead-self-test.json')
    $summary.selfTest = [ordered]@{ exitCode = $controls.ExitCode; verdict = $(if ($self) { $self.verdict } else { 'NOT WRITTEN' }) }
    Save-Summary
    if ($controls.ExitCode -ne 0 -or -not $self -or $self.verdict -ne 'PASS') {
        Write-Host 'STOPPED before anything was measured: the unprivileged controls did not pass.' -ForegroundColor Yellow
        Write-Host '   Nothing in the guest was changed. overhead-self-test.json says which control failed; a busy host is the usual cause.'
        exit 1
    }
}
if ($ControlsOnly) {
    Write-Host ''
    Write-Host 'CONTROLS ONLY: the unprivileged controls passed. Nothing was measured and nothing ran as root.' -ForegroundColor Green
    Write-Host "   evidence: $evidence"
    exit 0
}

$mcpArgs = ''
if ($mcpExe -and -not $SkipWindowsBridge) {
    $clientRoot = Join-Path $repo 'private\stress'
    New-Item -ItemType Directory -Path $clientRoot -Force | Out-Null
    $mcpArgs = " --mcp-exe '$mcpExe' --client-root '$(ConvertTo-GuestPath $clientRoot)'"
}
$commands = [ordered]@{
    overhead = "python3 probe-overhead.py --daemon '$bin' --output '$guestEvidence/overhead-probe.json' $($retire -join ' ')"
    stress   = "python3 probe-stress.py --daemon '$bin' --manifest '$manifest' --output '$guestEvidence/stress-probe.json' $($retire -join ' ') --workers 4 --milliseconds 2000 --pause-ms 500 --churn-rounds 4$mcpArgs"
    faults   = "python3 probe-faults.py --daemon '$bin' --output '$guestEvidence/faults-probe.json' $($retire -join ' ')"
}
$step = 5
foreach ($name in $commands.Keys) {
    if ($Only -notcontains $name) { Write-Host "[$step/7] probe-$name.py: not asked for" -ForegroundColor Cyan; $step++; continue }
    Write-Host "[$step/7] probe-$name.py, as root" -ForegroundColor Cyan
    $step++
    # bpffs is mounted by the installed unit's ExecStartPre, not by the guest; the same idempotent line.
    $ran = Invoke-Guest -AsRoot -Stream ("mountpoint -q /sys/fs/bpf || mount -t bpf bpffs /sys/fs/bpf`ncd '$guestCrate'`n" + $commands[$name])
    $record = Read-Json (Join-Path $evidence "$name-probe.json")
    $entry = [ordered]@{ exitCode = $ran.ExitCode; verdict = 'NOT WRITTEN'; passed = 0; checks = 0; error = $null; restored = $null }
    # Whether the installed unit is as it was is read from the guest, not only from the probe: a
    # probe that stopped before it touched anything writes no file, and has nothing to put back.
    $unitNow = ((Invoke-Guest -AsRoot 'echo "UNIT=$(systemctl is-active ambertheory-agent 2>/dev/null)"').Output -match '(?m)^UNIT=active\s*$')
    $entry.restored = ($unitNow -eq $unitWasActive)
    if ($record) {
        $held = @($record.checks.PSObject.Properties)
        $entry.verdict = $record.verdict; $entry.checks = $held.Count; $entry.passed = @($held | Where-Object { $_.Value -eq $true }).Count
        $entry.error = $record.error
        # The probe also checks that the unit runs the binary it ran before, and enforces.
        $said = if ($unitWasActive) { $record.checks.installed_service_restored } else { $record.checks.installed_service_remained_inactive }
        if ($said -eq $false) { $entry.restored = $false }
    }
    $summary.probes[$name] = $entry
    Save-Summary
    Write-Host ("   {0}: {1}, {2} of {3} checks{4}" -f $name, $entry.verdict, $entry.passed, $entry.checks, $(if ($entry.error) { " - $($entry.error)" } else { '' }))
    if ($entry.restored -ne $true) {
        Write-Host 'STOPPED: the installed service was not put back as it was, so no further probe is started.' -ForegroundColor Red
        Write-Host '   In the guest, as root: `systemctl status ambertheory-agent`, and `ls /sys/fs/bpf/ambertheory` for a pin set left behind.'
        exit 1
    }
}

Write-Host ''
$failed = @($summary.probes.Keys | Where-Object { $summary.probes[$_].verdict -ne 'PASS' })
$ranAny = $summary.probes.Count -gt 0
if ($failed.Count -eq 0 -and $ranAny) {
    Write-Host "MEASUREMENT RUN: every probe that ran PASSED on $($commit.Substring(0, 12)) ($daemonSource)." -ForegroundColor Green
}
else {
    Write-Host ('MEASUREMENT RUN INCOMPLETE: ' + $(if ($ranAny) { ($failed -join ', ') + ' did not pass' } else { 'no probe ran' })) -ForegroundColor Yellow
    Write-Host '   A probe that did not pass is a finding, and its file holds what it recorded: paste the run.'
}
Write-Host "   evidence: $evidence"
Write-Host '   Nothing was committed. PASS means the controls held; the figures are in the files, and no figure is a pass mark.'
if ($failed.Count -eq 0 -and $ranAny) { exit 0 } else { exit 1 }
