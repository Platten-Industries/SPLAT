# AmberTheory Lite guest: implementation and proof boundaries

Status: partial, reviewed 2026-11-11. The builder, package staging and console import flow are
present. A real console import of the current archive, its kernel proof through that flow,
compiled installer, upgrade and clean uninstall remain unproven.

## Evidence

`packaging/evidence/lite-guest-packaging.json` records eight packaging checks under PowerShell 7.6.9
and byte-verified staging of `20261014T000000Z-r2` on 2026-11-11. It records archive hash
`9c5fab831ffbb821166c0426574fede9f5b48f26f741d1a2ac31829efee4ace5`, 131
packages, 137 staged files, and `sourceStatus: NOT_INCLUDED`. The checks reject changed archives,
missing licence records, mismatched source versions, wrong package counts, changes during copying
and a false claim that source archives were included. These are packaging checks, not a boot test.

`packaging/evidence/lite-guest-console.json` records a normal, targeted VSTest run after a
separate build, with source, assembly and raw-result hashes. The run recorded at
`2026-11-12T03:52:16Z` on the development host, outside any sandbox, is **PASS** over all 26:

| Test group | Passed | Failed | What was exercised |
| --- | ---: | ---: | --- |
| `BundledWslGuestTests` | 14 | 0 | Import plans, atomic receipt replacement and guest ownership against a recording WSL stand-in |
| `ManagedSubstrateCheckTests` | 4 | 0 | Cold startup, token-read ordering, wrong-token refusal and authenticated enforcement against a protocol stand-in |
| `AmberTheoryGuestPackagingTests` | 8 | 0 | The eight packaging controls under Windows PowerShell 5.1 |

Two earlier runs of the same probe were INCOMPLETE, each for a cause outside the code under test;
[the audit](audits/2026-11-11-lite-guest-ownership.md) keeps both. On 2026-11-11 a sandbox denied
the receipt replacement and Windows PowerShell script execution (15 of 26). The first run outside
it, started from PowerShell 7, failed the eight packaging cases (18 of 26): Windows PowerShell
inherited PS7's module path and lost `Get-FileHash`. The test now starts it without that variable,
and the eight pass from PowerShell 7 and from a shell that carries no PS7 path. No check was
skipped or relabelled to reach the verdict.
Both evidence files hash source as UTF-8 with LF line endings so checkout line endings do not
change which source the measurement identifies.

This is one development host, with WSL and the daemon replaced by stand-ins. A clean machine, the
packaged executable and a real import still require checks in the deployment environment.

There is later native evidence: the [2026-11-05 Debian guest probe](../native/ambertheory-agent/evidence/2026-11-05-splat-guest/daemon-probe.json)
and [2026-11-08 daemon probe](../native/ambertheory-agent/evidence/daemon-probe.json) record root enforcement
against BPF source `d5bb4cad`. PR #18 merged at `27876a9`. These records supersede the old
"waiting for #18" status, but do not prove a console import of the `r2` archive.

## Build and package

The guest builder is `packaging/build-ambertheory-guest.ps1` with its companion shell script, restored
from upstream commit `838789c`. It creates a Debian minbase filesystem and records exact binary
and source package versions, copyright files and the archive hash. Run it with `-WithSources` to
request source downloads; merely listing source URLs is not a downloaded source bundle.

Pass `-GuestBuildDirectory <snapshot-output>` to `packaging/build-community-installer.ps1` along
with its required Windows payload, MCP binary, daemon binary, compiler and output arguments.
This option replaces `-RootfsPath` and `-RootfsSha256`; combining them is refused. It stages:

- `Linux/rootfs.tar.xz`, checked against the build hash and size;
- `Linux/Guest/BUILD.json`, package and source inventories, and copyright records;
- `Linux/Guest/sources/` when source files were supplied.

Only recognized guest records are copied. `PACKAGE-MANIFEST.json` records guest metadata and
source status, and `verify-community-package.ps1` rechecks them against the packaged files.
Included source files are labelled `FILES_INCLUDED_COMPLETENESS_UNVERIFIED`: their presence is
not a finding that corresponding source is complete. The current local build has no source files.
Existing raw-rootfs input remains available for lab packages; it does not select the Lite flow.

To repeat the packaging measurement without building an installer or changing WSL:

```powershell
& .\packaging\probe-ambertheory-guest-package.ps1 -GuestBuildDirectory .\dist\ambertheory-guest\20261014T000000Z-r2
```

To rebuild and repeat the console, managed-health and PowerShell packaging tests:

```powershell
& .\packaging\probe-ambertheory-guest-console.ps1 -DotNet "$env:LOCALAPPDATA\Microsoft\dotnet\dotnet.exe"
```

Use the installed SDK 10 path if the environment redirects `LOCALAPPDATA`. The probe uses a new
results directory, preserves a non-passing result, and refuses to write evidence if a source or
measured assembly changes during the run. It never imports a real WSL distribution.

## Console flow

An unmanaged console with `Linux/Guest` records selects the bundled guest. A prior local import
receipt keeps that selection even if package records disappear. A managed-service configuration
continues to use its administrator's service and does not import a local guest.

On the Kernel Lease page, **Plan mount** first shows an import plan when no owned guest exists.
The plan names the archive, its SHA-256, storage directory and a `AmberTheory-Lite-<suffix>` distribution
name derived from this AmberTheory data root. **Import Lite guest: apply the plan below** rechecks the
archive and registration, imports only that guest, enables its systemd and restricted Windows-drive
mount settings, records an ownership marker, and terminates that new guest to apply the settings.
It does not run daemon provisioning. The operator then plans a second mount to review daemon
installation and any required host-wide boot-line changes.

The import is single use: another check or plan spends it. A changed archive or claimed name
requires another plan. Existing registrations without this import's receipt are refused.
Subsequent provision, check, token, service-start and lease keep-alive operations name this
distribution explicitly. Guest commands check its identity marker against the Windows receipt.
Missing or mismatched ownership refuses the operation; it does not select the default distro.

Since 2026-11-11, ownership is checked before each daemon connection as well. Previously the
keep-alive shell could fail its marker check while a connection proceeded using a cached token.
The connection check covers execution, health and receipt recovery. The regression first completes
two authenticated health exchanges using one token read, then changes the marker and verifies that
the next connection is refused before it reaches the listener. A separate control checks refusal
before any token read. Both cases pass in the targeted evidence above. This is local registration
consistency, not caller isolation from the owning Windows account.

The receipt and a separate mount manifest live under `<AmberTheory data root>/lite-guest/`. An interrupted
import keeps a receipt marked `importing` and requires inspection. Recovery must first establish
which registration and files the failed attempt created; no automatic retry adopts a registration
and no cleanup automatically unregisters one. The receipt is local ownership bookkeeping, not a
security boundary against the Windows account that owns it.

**Unmount** reverses only recorded daemon setup. It retains the imported distribution and its data.
The Windows installer likewise does not unregister it. Complete lifecycle removal and upgrade
remain deployment work to prove; do not describe this flow as a clean uninstall.

## Remaining release measurements

Run the normal tests after a separate SDK 10 build, then import the packaged archive on a clean
machine and prove daemon startup, authenticated enforcement, lease execution, restart, sleep and
reboot behavior. Repeat with a configured managed service and a non-administrator operator.
Exercise failed and interrupted imports, changed ownership markers, upgrades, retained data and
deliberate guest removal. Prove the exact installed daemon and guest archive used by that flow;
the native records above do not substitute for this installation measurement.
The source bundle, relinking materials, trusted signing and wider release gates remain open.

`packaging/prove-lite-guest-release.ps1` is the single command for that run. It is unproven: as of
2026-11-14 it has not run on a clean machine, and no evidence file exists. On the development host
only its parse under Windows PowerShell 5.1 and PowerShell 7, its plan listing, its read-only
preflight stage and its guest helpers against an existing Debian guest were exercised.

```powershell
powershell -ExecutionPolicy Bypass -File packaging\prove-lite-guest-release.ps1 -Installer <Setup.exe>
```

Run it in the desktop session of the machine under test, with a copy of `native\ambertheory-agent` beside
it. It works through twelve stages in order: preflight, install, import, enforce, kernel-proof,
restart, sleep, reboot, upgrade, unmount, uninstall and remove-guest. It measures and does not
drive. The installer refuses a silent run and the import exists only on the Kernel Lease page, so
the script names the buttons, waits, and then reads the result from WSL, the guest and the installed
package. The kernel proof runs `probe-daemon.sh` as root against `/opt/ambertheory/ambertheory-agent`, the binary
the package installed, after checking its hash against the package manifest. Re-running the command
resumes after the last passed stage; the reboot stage exits 3 and continues after sign-in. The last
stage unregisters the guest only after its marker matches the receipt and the operator types its name.

Preflight refuses a machine that already has AmberTheory installed, a Lite guest registered, or anything
answering on the daemon port. WSL distributions share one network namespace, so another guest's
`ambertheory-agent` would answer for the Lite guest; disable that unit first.

The evidence is `lite-guest-release.json` in the run directory, with the probe's own record beside
it. Its verdict is PASS only when all twelve stages pass, and it always lists what the run does not
measure: a managed service with a non-administrator operator, recovery from a failed or interrupted
import, a changed marker refused through the console, a lease executed from the console or
`ambertheory-mcp`, publisher authentication, and source-bundle completeness. Without `-UpgradeInstaller`
the upgrade stage re-runs the same installer and records itself as a reinstall.
