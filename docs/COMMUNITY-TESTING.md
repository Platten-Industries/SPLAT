# SPLAT community test candidate

This is an experimental binary installer, not a completed secondary-principal deployment.
The installer carries the complete compiled Windows payload, including its DLLs, a standalone
MCP executable and the Linux daemon. No compiler is required to inspect or launch the Windows
payload. PACKAGE-MANIFEST.json records the bundled runtime and SHA-256 of every Windows file.
DEPENDENCIES.json identifies project sources and DLLs that match cached dependencies byte for byte;
ThirdParty contains package license metadata and available notices. Third-party DLLs keep their
original licenses. SPLAT-Source.zip supplies the source snapshot and packaging scripts; the source
reference is not a claim that the preserved binaries were rebuilt from it.

**Do not distribute this candidate as release-ready.** The secondary-principal Windows bridge
service and its authenticated named-pipe client are not implemented. Registering another account's
distro alone does not make the existing operator-side bridge able to use it. The ten-minute
measurement below is a prerequisite to that work, not an installer feature that closes Row 2.4.
Local administrators are outside that proposed boundary.

## Installation and licensing

Run the Setup executable interactively. It presents the MIT and Apache-2.0 licenses in full, and
installs the compiled payload under Program Files. Its hash is
supplied beside it. A candidate built on or after 2026-11-17 is signed by Platten Industries LLC
(`packaging/evidence/first-signed-installer.json`); an earlier one is unsigned, and a checksum is
not publisher authentication. Check the publisher Windows shows before you run it.
Installation does not create a Windows account, change certificate trust, select a default WSL
distro, stop existing workloads, or remove WSL data on uninstall.

Sharing the package needs no agreement: keep the copyright and license notices and the NOTICE
file. Third-party components inside it keep their own licenses; the statically linked libraries in
the guest daemon are named in NOTICE, and theirs travel with the package. The authoritative terms
are in LICENSE-MIT, LICENSE-APACHE and NOTICE; COMMERCIAL.md describes support and the Corporate
edition.

## Optional Lite guest

Packages built with `-GuestBuildDirectory` carry the guest archive and its build, package, source
and copyright records. An unmanaged console offers a reviewed import from the Kernel Lease page,
then a separate mount plan for daemon setup. The managed service retains its own deployment path.
See [LITE-GUEST.md](LITE-GUEST.md) for the measured packaging and stand-in tests, import recovery,
retained guest data and the live deployment checks still required. This flow does not establish
the secondary-principal boundary described below.

## Loopback protocol tests

Use an isolated test machine. Retain the installer SHA-256, PACKAGE-MANIFEST.json, Windows and WSL
versions, BPF source hash, daemon binary hash, and raw pass/fail evidence. Keep real tokens and private
signing material out of reports. The protocol authenticates possession of a shared secret; a process
running as the distro owner can obtain that secret.

Exercise wrong-secret authentication, a fake daemon that can receive only the initial nonce,
replayed requests on the same and on a fresh connection, sequence gaps, altered authenticated
frames, truncated and oversized frames, client disconnect, expiry and concurrent leases. Confirm
zero unauthorized workload launches and zero unauthorized output, with a permitted request as the
positive control. Existing source tests are WslAgentSessionTests and WslLeasedExecutorWireTests;
the native probe is native/splat-agent/probe-daemon.sh in the corresponding source package.
The bundled evidence records past runs; it does not certify a new machine or a rebuilt daemon.

## Row 2.4: the ten-minute registration measurement

1. On a disposable test machine, use two distinct standard local Windows accounts: owner and operator.
   Record both SIDs with `whoami /user`. Keep an existing working operator-owned distro as a control.
2. Sign in as the owner. If the package includes a verified rootfs, inspect the plan, then register
   a new distro with the packaged `bootstrap-community-wsl.ps1`, supplying `-Distro SPLAT-Boundary`,
   `-ExpectedOwnerSid`, `-OperatorSid`, and `-Apply` only for the actual import. WSL2 and active
   BPF-LSM must already be available; the hook enables systemd and restarts only the newly imported
   distro. The rootfs must contain Python 3 and systemd. If provisioning refuses
   after import, inspect that new distro; do not rerun the import over it. The hook installs only a
   lab daemon and explicitly reports that the Windows bridge service is missing.
3. From the owner session, create an evidence directory writable to that owner and run
   `probe-caller-identity.ps1 -Mode Owner -Distro SPLAT-Boundary -OutputPath <owner.json>`.
4. Within 30 minutes, from the operator session, run
   `probe-caller-identity.ps1 -Mode Operator -Distro <operator-owned-control-distro> -OwnerEvidence <owner.json> -OutputPath <operator.json>`.
   An own-distro root control must succeed; the other registration must be absent and return
   `WSL_E_DISTRO_NOT_FOUND`. A timeout, missing control, filtered administrator, or name collision
   does not establish the desired standard-account boundary.
5. Measure reachability of the owner daemon from the operator session separately, with a successful
   owner-side connection control. The supplied registration probe marks TCP reachability and caller
   authorization NOT_MEASURED. Record which listener answered; an open port alone is not proof that
   it belongs to the other account. A second-principal install is not accepted until a permitted
   operator MCP request succeeds through the new bridge while direct token access and direct daemon
   access fail. That bridge is not in this candidate.

Preserve the raw records even when the experiment fails. No result here automatically closes Row 2.4.
Do not import an export of a developer's working distro: it can contain tokens, histories and keys.

## Installer acceptance on a clean machine

Check first install, repeat install, upgrade refusal while the console is running, missing WSL,
missing BPF-LSM, wrong rootfs hash, existing distro name, failed bootstrap and uninstall. Confirm
all Windows DLL hashes match the manifest, the console's self-test opens every page, and unrelated
distros and operator data survive. The candidate has not yet passed this matrix.

References: [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0), section 4;
[Microsoft WSL import instructions](https://learn.microsoft.com/windows/wsl/use-custom-distro);
[Inno Setup license page](https://jrsoftware.org/ishelp/topic_setup_licensefile.htm).
