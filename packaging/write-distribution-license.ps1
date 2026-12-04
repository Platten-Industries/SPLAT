# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright (C) 2026 Platten Industries LLC.
#requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
# The GPL text travels too: the daemon in the guest carries eBPF programs offered under it.
foreach ($name in @('LICENSE-MIT', 'LICENSE-APACHE', 'LICENSE-GPL-2.0', 'NOTICE', 'COMMERCIAL.md')) {
    Copy-Item -LiteralPath (Join-Path $root $name) -Destination (Join-Path $Destination $name) -Force
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'DISTRIBUTION-NOTICE.txt') -Destination $Destination -Force
# The license page shows the grant itself: both licenses in full, after the notice that names them.
$text = (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'DISTRIBUTION-NOTICE.txt') -Raw) +
    "`r`n`r`n" + (Get-Content -LiteralPath (Join-Path $root 'LICENSE-MIT') -Raw) +
    "`r`n`r`n" + (Get-Content -LiteralPath (Join-Path $root 'LICENSE-APACHE') -Raw)
[IO.File]::WriteAllText((Join-Path $Destination 'INSTALLER-LICENSE.txt'), $text, [Text.UTF8Encoding]::new($true))
