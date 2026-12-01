; SPDX-License-Identifier: MIT OR Apache-2.0
; Copyright (C) 2026 Platten Industries LLC.
#ifndef StageDir
  #error StageDir must be the verified community staging directory.
#endif
#ifndef OutputDir
  #error OutputDir must be an explicit build output directory.
#endif
#ifndef AppVersion
  #error AppVersion must be supplied by build-community-installer.ps1.
#endif
#define LicensePreamble "MIT OR Apache-2.0, at your option. See NOTICE."

[Setup]
AppId={{BC70D39D-EC65-5358-A8E5-4EECF0F794FB}
AppName=AmberTheory Community Test Candidate
AppVersion={#AppVersion}
AppPublisher=Platten Industries LLC
AppPublisherURL=https://github.com/Platten-Industries/AmberTheory
AppContact=Platten Industries LLC, 27 Pledger Pkwy, LaFayette, GA
AppSupportPhone=706-239-7969
AppCopyright=Copyright (C) 2026 Platten Industries LLC. MIT OR Apache-2.0.
AppComments=Experimental test candidate. {#LicensePreamble}
VersionInfoCompany=Platten Industries LLC
; Keep both grants inside the bootstrap loader's limited version-resource field.
VersionInfoDescription=AmberTheory: MIT OR Apache-2.0 / Platten Industries
VersionInfoVersion={#AppVersion}
VersionInfoProductTextVersion={#AppVersion} experimental
DefaultDirName={autopf}\Platten Industries\AmberTheory Community
DefaultGroupName=AmberTheory Community Test
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.19041
LicenseFile={#StageDir}\INSTALLER-LICENSE.txt
InfoBeforeFile={#StageDir}\docs\COMMUNITY-TESTING.md
OutputDir={#OutputDir}
OutputBaseFilename=AmberTheory-Community-{#AppVersion}-Setup
Compression=lzma2/fast
SolidCompression=yes
WizardStyle=modern
; Brand artwork. The icon is the same .ico the console and the MSIX tiles use, and the wizard bitmaps
; are generated beside it by brand/build-brand-assets.py at every size Inno scales between, so a
; 150% or 200% display gets a bitmap rendered at that size rather than a stretched one.
SetupIconFile=..\src\MissionController.UI\Assets\ambertheory.ico
WizardImageFile=installer-brand\wizard-large-*.bmp
WizardSmallImageFile=installer-brand\wizard-small-*.bmp
; Inno 6 skips the welcome page unless told otherwise, which would drop the panel that names the licensor.
DisableWelcomePage=no
UninstallDisplayIcon={app}\App\MissionController.UI.exe
CloseApplications=no
RestartApplications=no
#ifdef SignToolName
; Defined by build-community-installer.ps1 (with /S) only when a signing identity is configured.
; Inno signs Setup and the uninstaller inside it, and a failed signature fails the compile.
SignTool={#SignToolName}
SignedUninstaller=yes
#endif

[Files]
Source: "{#StageDir}\*"; DestDir: "{app}"; Excludes: "Linux\rootfs.tar.xz"; Flags: ignoreversion recursesubdirs createallsubdirs
#if FileExists(StageDir + "\Linux\rootfs.tar.xz")
Source: "{#StageDir}\Linux\rootfs.tar.xz"; DestDir: "{app}\Linux"; Flags: ignoreversion nocompression
#endif

[Messages]
; The welcome and completion panels carry the licensor's identity, so the person who accepted the
; grant on the license page has already seen who is granting it and how to reach them.
WelcomeLabel1=Welcome to AmberTheory
WelcomeLabel2=This installs [name/ver] on your computer.%n%nAmberTheory is published by Platten Industries LLC under the MIT License or the Apache License 2.0, at your option.%n%nLicensor: Platten Industries LLC%n27 Pledger Pkwy, LaFayette, GA%n706-239-7969, plattenindustries@gmail.com%n%nThe next pages show the full license and the community testing limits. Read both before continuing.
FinishedHeadingLabel=AmberTheory is installed
FinishedLabel=Setup has finished installing the AmberTheory Community Test Candidate.%n%nThis is an experimental test candidate licensed under MIT OR Apache-2.0 by Platten Industries LLC. It makes no warranty of security, and installation does not establish the caller-identity boundary described in the testing notes.%n%nQuestions, defects and licensing: Sean Patrick Platten, Platten Industries, 27 Pledger Pkwy, LaFayette, GA, 706-239-7969, plattenindustries@gmail.com.
FinishedLabelNoIcons=Setup has finished installing the AmberTheory Community Test Candidate.%n%nThis is an experimental test candidate licensed under MIT OR Apache-2.0 by Platten Industries LLC. It makes no warranty of security, and installation does not establish the caller-identity boundary described in the testing notes.%n%nQuestions, defects and licensing: Sean Patrick Platten, Platten Industries, 27 Pledger Pkwy, LaFayette, GA, 706-239-7969, plattenindustries@gmail.com.

[Icons]
Name: "{group}\AmberTheory Community Test"; Filename: "{app}\App\MissionController.UI.exe"; WorkingDir: "{app}\App"
Name: "{group}\Community testing instructions"; Filename: "{app}\docs\COMMUNITY-TESTING.md"
Name: "{group}\Uninstall AmberTheory Community Test"; Filename: "{uninstallexe}"

[Code]
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  { Require the real license page even if a custom automation drives the wizard. }
  Result := (CurPageID <> wpLicense) or WizardForm.LicenseAcceptedRadio.Checked;
end;

function InitializeSetup(): Boolean;
begin
  { Silent acceptance is not evidence of a person reviewing the supplied grant. }
  Result := not WizardSilent;
  if not Result then
    MsgBox('Run this community candidate interactively to review its license and deployment limits.', mbError, MB_OK);
end;

{ WSL import must run in the selected owner's session. An elevated installer cannot infer that
  principal or manufacture the missing bridge service; bootstrap hooks are supplied for the lab. }
