# Windows Installer compatibility

The required `windows-compatibility` job builds a real Windows executable and an
MSI through the public builder, then runs Microsoft's complete Darice ICE suite.
Windows Installer must administratively extract, install and uninstall that MSI.
Extracted and installed files must match their original hashes, the installed
executable must print `MSI_COMPATIBILITY_OK`, and a truncated MSI must be rejected.
The existing Linux signature/table checks and Windows signature/patch jobs are
retained.

The fixture generator can run from this module directory:

```sh
GOWORK=off go run ./internal/compatfixture /tmp/msi-compatibility/fixture
```

The Windows job uses Go 1.26.4 and Windows SDK 10.0.26100.9457. The official SDK
installer has SHA-256
`b0bdbad38ae74c40ccae8cdbcf229807627fba2bc3100be28301c4ba884f755e`
and must have a valid Microsoft Authenticode signature. The job installs the
SDK’s separate `MsiVal2-x86_en-us.msi` and `Orca-x86_en-us.msi` packages so the
COM validation engine is registered, then extracts the MsiVal2 package to obtain
the validation executable and suite. Missing `msival2.exe` or
`Darice.cub` fails provisioning; no ICE selection or error suppression is used.
Tool hashes/versions, fixture files, and setup/ICE/installation logs are uploaded
even when a check fails. Installation occurs only on a disposable elevated
Windows runner.

Sources: [Microsoft ICE](https://learn.microsoft.com/en-us/windows/win32/msi/using-internal-consistency-evaluators),
[MsiVal2](https://learn.microsoft.com/en-us/windows/win32/msi/msival2-exe),
[COM validation engine](https://learn.microsoft.com/en-us/windows/win32/msi/validation-automation),
[Windows Installer command line](https://learn.microsoft.com/en-us/windows/win32/msi/command-line-options),
[Windows SDK downloads](https://developer.microsoft.com/en-us/windows/downloads/windows-sdk/).

The same required job runs `scripts/verify_regressions_windows.ps1`. It builds
Unicode packages (accented, Japanese, and Cyrillic metadata),
checks summary values through Windows Installer COM, and runs the complete
Darice ICE suite on each package. Native silent installation must reject a
2.0.0 to default-policy 1.0.0 downgrade with error 1603, retain exactly one
related product, and preserve both the hash and `NEWER` output of its executable.
An explicit downgrade with a newer-product removal rule must then install
`OLDER`, leave exactly one product, and uninstall cleanly.

The per-user proof creates a temporary local standard account. The child process
checks that it is neither elevated nor an Administrators member, UAC is enabled,
and AlwaysInstallElevated is absent. It installs into that user's LocalAppData,
checks the installed Unicode metadata, HKCU registry resource, executable bytes
and execution, then removes the package and checks product/resource removal.
The fixture supplies the same explicit `INSTALLFOLDER` during install and remove:
its registry component KeyPath does not persist the directory override.
A deferred `NoImpersonate` EXE custom action must report that standard user's
SID, proving this package does not depend on system custom-action privileges.
Unrepresentable summary metadata, including supplementary characters, must fail
without producing a partial package. The proof logs and MSI fixtures are included
in the compatibility artifact.
The reusable CI workflow also gates automatic main-branch tag/release creation,
so the release job waits for these native checks.

`scripts/verify_search_windows.ps1` authors raw registry AppSearch fixtures using
the public API. Native SQL checks all nine Signature columns and requires zero
rows, and both versions must pass the complete Darice suite. Real Windows
Installer must install with no prior value, retrieve an existing raw value,
upgrade a redirected v1 installation to v2 without repeating INSTALLFOLDER,
honor an explicit override during upgrade, and uninstall using the recovered
directory. Payload bytes, saved registry state, product registration and
AppSearch/recovery sequencing before costing are checked. Logs and original
MSIs are retained under `appsearch` in `official-msi-compatibility`.

Windows Server blocks unmanaged non-elevated MSI installs by default. On the
non-domain-joined disposable GitHub runner, the proof temporarily sets
`DisableMSI=0` to allow ordinary per-user installation and restores the exact
previous value (or absence) in `finally`. UAC remains enabled and
AlwaysInstallElevated remains disabled. The child resolves its actual loaded
profile from its token SID, avoiding the administrator's inherited environment.
This setup does not grant elevation or administrator membership to that user.
See [Microsoft DisableMSI policy](https://learn.microsoft.com/en-us/windows/win32/msi/disablemsi).

## Registry action sequence

`RemoveRegistryValues` moved from 3400 to 2600 and `WriteRegistryValues` from 4200
to 5000, their numbers in Microsoft's
[Suggested InstallExecuteSequence](https://learn.microsoft.com/en-us/windows/win32/msi/suggested-installexecutesequence).
Every newly generated package changes, with or without Registry rows, because both
actions are always scheduled. Packages already built do not change.

Check the dependencies of custom actions in `InstallExecuteSequence`:

- Registry values are now removed before `RemoveShortcuts` (3200), not after it. An
  action between 2600 and 3400 now runs after the values are removed.
- Registry values are now written after `CreateShortcuts` (4500). An action between
  4200 and 5000 now runs before the values are written.
- This includes actions placed relative to another action:
  `ScheduleAfter(InstallExecuteSequence, "CreateShortcuts", ...)` still resolves to
  4501, which used to follow `WriteRegistryValues` and now precedes it. A deferred
  action that reads an installed value must be scheduled after
  `WriteRegistryValues`.
- Actions placed before or after `RemoveRegistryValues` or `WriteRegistryValues`
  move with them, so their order against the other standard actions changes.

## Component and directory bitness

`WriteMSI` rejects a component whose bitness differs from that of its directory,
in both directions, as Microsoft's
[ICE80](https://learn.microsoft.com/en-us/windows/win32/msi/ice80) does. A
directory takes the bitness of its nearest standard ancestor among the 32-bit and
64-bit Program Files, Common Files and System folders. TARGETDIR and directories
with no such ancestor are neutral. `Build` runs no ICE validation. Earlier
releases reported only a 64-bit component placed directly in a 32-bit standard
directory, so packages they wrote can now fail with default settings.
`WithSkipValidation` still writes them.

To fix such a package, move the component to a directory of its own bitness, or
to a neutral one. Changing the 64-bit attribute of an existing registry component
also changes the registry view it writes to, so it is not an equivalent fix; see
[64-bit packages](https://learn.microsoft.com/en-us/windows/win32/msi/using-64-bit-windows-installer-packages).

nFPM `main` (145586e) puts a 32-bit registry component below the 64-bit install
directory in 64-bit per-machine packages. It needs
[goreleaser/nfpm#1205](https://github.com/goreleaser/nfpm/pull/1205), which moves
that component out of the 64-bit directory tree and keeps its registry view,
before it moves to a go-msi release with this check.

`scripts/verify_ice80_windows.ps1` writes six packages with
`WithSkipValidation`: both mismatch directions at two depths, and one matching
control of each bitness. For each, the native rule and Darice must report the
expected number of ICE80 errors, and Darice must report no other error.

## Package identity and Windows destination names

`WriteMSI` derives PackageCode from a versioned SHA-256 manifest of the complete
unsigned package: table and string-pool streams, summary metadata, embedded
cabinets, Binary/Icon data and embedded language-transform storages. External
cabinet names and content digests participate too. Each manifest entry frames its
name, length and digest; entries sort by name. Revision uses a fixed valid GUID
while hashing to avoid self-reference, then receives the derived uppercase GUID.
ProductCode, UpgradeCode and component GUID derivation are unchanged.

Summary create/save times use the existing fixed 2020-01-01 UTC build epoch and
are included, as are the cabinet's reproducible metadata bytes. Source filesystem
timestamps do not determine package identity. Authenticode certificates,
signatures and signing-server timestamps are added **after** PackageCode and are
excluded: signing or re-signing identical installer content retains PackageCode,
though signed MSI bytes can differ. Identical unsigned reproducible inputs retain
both PackageCode and MSI bytes. Embedded cabinets stage to temporary files once
so identity, signing and output consume the same bytes with bounded memory.

Ordinary file/directory names reject Windows device basenames (including names
with extensions and COM/LPT superscript 1, 2 and 3 variants), trailing periods and
trailing spaces. Names are rejected, never silently changed. Representable
Unicode and leading-dot names remain supported. Directory `DefaultDir` accepts
MSI `target[:source]` syntax, optional `short|long` pairs and the `.` sentinel;
its ordinary name parts undergo the same checks. Literal and explicit short
names are reserved before generated aliases across sibling files, directories
and shortcuts.
Case-only sibling duplicates and duplicate explicit aliases are errors. The `.`
target sentinel shares its parent's namespace; standard Windows directory
properties retain their independently resolved namespaces.

Native CI builds a test-only x86 DLL with the hosted MSVC toolchain. It reports
progress through `MsiProcessMessage` and honors cancellation; no external UI
handler replaces the authored dialogs.

Native CI (`scripts/verify_authoring_windows.ps1`) checks changed-payload recache
and source repair with stable product/component identities; installs, reads and
removes short-name payloads with `SHORTFILENAMES=1` authored for consistent
install/maintenance behavior; preserves Unicode/leading-dot
names with long names enabled; and drives real full-UI license acceptance,
progress, success, welcome/progress cancellation, and error dialogs. Progress
cancellation opens a modal confirmation: No continues installation and Yes exits. It retains
native API assertions, full Darice ICE reports, dialog text/screenshots and MSI
logs in `official-msi-compatibility`. The existing downgrade, ordinary-user SID,
Unicode metadata, patch and signature gates continue to run. AllowDowngrades
still only disables the newer-product block; removing newer products requires a
separate authored Upgrade row.

### SDK Unicode case comparison in ICE30

The pinned SDK's ICE30 reports `ICE Internal Error 23. API Returned: 259` for
lowercase accented FileName values such as `résumé.txt`. Native Installer reads,
installs and removes that exact name correctly. A native API edit that only
uppercases the FileName strings makes the full Darice run clean; forcing codepage
1252 alone does not fix it. Preserved original/control receipts are in the
`official-msi-compatibility` artifact.

For only that exact SDK error in the two bounded accented-name fixtures, CI
requires full Darice validation on a case-only native copy. A separate Go audit
requires every other table value, all Summary metadata, root CLSID and non-table
streams (including cabinet bytes) to remain identical. It also requires ICE30 to
reject a deliberately introduced Unicode filename collision on an LFN system.
Selection is independent of row order, and a separate audit requires the edited
copy to contain the accented collision across distinct sibling components. The original MSI
must independently install/read/remove every exact requested name. The copy is
used only for validation: shipped/installed names are never uppercased. Different
errors, affected fixtures, control/audit failures and native execution failures
still fail the job. This records the raw SDK limitation without treating its
internal error as a successful check or suppressing collision validation.

## Empty directories

`msi.CreateFolder(directory, componentID)` accepts a directory from
`msi.NewPackage()` and returns a `ComponentBuilder` and an error. Existing
builder interfaces, mocks and file-only output are unchanged. Repeating the
same directory and component pair reopens the owner. A second owner or an ID
already used for another resource is an error. The target must be a custom
directory under `TARGETDIR`, such as `INSTALLFOLDER` or a named child.

Associate the component with a feature and leave its key path unset.
Use separate components for files in the directory.
Use `WithGUID` or `WithAttributes` for explicit component
identity or bitness. By default the GUID depends on the UpgradeCode
(ProductCode if absent), platform, install scope and case-insensitive target
path. Version, declaration order, short aliases and source names do not enter
that identity. Changing a runtime directory property still requires the author
to supply or restore the location during maintenance and upgrades.

Each declared folder adds one [CreateFolder](https://learn.microsoft.com/en-us/windows/win32/msi/createfolder-table)
row. Only packages using this API schedule `RemoveFolders` at 3600 and
`CreateFolders` at 3700 in `InstallExecuteSequence`. Schedule custom actions
relative to those names if they depend on the folder.

- Machine folders use the directory itself as the component key path
  ([ICE18](https://learn.microsoft.com/en-us/windows/win32/msi/ice18)).
- Per-user installations and folders under user-profile roots such as
  `LocalAppDataFolder` use a DWORD value of 1 named by the component GUID in
  `HKCU\Software\go-msi\Folders` ([ICE38](https://learn.microsoft.com/en-us/windows/win32/msi/ice38)).
  A missing folder alone does not remove that value. Use an explicit repair
  such as `msiexec /i MyApp.msi REINSTALL=ALL REINSTALLMODE=amus`.
- Profile cleanup also covers an existing empty directory, as in a copied
  profile ([ICE64](https://learn.microsoft.com/en-us/windows/win32/msi/ice64)).
  Each custom directory on that path can be removed when empty, including
  implicit parents. Only explicitly declared folders are owned by
  `CreateFolder`. Standard Windows folders are excluded. The
  [RemoveFile](https://learn.microsoft.com/en-us/windows/win32/msi/removefile-table)
  rows use a null `FileName` and `InstallMode=2` for uninstall only.

Run `go run ./internal/createfolderfixture <output-directory>` to generate the
two fileless versions for each scope. `task verify-msi` checks their table
layout with msitools. The Windows regression harness runs Darice on all four
packages and invokes `scripts/verify_createfolder_windows.ps1` for both the
machine and a standard account. It checks install, forced repair after deleting
a leaf, major upgrade, uninstall, HKCU key paths and preservation of user content.

## Environment variables

`ComponentBuilder` gained the method `WithEnvironment`. Code that calls the builder
is not affected, but an independent implementation or mock of that interface must
add the method. The `Environment.Name` and `Environment.Value` columns are now
localizable, and `Value` is `Formatted`, as in the Windows Installer schema.
Packages without environment entries are unchanged.

`scripts/verify_environment_windows.ps1`, part of the `windows-compatibility` job,
validates two packages with Darice and has Windows Installer install, upgrade,
repair and remove them. It sets, appends to and prepends to machine variables that
already exist, appends to `PATH`, and checks that uninstall restores them. Windows
Installer may drop a trailing `;` from the original `PATH`. The script changes
machine variables and restores them, so run it only on a disposable machine.

## Removing folders

`ComponentBuilder` gained the method `WithRemoveFolder`. Code that calls the
builder is not affected, but an independent implementation or mock of that
interface must add the method. The `RemoveFile` table columns now match the Windows
Installer schema: `FileName` is a nullable, localizable `WildCardFilename`, and
`DirProperty` and `InstallMode` are not nullable. Packages without these rows are
unchanged.

`scripts/verify_remove_folder_windows.ps1`, part of the `windows-compatibility`
job, validates a per-user package with Darice and has Windows Installer remove it
after its folders already existed: empty folders are removed, while a folder holding
a user file is preserved, with its parent.
