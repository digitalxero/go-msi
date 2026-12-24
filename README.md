# go-msi

A pure-Go library for creating **Windows Installer** packages — `.msi` databases,
`.mst` transforms, and `.msp` patches — with Authenticode signing. No CGO, no
Windows SDK, no external tools required; it works on any platform Go targets.

## Features

- Build MSI packages entirely in Go: spec-true CFB v3 container, string pool,
  column-major table streams, `_Validation`, SummaryInformation, and embedded
  MSZIP cabinets — cross-checked against msitools (`msiinfo`/`msidump`/
  `msiextract`) and libmspack (`cabextract`).
- Interface-based, Builder-IS-Implementation API: directory trees, multi-
  component / multi-feature models, registry, shortcuts, icons/binary streams,
  services, major/minor upgrades, AppSearch/locators, custom actions +
  sequencing, a full UI subsystem with a canned minimal wizard, and multi-media /
  external / spanned cabinets.
- Multi-language MSIs, standalone `.mst` transforms, and embedded per-language
  transforms (verified by a generate→apply round-trip oracle).
- Windows Installer patches (`.msp`) for small + minor updates, applied by the
  real `msiexec` in CI (and Wine locally).
- Authenticode-sign MSIs in pure Go (RSA/ECDSA, optional RFC3161 timestamp),
  cross-checked with `osslsigncode`.
- ICE validation by default (27 dedicated rules + generic category/foreign-key
  validation over ~80 cataloged tables), with an auditable coverage table.
- Deterministic, reproducible output.

### Non-goals

- LZX cabinet compression (MSZIP is fully supported by Windows Installer).
- `\x05MsiDigitalSignatureEx` metadata pre-hash (signtool omits it by default).
- Binary-delta (PatchAPI) patching and major-upgrade/schema-reorganizing patches.
- Merge modules (`.msm`) — the module tables are cataloged for ICE validation but
  go-msi does not author `.msm` files.

For MSIX/APPX packaging, see the companion module
[`go.digitalxero.dev/go-msix`](https://go.digitalxero.dev/go-msix).

## Install

```
go get go.digitalxero.dev/go-msi
```

### YAML configuration and CLI integration

For building an MSI from a declarative configuration without writing Go, see
the [nFPM MSI packager PR](https://github.com/goreleaser/nfpm/pull/1097).
It uses go-msi behind nFPM's YAML configuration and CLI, covering package
metadata, file/directory mapping, shortcuts, services, registry entries,
signing, and major upgrades. The integration is currently proposed; check
that PR for merge and release status before relying on an nFPM release.

go-msi remains the Go library; the higher-level configuration and CLI belong
in nFPM. The v0.x builder API may still evolve, so integrations should pin a
tagged module version and review changes when updating it. See
[#12](https://github.com/digitalxero/go-msi/issues/12) for the front-end discussion.

## Usage

This builds an MSI that installs `app.exe` into `C:\Program Files\My App` and adds
a **My App** shortcut to the Start Menu.

```go
package main

import (
	"os"

	msi "go.digitalxero.dev/go-msi"
)

func main() {
	// Configure the package on the builder, then Build + WriteMSI.
	b := msi.NewPackage().
		WithProductName("My App").
		WithManufacturer("My Company").
		WithVersion("1.0.0").
		WithProductCode("{12345678-1234-1234-1234-123456789ABC}").
		WithUpgradeCode("{ABCDEF01-2345-6789-ABCD-EF0123456789}").
		// Root the install under the target platform's Program Files folder.
		// Without this the install root hangs off TARGETDIR instead.
		InstallToProgramFiles()

	app, err := msi.FileSourceFromPath("app.exe")
	if err != nil {
		panic(err)
	}

	// "My App" now resolves to C:\Program Files\My App.
	c := b.RootDirectory("INSTALLFOLDER", "My App").
		Component("Main").AssociateToFeature("MainFeature")
	c.WithFile("app.exe", app)

	// A normal executable shortcut. "Start in" defaults to this component's
	// INSTALLFOLDER, even though the shortcut itself is in the Start Menu.
	c.Shortcut("My App.lnk", "[INSTALLFOLDER]app.exe").
		InDirectory("ProgramMenuFolder").
		Description("Launch My App")

	b.Feature("MainFeature").WithTitle("Main Feature").WithLevel(1)

	pkg, err := b.Build()
	if err != nil {
		panic(err)
	}

	f, err := os.Create("MyApp.msi")
	if err != nil {
		panic(err)
	}
	writeErr := pkg.WriteMSI(f)
	closeErr := f.Close()
	if writeErr != nil {
		panic(writeErr)
	}
	if closeErr != nil {
		panic(closeErr)
	}
}
```

Install and uninstall it silently:

```powershell
# Install with no UI, logging verbosely.
msiexec /i MyApp.msi /qn /norestart /l*v install.log

# Uninstall silently, by package or by ProductCode.
msiexec /x MyApp.msi /qn /norestart
msiexec /x {12345678-1234-1234-1234-123456789ABC} /qn /norestart
```

A per-machine install writes to `C:\Program Files`, so run these from an
elevated prompt — `/qn` suppresses the UAC prompt along with the rest of the UI,
and an unelevated silent install fails with error 1925.

To install somewhere else, set `INSTALLFOLDER`:

```powershell
msiexec /i MyApp.msi /qn INSTALLFOLDER="D:\Apps\My App"
```

Note that `TARGETDIR=` does **not** redirect a package built with
`InstallToProgramFiles()` — Windows Installer resolves the Program Files folders
from the system, not from `TARGETDIR`. Packages that skip the opt-in keep their
install root under `TARGETDIR` and stay redirectable that way.

Because the default platform is `Platform_x64`, `InstallToProgramFiles()` picks
`ProgramFiles64Folder` (`C:\Program Files`). A `Platform_Intel` package gets
`ProgramFilesFolder`, which is `C:\Program Files (x86)` on 64-bit Windows — see
[Target platform](#target-platform).

`AddTree(fsys, attachPointDirID, featureID)` harvests a filesystem tree (one
component per file by default, each associated with `featureID`). The emitted MSI
carries the standard action set across all five
sequence tables at the canonical WiX sequence numbers, generated component GUIDs,
8.3 `short|long` file names, a populated `_Validation` table, and an embedded
MSZIP cabinet whose members are keyed by the File-table primary keys.

ICE validation runs by default on `Build()`/`WriteMSI()`; error-severity findings
fail the build (`WithSkipValidation()` is the escape hatch). Use
`msi.NewValidator().WithAllICEs().Build()` for explicit runs.

### Installing an empty directory

Use `msi.CreateFolder` on the leaf that must exist even without files.
To install `My App\data\cache` with the main feature, add this to the
example above before `b.Build()`.

```go
cache := b.Directory("INSTALLFOLDER").
	Subdirectory("DataDir", "data").
	Subdirectory("CacheDir", "cache")
folder, err := msi.CreateFolder(cache, "CacheFolder")
if err != nil {
	panic(err)
}
folder.AssociateToFeature("MainFeature")
```

Give each folder its own component ID and keep it stable across versions.
Declare the feature with `b.Feature` as usual. Files in the same directory
belong to separate components. Plain directory declarations and `AddTree`
continue to describe paths without requesting empty folders.

Windows Installer creates missing parents and can recreate a deleted leaf
during repair. [Uninstall](https://learn.microsoft.com/en-us/windows/win32/msi/removefolders-action)
removes empty declared folders and leaves user files and subdirectories intact.

For a per-user install, omit `InstallToProgramFiles()` and set up a writable
install root before adding any files or folders.

```go
b.WithAllUsers(false)
b.Directory("TARGETDIR").
	Subdirectory("LocalAppDataFolder", ".").
	Subdirectory("INSTALLFOLDER", "My App")
```

Per-user folders use an HKCU value named for the component GUID as their
key path. See [folder ownership and cleanup](COMPATIBILITY.md#empty-directories)
for the exact registry and removal behavior.

### Executable file versions

When writing an MSI, go-msi reads `VS_FIXEDFILEINFO` from PE32/PE32+ payloads
and fills `File.Version` with the fixed **file** version, independently of the
source filename extension. `File.Language` comes from the resource's
`VarFileInfo/Translation` language IDs, or its resource language when no
translation is supplied. This keeps versioned binaries versioned during upgrades.
Ordinary data files remain unversioned.

`FileBuilder.WithVersion("1.2.3.4")` explicitly overrides detection. A PE image
with missing or malformed version metadata otherwise fails `WriteMSI` with a
file-specific error. For intentionally unversioned binaries (including Go
executables built without a version resource), opt in explicitly:

```go
c.WithFile("app.exe", app).WithVersion("")
```

Version inspection uses bounded reads. PE sources without random access are
staged to a temporary disk file; the complete payload is never buffered in memory.
The source must remain unchanged through `WriteMSI`, as for cabinet construction.

See Microsoft's [File table](https://learn.microsoft.com/en-us/windows/win32/msi/file-table)
and [VS_FIXEDFILEINFO](https://learn.microsoft.com/en-us/windows/win32/api/verrsrc/ns-verrsrc-vs_fixedfileinfo)
documentation for the version and language fields.

### Shortcuts: target, "Start in", and icon

For a normal executable target, use an MSI formatted path such as
`[INSTALLFOLDER]app.exe` and omit `Advertised`. Windows Installer expands the
directory property into the installed path. A `[#FileKey]` target also works,
but requires the generated File-table key, not the filename.

`WorkingDirectory` controls the shortcut's **Start in** field. It defaults to
the owning component's directory, so the example above starts in
`C:\Program Files\My App` without any extra configuration. `InDirectory` only
controls where the `.lnk` is placed. To override the default, pass a directory
identifier or property name containing a path:

```go
c.Shortcut("My App.lnk", "[INSTALLFOLDER]app.exe").
	InDirectory("ProgramMenuFolder").
	WorkingDirectory("INSTALLFOLDER") // Optional: this is already c's directory.
```

Pass `"INSTALLFOLDER"`, not `"[INSTALLFOLDER]"` or a literal filesystem path.
Standard Windows Installer directory names such as `"PersonalFolder"` are
added automatically. A custom property must resolve to a path during
installation. `WorkingDirectory("")` restores the component-directory default.

An advertised shortcut instead uses `Advertised("MainFeature")` with an empty
target: `c.Shortcut("My App.lnk", "").Advertised("MainFeature")`. It launches
the component's key file and lets Windows Installer check the feature before
launching. See Microsoft's [Shortcut table reference](https://learn.microsoft.com/en-us/windows/win32/msi/shortcut-table).

For an explicit shortcut icon, register the icon stream on the package and
reference that same name on the shortcut:

```go
// app is the FileSource for an app.exe that already contains an icon resource.
b.Icon("app.exe", app)
c.Shortcut("My App.lnk", "[INSTALLFOLDER]app.exe").
	InDirectory("ProgramMenuFolder").
	Icon("app.exe", 0)
```

The name identifies a package Icon-table entry, not a path or a Windows stock
icon. The index is zero-based; `0` selects the first icon. `IDI_APPLICATION` is
a Win32 resource identifier, not that index. `Icon("", 0)` leaves the shortcut
without an explicit Icon-table reference.

Microsoft requires shortcut icon streams to use EXE binary format and a name
whose extension matches the target's extension. For an `.exe` target, use an
icon-bearing executable registered under a name ending in `.exe`; renaming a
raw `.ico` does not convert its format. See the [Icon table requirements](https://learn.microsoft.com/en-us/windows/win32/msi/icon-table).
The snippet reuses the application executable as a separate Icon stream,
which increases package size. A Go executable does not automatically contain
an application icon; add the icon resource when building it, or supply a
separate executable containing the icon resources.

The complete [shortcut example](examples/shortcuts/main.go) generates an MSI
with an executable target, explicit icon, and the default working directory.
Run it from this repository with an icon-bearing Windows executable:

```sh
go run ./examples/shortcuts /path/to/app.exe MyApp.msi
```

### Removing folders

Windows Installer removes the folders it creates for files, but a folder in the
user profile must also be listed in the `RemoveFile` table
([ICE64](https://learn.microsoft.com/en-us/windows/win32/msi/ice64)):

```go
component.WithRemoveFolder("INSTALLFOLDER")
```

Windows Installer removes the folder only if it is empty when the component
is removed. Redirecting `INSTALLFOLDER` moves its descendants but leaves its
parents at their default paths. Keep cleanup for the resolved install folder
and its children on the payload component. Give default parents their own
component with an HKCU key path for per-user installs.

```go
payload.WithRemoveFolder("ChildDir").WithRemoveFolder("INSTALLFOLDER")
cleanup := vendor.Component("ParentCleanup").AssociateToFeature("Main")
cleanup.RegistryKey(msi.RegistryRootHKCU, `Software\Vendor\Product`).
    Value("DefaultParent", "1").AsKeyPath()
cleanup.WithRemoveFolder("VendorDir").WithRemoveFolder("LocalProgramsFolder")
if err := msi.SetComponentCondition(cleanup, "NOT INSTALLFOLDER OR INSTALLFOLDER ~= DefaultPath"); err != nil {
    return err
}
```

Here `DefaultPath` is a property set to the full default product path, including
the trailing backslash, before costing. Restore any saved override before
costing too. The condition controls installation of the whole component.
Both custom parent IDs stay in `RemoveFile` for ICE64. Here `LocalProgramsFolder`
is an authored `Programs` child of `LocalAppDataFolder`. A default uninstall
can remove it if empty. Stop before the standard `LocalAppDataFolder` itself. See the
[working fixture](internal/removefolderfixture/main.go) for both sequences.

### Target platform

`WithPlatform` sets the architecture recorded in the SummaryInformation
`Template` property. The default is `Platform_x64`.

```go
pkg := msi.NewPackage(). /* … */ WithPlatform(msi.Platform_Arm64)
```

| Constant | Template token | Target | Minimum installer |
| --- | --- | --- | --- |
| `Platform_Intel` | `Intel` | x86, 32-bit | 2.0 |
| `Platform_Intel64` | `Intel64` | Itanium / IA-64 | 2.0 |
| `Platform_x64` | `x64` | x86-64 (AMD64 / EM64T) | 2.0 |
| `Platform_Arm` | `Arm` | ARM, 32-bit | 5.0 |
| `Platform_Arm64` | `Arm64` | AArch64 | 5.0 |

`Platform_Intel64` means **Itanium**, not x86-64 — Intel's modern "Intel 64"
branding refers to AMD64, but the Windows Installer token does not. AMD64
packages use `Platform_x64`. These five are the only tokens Windows Installer
accepts; there is no `amd64` or `neutral` (the latter is an MSIX architecture).

The platform also drives:

- the minimum Windows Installer version in `PageCount` (PID 14) — Arm and Arm64
  require 5.0 rather than the 2.0 baseline;
- `msidbComponentAttributes64bit` on components of a 64-bit package, so their
  files land in the 64-bit locations and their registry rows bypass WOW6432Node
  redirection;
- which Program Files folder `InstallToProgramFiles()` selects —
  `ProgramFiles64Folder` for 64-bit platforms, `ProgramFilesFolder` otherwise.

Both defer to explicit configuration: a component with its own `WithAttributes`
call, or an install directory whose parent the caller declared, is left exactly
as authored. ICE80 then cross-checks the result, reporting an error if 64-bit
content (64-bit components, the `*64Folder` directories, 64-bit script custom
actions, or 64-bit registry searches) appears in a package whose `Template`
declares a 32-bit platform. ICE80 also reports a component and a directory of
different bitness, including a directory below a standard 32-bit or 64-bit
folder. These checks run in `WriteMSI`, not in `Build`; see
[COMPATIBILITY.md](COMPATIBILITY.md#component-and-directory-bitness).

### Environment variables

```go
component.WithEnvironment("=-*PATH", "[~];[INSTALLFOLDER]")
```

The name carries the Windows Installer prefixes (`=` set on install, `-` remove
on uninstall, `*` machine variable) and `[~]` in the value stands for the
existing value, as described for the
[Environment table](https://learn.microsoft.com/en-us/windows/win32/msi/environment-table).
The example appends the install folder to the machine `PATH` and removes only that
entry on uninstall. `RemoveEnvironmentStrings` and `WriteEnvironmentStrings` are
scheduled only when the table has rows.

`Build` rejects entries that break the table's rules:

- repeated prefixes, or more than one of `=`, `+` and `!`;
- no variable name after the prefixes, or `=` or NUL in it;
- a name or value over 255 characters, or NUL in the value;
- `[~]` with the `+` prefix, more than once, or anywhere but at the start or end;
- next to `[~]`, anything but a separator and one value that does not contain it;
- a `PATH` value without `[~]`, which would replace or delete the whole `PATH`, or
  with a separator other than `;`.

An empty value deletes the variable; it does not set it to an empty string.

### AppSearch schema

Registry, INI, component and directory searches always include the required
`Signature` table. It is empty unless `MatchingFile` adds real file signatures;
raw registry values keep their raw lookup semantics. Packages with no searches
do not gain search tables. This follows Microsoft's
[AppSearch contract](https://learn.microsoft.com/en-us/windows/win32/msi/appsearch-action)
and [RegLocator semantics](https://learn.microsoft.com/en-us/windows/win32/msi/reglocator-table).

### Signing (Authenticode)

```go
signer, _ := msi.NewSigner().
    WithPFX("codesign.pfx", "password").
    WithTimestampURL("http://timestamp.digicert.com").
    Build()
pkg := msi.NewPackage(). /* … */ WithSigner(signer)
// pkg.WriteMSI(out) emits a \x05DigitalSignature stream; msi.Verify(r) verifies it.
```

`WriteMSI` wraps signature-creation and timestamping failures in
`*msi.SigningError`. Classify these with `errors.As`, including through additional
wrappers; no error-text matching is needed:

```go
err := pkg.WriteMSI(out)
var signingErr *msi.SigningError
if errors.As(err, &signingErr) {
    // Handle a signature or timestamp failure.
}
if errors.Is(err, destinationErr) {
    // The destination writer's original error remains discoverable.
}
```

`SigningError.Unwrap()` returns the original cause, so `errors.Is` and
`errors.As` still reach private-key, HTTP transport, response-reading and parsing
errors. An unsuccessful timestamp HTTP status is also a `SigningError`.
Payload reading, cabinet construction, serialization, imprint reading and final
output-writer failures do not acquire this classification, even when a signer
is attached. Signer `Build` errors are returned directly; handle those at the
`Build` call. Successful signing and PackageCode derivation are unchanged.

### Transforms (MST) and patches (MSP)

```go
// Standalone transform between two packages:
tr, _ := msi.NewTransform().From(base).To(target).Build()
tr.WriteMST(out)

// Embedded per-language transform:
pkg.WithLanguage(msi.LangCode_enUS).
    WithLanguageTransform(msi.LangCode_deDE, func(de msi.PackageBuilder) {
        de.WithProductName("Meine Anwendung")
    })

// Patch (.msp) between an original and an upgraded product:
patch, _ := msi.NewPatch().From(base).To(upgraded).
    WithClassification("Update").AllowRemoval(true).
    WithPatchFamily("MyAppPatches", "1.0.1").Build()
patch.WriteMSP(out) // applied with: msiexec /p patch.msp
```

## Verification

Generated output is verified at several layers, all green in CI:

- **Unit/round-trip** — write → read-back table-by-table; deterministic-build and
  ICE-clean meta-tests; a pure-Go generate→apply oracle for transforms and
  patches.
- **External tooling** (`task verify-msi`) — `msiinfo`/`msidump`/`msiextract`,
  `cabextract -t`, and `osslsigncode verify` (which independently recomputes the
  signature imprint).
- **Real installer** — a `windows-latest` CI job installs the base MSI and applies
  the `.msp` with the real `msiexec`; locally `task smoke-wine` /
  `task patch-smoke-wine` do install / patch-apply against Wine.

## Requirements

- Go 1.25 or later.

## Per-user privileges and Unicode metadata

`WithAllUsers(false)` omits `ALLUSERS` and marks the package as non-elevating
(Summary WordCount `2 | 8`, minimum Windows Installer 4.0). Install resources
into locations writable by the installing user, such as an `INSTALLFOLDER`
resolved under LocalAppData, and use HKCU for registry resources. This flag does
not grant permission to install services, write HKLM, or write Program Files.
When using a runtime `INSTALLFOLDER` override with a registry component KeyPath,
persist and restore that location for maintenance, or pass the same override to
uninstall. The directory override is not automatically saved by this library.
Deferred custom actions, including `NoImpersonate()` actions, run with user
privileges in a non-elevating package; they must support that context.

`WithElevatedPrivileges(true)` explicitly restores the previous privilege
requirement for a per-user package that needs elevation. Conversely,
`WithElevatedPrivileges(false)` explicitly marks a package as non-elevating.
This override is independent of builder call order. Per-machine packages retain
their existing defaults (`ALLUSERS=1`, WordCount `2`).

Pass original UTF-8 names to `WithProductName` and `WithManufacturer`, including
accents and non-Latin text. Authoring chooses a deterministic Windows ANSI code
page that round trips **every** summary string exactly. ASCII-only summaries
retain code page 1252. There is no transliteration, normalization, replacement,
or identity seed change. If no supported ANSI code page preserves all names,
`WriteMSI` returns an error before writing the package.

Windows Installer's native summary reader returns empty strings for Unicode-only
code pages (1200, 65001, and 54936), including summaries written by Windows itself.
Consequently, supplementary characters cannot currently be authored in product
or manufacturer names; they are rejected explicitly. Reader support is broader:
`Open(...).Summary()` decodes Windows-1252, UTF-8, OLE CP_WINUNICODE (1200), GB18030,
and common legacy Windows encodings (932/936/949/950 and 1250–1258). Neutral or
unrecognized input code pages preserve their original bytes so `Open` remains
tolerant of existing MSI/MSP files.

Major-upgrade detection precedes launch conditions in both install sequences,
including silent installs. `MajorUpgrade().AllowDowngrades()` continues to disable
the downgrade block; author a separate open-ended `Upgrade` removal rule when
the newer product should also be removed:

```go
builder.MajorUpgrade().AllowDowngrades()
builder.Upgrade(upgradeCode).
    DetectRange(version, "").
    ActionProperty("REMOVE_NEWER")
```

Sources: [non-elevating packages](https://learn.microsoft.com/en-us/windows/win32/msi/authoring-packages-without-the-uac-dialog-box),
[WordCount flags](https://learn.microsoft.com/en-us/windows/win32/msi/word-count-summary),
[Summary code page](https://learn.microsoft.com/en-us/windows/win32/msi/codepage-summary),
[OLE CodePageString](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-oleps/a4c32611-5b79-4965-8f50-50639c138e16),
[Windows code pages](https://learn.microsoft.com/en-us/windows/win32/intl/code-page-identifiers).

## License

See [LICENSE](LICENSE) for details.
