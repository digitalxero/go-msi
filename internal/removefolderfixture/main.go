// Command removefolderfixture authors a per-user package with RemoveFolder rows
// through the public API, for scripts/verify_remove_folder_windows.ps1.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	msi "go.digitalxero.dev/go-msi"
)

func main() {
	if len(os.Args) != 2 {
		panic("usage: removefolderfixture <output-directory>")
	}
	out, err := filepath.Abs(os.Args[1])
	must(err)
	must(os.MkdirAll(out, 0o755))
	code := "{9E4A7B12-3C58-4D96-A0F1-6B2D8C5E7001}"
	directory := "Go MSI Remove Folder"
	b := msi.NewPackage().WithProductName(directory).WithManufacturer("go-msi").WithVersion("1.0.0").
		WithProductCode(code).WithUpgradeCode("{9E4A7B12-3C58-4D96-A0F1-6B2D8C5E70FF}").
		WithPlatform(msi.Platform_Intel).WithAllUsers(false)
	vendor := b.Directory("TARGETDIR").Subdirectory("LocalAppDataFolder", ".").
		Subdirectory("LocalProgramsFolder", "Programs").Subdirectory("VendorDir", directory)
	root := vendor.Subdirectory("INSTALLFOLDER", "Product")
	root.Subdirectory("EMPTYDIR", "empty")
	root.Subdirectory("KEPTDIR", "kept")
	// a component in the user profile needs an HKCU key path (ICE38)
	component := root.Component("Payload").WithAttributes(0x4).AssociateToFeature("Main")
	component.WithFile("payload.txt", msi.FileSourceFromBytes([]byte("payload")))
	const key = `Software\GoMSIRemoveFolder`
	component.RegistryKey(msi.RegistryRootHKCU, key).Value("Location", "[INSTALLFOLDER]").AsKeyPath()
	b.WithProperty("SecureCustomProperties", "INSTALLFOLDER;SAVED_PATH")
	b.Search("SAVED_PATH").InRegistry(msi.RegistryRootHKCU, key, "Location").AsRawValue()
	for _, seq := range []msi.SequenceTable{msi.InstallUISequence, msi.InstallExecuteSequence} {
		b.CustomAction("RestoreLocation"+string(seq)).SetProperty("INSTALLFOLDER", "[SAVED_PATH]").
			ScheduleAfter(seq, "AppSearch", "SAVED_PATH AND NOT INSTALLFOLDER")
		b.CustomAction("DefaultLocation"+string(seq)).SetProperty("DefaultPath", `[LocalAppDataFolder]Programs\`+directory+`\Product\`).
			ScheduleBefore(seq, "CostInitialize", "1")
	}
	// children first, so that their parent is empty when its turn comes
	component.WithRemoveFolder("EMPTYDIR").WithRemoveFolder("KEPTDIR").
		WithRemoveFolder("INSTALLFOLDER")
	// Only install the parent cleanup marker when using the default tree.
	// Programs is also a custom profile directory in this tree (ICE64).
	cleanup := vendor.Component("ParentCleanup").AssociateToFeature("Main").
		WithRemoveFolder("VendorDir").WithRemoveFolder("LocalProgramsFolder")
	cleanup.RegistryKey(msi.RegistryRootHKCU, key).Value("DefaultParent", "1").AsKeyPath()
	must(msi.SetComponentCondition(cleanup, "NOT INSTALLFOLDER OR INSTALLFOLDER ~= DefaultPath"))
	b.Feature("Main").WithTitle("Main").WithLevel(1)
	pkg, err := b.Build()
	must(err)
	var data bytes.Buffer
	must(pkg.WriteMSI(&data))
	must(os.WriteFile(filepath.Join(out, "removefolder.msi"), data.Bytes(), 0o644))
	manifest, err := json.MarshalIndent(map[string]any{"code": code, "directory": directory}, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(out, "manifest.json"), manifest, 0o644))
	fmt.Println("MSI_REMOVE_FOLDER_FIXTURE_OK")
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
