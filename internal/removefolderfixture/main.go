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
	root := b.Directory("TARGETDIR").Subdirectory("LocalAppDataFolder", ".").Subdirectory("APPDIR", directory)
	root.Subdirectory("EMPTYDIR", "empty")
	root.Subdirectory("KEPTDIR", "kept")
	// a component in the user profile needs an HKCU key path (ICE38)
	component := root.Component("Payload").WithAttributes(0x4).AssociateToFeature("Main")
	component.WithFile("payload.txt", msi.FileSourceFromBytes([]byte("payload")))
	component.RegistryKey(msi.RegistryRootHKCU, `Software\GoMSIRemoveFolder`).Value("Installed", "1").AsKeyPath()
	// children first, so that their parent is empty when its turn comes
	component.WithRemoveFolder("EMPTYDIR").WithRemoveFolder("KEPTDIR").
		WithRemoveFolder("APPDIR")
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
