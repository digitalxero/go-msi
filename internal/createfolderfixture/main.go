// Command createfolderfixture builds two fileless major upgrades for the
// machine and standard-user Windows Installer lifecycle tests.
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
		panic("usage: createfolderfixture <output-directory>")
	}
	out := os.Args[1]
	must(os.MkdirAll(out, 0o755))
	for i, scope := range []string{"machine", "user"} {
		name := "Go MSI Folders " + scope
		upgrade := fmt.Sprintf("{849AC709-F0EF-43C2-B8FA-9433E3B7C%d00}", i)
		var codes []string
		for version := 1; version <= 2; version++ {
			code := fmt.Sprintf("{849AC709-F0EF-43C2-B8FA-9433E3B7C%d0%d}", i, version)
			codes = append(codes, code)
			b := msi.NewPackage().WithProductName(name).WithManufacturer("go-msi").
				WithVersion(fmt.Sprintf("%d.0.0", version)).WithProductCode(code).
				WithUpgradeCode(upgrade).WithPlatform(msi.Platform_x64).WithAllUsers(scope == "machine")
			b.MajorUpgrade().Done()
			b.Feature("Main").WithTitle("Main").WithLevel(1)
			var root msi.DirectoryBuilder
			if scope == "user" {
				root = b.Directory("TARGETDIR").Subdirectory("LocalAppDataFolder", ".").
					Subdirectory("INSTALLFOLDER", name)
			} else {
				b.InstallToProgramFiles()
				root = b.RootDirectory("INSTALLFOLDER", name)
			}
			data := root.Subdirectory("Data", "Application Data")
			leaves := []string{"Cache", "Keep"}
			if version == 1 {
				leaves = append(leaves, "Retired")
			} else {
				leaves = append(leaves, "Added")
			}
			for _, leaf := range leaves {
				c, err := msi.CreateFolder(data.Subdirectory(leaf, leaf), "Folder"+leaf)
				must(err)
				c.AssociateToFeature("Main")
			}
			pkg, err := b.Build()
			must(err)
			var buf bytes.Buffer
			must(pkg.WriteMSI(&buf))
			must(os.WriteFile(filepath.Join(out, fmt.Sprintf("folders-%s-v%d.msi", scope, version)), buf.Bytes(), 0o644))
		}
		manifest, err := json.MarshalIndent(map[string]any{"upgrade": upgrade, "codes": codes, "directory": name}, "", "  ")
		must(err)
		must(os.WriteFile(filepath.Join(out, "folders-"+scope+".json"), manifest, 0o644))
	}
	fmt.Println("MSI_CREATEFOLDER_FIXTURES_OK")
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
