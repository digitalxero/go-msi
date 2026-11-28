// Command environmentfixture authors Environment table packages through the public
// API, for scripts/verify_environment_windows.ps1.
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
		panic("usage: environmentfixture <output-directory>")
	}
	out, err := filepath.Abs(os.Args[1])
	must(err)
	must(os.MkdirAll(out, 0o755))
	upgrade := "{7C3D1E52-9A44-4B0F-8E21-5D6A0C9B3F10}"
	codes := []string{"{2F8B6C1A-4D73-4E59-9B02-A1C7E5D40001}", "{2F8B6C1A-4D73-4E59-9B02-A1C7E5D40002}"}
	directory := "Go MSI Environment"
	for i, code := range codes {
		version := fmt.Sprintf("%d.0.0", i+1)
		b := msi.NewPackage().WithProductName(directory).WithManufacturer("go-msi").
			WithVersion(version).WithProductCode(code).WithUpgradeCode(upgrade).
			WithPlatform(msi.Platform_Intel).WithAllUsers(true).InstallToProgramFiles()
		b.MajorUpgrade().Done()
		component := b.RootDirectory("INSTALLFOLDER", directory).Component("Payload").AssociateToFeature("Main")
		component.WithFile("payload.txt", msi.FileSourceFromBytes([]byte(version)))
		component.WithEnvironment("=-*GOMSI_ENV_SET", "[INSTALLFOLDER]").
			WithEnvironment("=-*GOMSI_ENV_APPEND", "[~];[INSTALLFOLDER]").
			WithEnvironment("=-*GOMSI_ENV_PREPEND", "[INSTALLFOLDER];[~]").
			WithEnvironment("=-*PATH", "[~];[INSTALLFOLDER]")
		b.Feature("Main").WithTitle("Main").WithLevel(1)
		pkg, err := b.Build()
		must(err)
		var data bytes.Buffer
		must(pkg.WriteMSI(&data))
		must(os.WriteFile(filepath.Join(out, fmt.Sprintf("v%d.msi", i+1)), data.Bytes(), 0o644))
	}
	data, err := json.MarshalIndent(map[string]any{"upgrade": upgrade, "codes": codes, "directory": directory}, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(out, "manifest.json"), data, 0o644))
	fmt.Println("MSI_ENVIRONMENT_FIXTURES_OK")
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
