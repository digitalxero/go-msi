// Command ice80fixture authors packages whose component and directory bitness
// agree or differ, and records what the native ICE80 rule reports for each.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	msi "go.digitalxero.dev/go-msi"
)

type fixture struct {
	Name     string `json:"name"`
	Expected int    `json:"expected"`
	Native   int    `json:"native"`
	root     string
	depth    int
	attrs    int16
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: ice80fixture <output-directory>")
	}
	out, err := filepath.Abs(os.Args[1])
	must(err)
	must(os.MkdirAll(out, 0o755))
	const bit64 int16 = 0x0100
	fixtures := []fixture{
		{Name: "32in64-child", Expected: 1, root: "ProgramFiles64Folder", depth: 1},
		{Name: "32in64-grandchild", Expected: 1, root: "ProgramFiles64Folder", depth: 2},
		{Name: "64in32-child", Expected: 1, root: "ProgramFilesFolder", depth: 1, attrs: bit64},
		{Name: "64in32-grandchild", Expected: 1, root: "ProgramFilesFolder", depth: 2, attrs: bit64},
		{Name: "64in64-grandchild", root: "ProgramFiles64Folder", depth: 2, attrs: bit64},
		{Name: "32in32-grandchild", root: "ProgramFilesFolder", depth: 2},
	}
	validator, err := msi.NewValidator().WithICE("ICE80").Build()
	must(err)
	for i, f := range fixtures {
		b := msi.NewPackage().WithProductName("Go MSI ICE80 " + f.Name).WithManufacturer("go-msi").
			WithVersion("1.0.0").WithProductCode(fmt.Sprintf("{7D1C2A90-3E4B-4F1A-9C6D-8E80%08d}", i)).
			WithPlatform(msi.Platform_x64).WithAllUsers(true).WithSkipValidation()
		dir := b.RootDirectory("TARGETDIR", "SourceDir").Subdirectory(f.root, ".")
		for level := 1; level <= f.depth; level++ {
			dir = dir.Subdirectory(fmt.Sprintf("LEVEL%d", level), fmt.Sprintf("gomsi%d", level))
		}
		dir.Component("Payload").WithAttributes(f.attrs).AssociateToFeature("Main").
			WithFile("payload.txt", msi.FileSourceFromBytes([]byte(f.Name)))
		b.Feature("Main").WithTitle("Main").WithLevel(1)
		pkg, err := b.Build()
		must(err)
		var data bytes.Buffer
		must(pkg.WriteMSI(&data))
		findings, err := validator.Validate(bytes.NewReader(data.Bytes()))
		must(err)
		fixtures[i].Native = len(findings)
		must(os.WriteFile(filepath.Join(out, f.Name+".msi"), data.Bytes(), 0o644))
	}
	manifest, err := json.MarshalIndent(fixtures, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(out, "manifest.json"), manifest, 0o644))
	fmt.Println("MSI_ICE80_FIXTURES_OK")
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
