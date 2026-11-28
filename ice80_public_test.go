package msi_test

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	msi "go.digitalxero.dev/go-msi"
)

const component64Bit int16 = 0x0100

// bitnessPackage builds an x64 package whose only component sits depth
// directories below root. A root other than TARGETDIR hangs off TARGETDIR.
func bitnessPackage(t *testing.T, root string, depth int, attrs int16, skip bool) msi.Package {
	t.Helper()
	b := msi.NewPackage().WithProductName("Bitness").WithManufacturer("go-msi").WithVersion("1.0.0").
		WithProductCode("{4B0F6E0B-6C0B-4C57-9A0C-8E1B2D3F4A51}").WithPlatform(msi.Platform_x64).WithAllUsers(true)
	if skip {
		b.WithSkipValidation()
	}
	dir := b.RootDirectory("TARGETDIR", "SourceDir")
	if root != "TARGETDIR" {
		defaultDir := "."
		if root == "CustomRoot" {
			defaultDir = "custom"
		}
		dir = dir.Subdirectory(root, defaultDir)
	}
	for i := 1; i <= depth; i++ {
		dir = dir.Subdirectory(fmt.Sprintf("LEVEL%d", i), fmt.Sprintf("level%d", i))
	}
	dir.Component("Payload").WithAttributes(attrs).AssociateToFeature("Main").
		WithFile("payload.txt", msi.FileSourceFromBytes([]byte("x")))
	b.Feature("Main").WithTitle("Main").WithLevel(1)
	pkg, err := b.Build()
	require.NoError(t, err, "Build runs no ICE validation")
	return pkg
}

func ice80Findings(t *testing.T, data []byte) []msi.Finding {
	t.Helper()
	validator, err := msi.NewValidator().WithICE("ICE80").Build()
	require.NoError(t, err)
	findings, err := validator.Validate(bytes.NewReader(data))
	require.NoError(t, err)
	return findings
}

func TestICE80ComponentDirectoryBitness(t *testing.T) {
	// want64 is nil for a directory that has no bitness of its own.
	is32, is64 := false, true
	roots := []struct {
		id     string
		want64 *bool
	}{
		{"ProgramFilesFolder", &is32},
		{"CommonFilesFolder", &is32},
		{"SystemFolder", &is32},
		{"ProgramFiles64Folder", &is64},
		{"CommonFiles64Folder", &is64},
		{"System64Folder", &is64},
		{"TARGETDIR", nil},
		{"CustomRoot", nil},
	}
	for _, root := range roots {
		for _, component64 := range []bool{false, true} {
			for depth := 0; depth <= 2; depth++ {
				t.Run(fmt.Sprintf("%s/64bit=%t/depth=%d", root.id, component64, depth), func(t *testing.T) {
					var attrs int16
					if component64 {
						attrs = component64Bit
					}
					mismatch := root.want64 != nil && *root.want64 != component64

					var data bytes.Buffer
					err := bitnessPackage(t, root.id, depth, attrs, false).WriteMSI(&data)
					if mismatch {
						require.ErrorContains(t, err, "ICE80")
					} else {
						require.NoError(t, err)
						assert.Empty(t, ice80Findings(t, data.Bytes()))
					}

					data.Reset()
					require.NoError(t, bitnessPackage(t, root.id, depth, attrs, true).WriteMSI(&data))
					findings := ice80Findings(t, data.Bytes())
					if !mismatch {
						assert.Empty(t, findings)
						return
					}
					require.Len(t, findings, 1)
					assert.Equal(t, msi.SeverityError, findings[0].Severity())
					assert.Equal(t, "Component", findings[0].Table())
					assert.Equal(t, "Directory_", findings[0].Column())
					assert.Contains(t, findings[0].RowKeys(), "Payload")
				})
			}
		}
	}
}
