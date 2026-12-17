package msi

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildRemoveFolderMSI(t *testing.T, directories ...string) msiDatabase {
	t.Helper()
	b := NewPackage().
		WithProductCode("{12345678-1234-1234-1234-123456789ABC}").
		WithProductName("Remove Folder").
		WithManufacturer("go-msix").
		WithVersion("1.0.0")
	component := b.RootDirectory("INSTALLFOLDER", "App").Component("Main").AssociateToFeature("F")
	component.WithFile("a.exe", FileSourceFromBytes([]byte("MZ")))
	for _, directory := range directories {
		component.WithRemoveFolder(directory)
	}
	b.Feature("F").WithLevel(1)
	pkg, err := b.Build()
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, pkg.WriteMSI(&buf))
	db, err := readMSIDatabase(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	require.NoError(t, db.validate())
	return db
}

func TestWithRemoveFolder(t *testing.T) {
	db := buildRemoveFolderMSI(t, "INSTALLFOLDER", "ProgramMenuFolder")
	table, err := db.GetTable("RemoveFile")
	require.NoError(t, err)

	keys := map[any]bool{}
	var directories []any
	for _, row := range table.rows() {
		v := row.values()
		keys[v[0]] = true
		assert.Equal(t, "Main", v[1])
		assert.Nil(t, v[2], "a NULL FileName removes the folder itself")
		directories = append(directories, v[3])
		assert.Equal(t, int16(2), v[4], "msidbRemoveFileInstallModeOnRemove")
	}
	assert.Len(t, keys, 2)
	assert.ElementsMatch(t, []any{"INSTALLFOLDER", "ProgramMenuFolder"}, directories)

	directoryTable, err := db.GetTable("Directory")
	require.NoError(t, err)
	var declared []any
	for _, row := range directoryTable.rows() {
		declared = append(declared, row.values()[0])
	}
	assert.Contains(t, declared, "ProgramMenuFolder", "standard directories are declared on demand")
}

func TestWithoutRemoveFolderThereIsNoTable(t *testing.T) {
	_, err := buildRemoveFolderMSI(t).GetTable("RemoveFile")
	assert.Error(t, err)
}

func TestWithRemoveFolderRequiresADirectory(t *testing.T) {
	b := NewPackage().
		WithProductName("Remove Folder").
		WithManufacturer("go-msix").
		WithVersion("1.0.0")
	b.RootDirectory("INSTALLFOLDER", "App").Component("Main").WithRemoveFolder("")
	_, err := b.Build()
	require.ErrorContains(t, err, "RemoveFolder")
}

// The columns follow the Windows Installer RemoveFile table.
func TestRemoveFileSchema(t *testing.T) {
	columns := createMSIRemoveFileTable().columns()
	require.Len(t, columns, 5)
	assert.True(t, columns[2].isNullable())
	assert.True(t, columns[2].isLocalizable())
	assert.False(t, columns[3].isNullable(), "DirProperty")
	assert.False(t, columns[4].isNullable(), "InstallMode")

	for _, def := range msiTableCatalog {
		if def.name == "RemoveFile" {
			assert.Equal(t, "WildCardFilename", def.columns[2].category)
		}
	}
	// and the written _Validation row says the same
	validation, err := buildRemoveFolderMSI(t, "INSTALLFOLDER").GetTable("_Validation")
	require.NoError(t, err)
	// Columns: [Table, Column, Nullable, MinValue, MaxValue, KeyTable, KeyColumn, Category, ...].
	found := false
	for _, row := range validation.rows() {
		if v := row.values(); v[0] == "RemoveFile" && v[1] == "FileName" {
			found = true
			assert.Equal(t, "Y", v[2])
			assert.Equal(t, "WildCardFilename", v[7])
		}
	}
	assert.True(t, found, "no _Validation row for RemoveFile.FileName")
}

// A row the table cannot hold is reported by the compiler, not dropped.
func TestCompileRemoveFolderRowError(t *testing.T) {
	_, err := compileMSIPackage(&msiPackage{
		productName: "Remove Row", manufacturer: "Tester", version: "1.0.0",
		dirEntries:          map[string]*dirEntry{"TARGETDIR": {id: "TARGETDIR", defaultDir: "SourceDir"}},
		removeFolderEntries: []removeFolderEntry{{component: "Main"}}, // DirProperty is not nullable
	})
	require.ErrorContains(t, err, "RemoveFile row")
}
