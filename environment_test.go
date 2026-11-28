package msi

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func buildEnvironmentPackage(t *testing.T, vars map[string]string) msiDatabase {
	t.Helper()
	b := NewPackage().
		WithProductCode("{12345678-1234-1234-1234-123456789ABC}").
		WithProductName("Env").
		WithManufacturer("go-msi").
		WithVersion("1.0.0")
	c := b.RootDirectory("INSTALLFOLDER", "App").Component("Main").AssociateToFeature("F")
	c.WithFile("app.exe", FileSourceFromBytes([]byte("MZ"))).WithVersion("")
	for name, value := range vars {
		c.WithEnvironment(name, value)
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

func TestEnvironmentRowsAndActions(t *testing.T) {
	db := buildEnvironmentPackage(t, map[string]string{"=-*PATH": "[~];[INSTALLFOLDER]"})

	tbl, err := db.GetTable("Environment")
	require.NoError(t, err)
	rows := tbl.rows()
	require.Len(t, rows, 1)
	// Columns: [Environment(PK), Name, Value, Component_].
	v := rows[0].values()
	assert.Equal(t, "=-*PATH", v[1])
	assert.Equal(t, "[~];[INSTALLFOLDER]", v[2])
	assert.Equal(t, "Main", v[3])

	ies := "InstallExecuteSequence"
	assert.Equal(t, int16(3300), seqActionSeq(t, db, ies, "RemoveEnvironmentStrings"))
	assert.Equal(t, int16(5200), seqActionSeq(t, db, ies, "WriteEnvironmentStrings"))
}

func TestEnvironmentAbsentWhenUnused(t *testing.T) {
	db := buildEnvironmentPackage(t, nil)
	_, err := db.GetTable("Environment")
	assert.Error(t, err)
	for _, action := range []string{"RemoveEnvironmentStrings", "WriteEnvironmentStrings"} {
		assert.Equal(t, int16(-1), seqActionSeq(t, db, "InstallExecuteSequence", action), action)
	}
}

func TestEnvironmentValidation(t *testing.T) {
	long := strings.Repeat("a", 256)
	for _, tt := range []struct{ name, value, want string }{
		{"FOO", "x", ""},
		{"=-*PATH", "[~];[INSTALLFOLDER]", ""},
		{"*-=PATH", "[INSTALLFOLDER];[~]", ""},
		{"!-*Path", "[~];x", ""},
		{"+FOO", "x", ""},
		{"FOO", "[~]|a;b", ""},
		{"!-FOO", "", ""},
		{long[:255], long[:255], ""},
		{"", "x", "no variable name"},
		{"=-*", "x", "no variable name"},
		{"A=B", "x", "must not contain"},
		{"A\x00", "x", "must not contain"},
		{"=+FOO", "x", "prefix"},
		{"!=FOO", "x", "prefix"},
		{"--FOO", "x", "prefix"},
		{long, "x", "255"},
		{"FOO", long, "255"},
		{"FOO", "a\x00b", "NUL"},
		{"FOO", "a;[~];b", "[~]"},
		{"FOO", "[~];a;[~]", "[~]"},
		{"+FOO", "[~];a", "+"},
		{"+-*FOO", "a;[~]", "+"},
		{"FOO", "[~]", "separator"},
		{"FOO", "[~];", "separator"},
		{"FOO", "[~][INSTALLFOLDER]", "separator"},
		{"FOO", "[INSTALLFOLDER][~]", "separator"},
		{"FOO", "[~];a;b", "one value"},
		{"FOO", ";a;[~]", "one value"},
		{"FOO", "[~];a;", "one value"},
		{"=-*PATH", "[INSTALLFOLDER]", "PATH"},
		{"path", "x", "PATH"},
		{"!-PATH", "", "PATH"},
		{"+PATH", "x", "PATH"},
		{"=-*PATH", `[~]|C:\Tools`, `separator ";"`},
		{"=-*Path", `C:\Tools|[~]`, `separator ";"`},
	} {
		b := NewPackage().WithProductName("Env").WithManufacturer("go-msi").WithVersion("1.0.0")
		b.RootDirectory("INSTALLFOLDER", "App").Component("Main").WithEnvironment(tt.name, tt.value)
		_, err := b.Build()
		if tt.want == "" {
			assert.NoError(t, err, "%q=%q", tt.name, tt.value)
		} else {
			assert.ErrorContains(t, err, tt.want, "%q=%q", tt.name, tt.value)
		}
	}
}

func TestEnvironmentEmptyValueIsNull(t *testing.T) {
	db := buildEnvironmentPackage(t, map[string]string{"!-FOO": ""})
	tbl, err := db.GetTable("Environment")
	require.NoError(t, err)
	assert.Nil(t, tbl.rows()[0].values()[2])
}

// The column types of the Windows Installer schema: Name is localizable Text, Value
// is localizable, nullable Formatted.
func TestEnvironmentSchema(t *testing.T) {
	cols := map[string]msiCatalogColumn{}
	for _, def := range msiTableCatalog {
		if def.name == "Environment" {
			for _, c := range def.columns {
				cols[c.name] = c
			}
		}
	}
	assert.True(t, cols["Name"].localizable)
	assert.False(t, cols["Name"].nullable)
	assert.Equal(t, "Text", cols["Name"].category)
	assert.True(t, cols["Value"].localizable)
	assert.True(t, cols["Value"].nullable)
	assert.Equal(t, "Formatted", cols["Value"].category)
	assert.Equal(t, msiColFormatted, cols["Value"].colType)
}

// A row the table cannot hold is reported by the compiler, not dropped.
func TestCompileEnvironmentRowError(t *testing.T) {
	_, err := compileMSIPackage(&msiPackage{
		productName: "Env Row", manufacturer: "Tester", version: "1.0.0",
		dirEntries:         map[string]*dirEntry{"TARGETDIR": {id: "TARGETDIR", defaultDir: "SourceDir"}},
		environmentEntries: []environmentEntry{{value: "bar", component: "Main"}}, // Name is not nullable
	})
	require.ErrorContains(t, err, "Environment row")
}
