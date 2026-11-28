package msi

import (
	"bytes"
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
}
