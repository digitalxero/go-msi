package msi_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	msi "go.digitalxero.dev/go-msi"
)

func TestEnvironmentThroughPublicAPI(t *testing.T) {
	b := msi.NewPackage().WithProductName("Env").WithManufacturer("go-msi").WithVersion("1.0.0")
	c := b.RootDirectory("INSTALLFOLDER", "App").Component("Main").AssociateToFeature("Main")
	c.WithFile("app.exe", msi.FileSourceFromBytes([]byte("MZ"))).WithVersion("")
	c.WithEnvironment("=-*PATH", "[~];[INSTALLFOLDER]").WithEnvironment("=-*APP_HOME", "[INSTALLFOLDER]")
	b.Feature("Main").WithLevel(1)

	pkg, err := b.Build()
	require.NoError(t, err)
	var buf bytes.Buffer
	require.NoError(t, pkg.WriteMSI(&buf))
	db, err := msi.Open(bytes.NewReader(buf.Bytes()))
	require.NoError(t, err)
	rows, err := db.Table("Environment")
	require.NoError(t, err)
	names := []any{}
	for _, row := range rows {
		names = append(names, row["Name"])
	}
	assert.ElementsMatch(t, []any{"=-*PATH", "=-*APP_HOME"}, names)
}
