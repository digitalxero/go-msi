package msi_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	msi "go.digitalxero.dev/go-msi"
)

func TestComponentConditionCleanup(t *testing.T) {
	b := authoringPackage("payload")
	root := b.Directory("INSTALLFOLDER")
	root.Component("Payload").WithRemoveFolder("INSTALLFOLDER")
	cleanup := root.Component("Cleanup").AssociateToFeature("Main").WithRemoveFolder("ProgramMenuFolder")
	cleanup.RegistryKey(msi.RegistryRootHKCU, `Software\Test`).Value("Marker", "1").AsKeyPath()
	const condition = "NOT INSTALLFOLDER OR INSTALLFOLDER ~= DefaultPath"
	require.NoError(t, msi.SetComponentCondition(cleanup, "0"))
	require.NoError(t, msi.SetComponentCondition(root.Component("Cleanup"), condition))
	_, db := authoredBytes(t, b)
	components, err := db.Table("Component")
	require.NoError(t, err)
	require.Len(t, components, 2)
	for _, row := range components {
		if row["Component"] == "Cleanup" {
			assert.Equal(t, condition, row["Condition"])
			assert.NotEmpty(t, row["KeyPath"])
		} else {
			assert.Nil(t, row["Condition"])
		}
	}
	rows, err := db.Table("RemoveFile")
	require.NoError(t, err)
	owners := map[any]any{}
	for _, row := range rows {
		owners[row["DirProperty"]] = row["Component_"]
		assert.Nil(t, row["FileName"])
		assert.Equal(t, int16(2), row["InstallMode"])
	}
	assert.Equal(t, map[any]any{"ProgramMenuFolder": "Cleanup", "INSTALLFOLDER": "Payload"}, owners)
}

func TestComponentConditionValidationAndReset(t *testing.T) {
	require.Error(t, msi.SetComponentCondition(nil, "1"))
	b := authoringPackage("payload")
	c := b.Directory("INSTALLFOLDER").Component("Payload")
	require.NoError(t, msi.SetComponentCondition(c, strings.Repeat("A", 255)))
	for _, invalid := range []string{"  ", "A\x00B", strings.Repeat("A", 254) + "😀"} {
		require.Error(t, msi.SetComponentCondition(c, invalid))
	}
	require.NoError(t, msi.SetComponentCondition(c, ""))
	original, _ := authoredBytes(t, authoringPackage("payload"))
	reset, _ := authoredBytes(t, b)
	assert.Equal(t, original, reset)
}
