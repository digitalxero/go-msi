package msi_test

import (
	"bytes"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	msi "go.digitalxero.dev/go-msi"
)

func folderPackage(user bool) (msi.PackageBuilder, msi.DirectoryBuilder) {
	b := msi.NewPackage().WithProductName("Folders").WithManufacturer("go-msi").
		WithVersion("1.0.0").WithProductCode("{E274CEF6-1789-46F1-A590-96F70E681101}").
		WithUpgradeCode("{E274CEF6-1789-46F1-A590-96F70E681100}").WithAllUsers(!user)
	b.Feature("Main").WithTitle("Main").WithLevel(1)
	if user {
		return b, b.Directory("TARGETDIR").Subdirectory("LocalAppDataFolder", ".").
			Subdirectory("INSTALLFOLDER", "Folders")
	}
	return b, b.InstallToProgramFiles().RootDirectory("INSTALLFOLDER", "Folders")
}

func tableRows(t *testing.T, db msi.Database, table string) []msi.Row {
	t.Helper()
	rows, err := db.Table(table)
	require.NoError(t, err)
	return rows
}

func TestCreateFolderEmptyLeaf(t *testing.T) {
	b, root := folderPackage(false)
	cache := root.Subdirectory("Data", "data").Subdirectory("Cache", "cache")
	folder, err := msi.CreateFolder(cache, "CacheFolder")
	require.NoError(t, err)
	folder.AssociateToFeature("Main")

	data, db := authoredBytes(t, b)
	assert.Equal(t, []msi.Row{{"Directory_": "Cache", "Component_": "CacheFolder"}}, tableRows(t, db, "CreateFolder"))
	assert.Equal(t, []msi.Row{{"Feature_": "Main", "Component_": "CacheFolder"}}, tableRows(t, db, "FeatureComponents"))
	assert.Contains(t, tableRows(t, db, "Directory"), msi.Row{"Directory": "Cache", "Directory_Parent": "Data", "DefaultDir": "cache"})
	components := tableRows(t, db, "Component")
	require.Len(t, components, 1)
	assert.Equal(t, "CacheFolder", components[0]["Component"])
	assert.Equal(t, "Cache", components[0]["Directory_"])
	assert.Equal(t, component64Bit, components[0]["Attributes"])
	assert.Nil(t, components[0]["KeyPath"])
	assert.Regexp(t, `^\{[0-9A-F-]{36}\}$`, components[0]["ComponentId"])
	for _, table := range []string{"File", "Media"} {
		assert.Empty(t, tableRows(t, db, table))
	}
	for _, table := range []string{"Registry", "RemoveFile", "CustomAction"} {
		assert.NotContains(t, db.Tables(), table)
	}
	actions := tableRows(t, db, "InstallExecuteSequence")
	for name, seq := range map[string]int16{"RemoveFiles": 3500, "RemoveFolders": 3600, "CreateFolders": 3700, "InstallFiles": 4000} {
		assert.Contains(t, actions, msi.Row{"Action": name, "Condition": nil, "Sequence": seq})
	}
	for _, table := range []string{"InstallUISequence", "AdminExecuteSequence", "AdminUISequence", "AdvtExecuteSequence"} {
		assertNoFolderActions(t, tableRows(t, db, table))
	}
	v, err := msi.NewValidator().WithAllICEs().Build()
	require.NoError(t, err)
	findings, err := v.Validate(bytes.NewReader(data))
	require.NoError(t, err)
	assert.Empty(t, findings)
}

func assertNoFolderActions(t *testing.T, actions []msi.Row) {
	t.Helper()
	for _, row := range actions {
		assert.NotEqual(t, "RemoveFolders", row["Action"])
		assert.NotEqual(t, "CreateFolders", row["Action"])
	}
}

func TestCreateFolderIsOptIn(t *testing.T) {
	b, root := folderPackage(true)
	root.Subdirectory("Implicit", "implicit")
	root.Component("Existing").WithKeyPath(nil).AssociateToFeature("Main")
	require.NoError(t, b.AddTree(fstest.MapFS{
		"empty":      {Mode: fs.ModeDir},
		"readme.txt": {Data: []byte("documentation")},
	}, "INSTALLFOLDER", "Main"))
	db := openExamplePackage(t, b)
	for _, table := range []string{"CreateFolder", "RemoveFile", "Registry"} {
		assert.NotContains(t, db.Tables(), table)
	}
	assertNoFolderActions(t, tableRows(t, db, "InstallExecuteSequence"))
	assert.Len(t, tableRows(t, db, "Component"), 2)
	assert.Len(t, tableRows(t, db, "File"), 1)
}

func TestCreateFolderProfileOwnership(t *testing.T) {
	b, root := folderPackage(true)
	b.Feature("Optional").WithLevel(2)
	b.MajorUpgrade().Done()
	parent := root.Subdirectory("Parent", "Application Data")
	for _, id := range []string{"A", "B", "Parent"} {
		dir := parent
		if id != "Parent" {
			dir = parent.Subdirectory(id, id)
		}
		for range 2 { // reopening must not generate duplicate resources
			folder, err := msi.CreateFolder(dir, "Folder"+id)
			require.NoError(t, err)
			if id == "Parent" {
				folder.AssociateToFeature("Main")
			} else {
				b.Feature("Optional").AssociateComponent("Folder" + id)
			}
		}
	}
	root.Component("Other").AssociateToFeature("Main").
		RegistryKey(msi.RegistryRootHKCU, `Software\Example`).Value("Other", "existing").AsKeyPath()
	first, db := authoredBytes(t, b)
	second, _ := authoredBytes(t, b)
	assert.Equal(t, first, second)
	assert.Equal(t, 10, db.Summary().WordCount())
	assert.Len(t, tableRows(t, db, "CreateFolder"), 3)
	assert.Len(t, tableRows(t, db, "FeatureComponents"), 4)
	registry := tableRows(t, db, "Registry")
	require.Len(t, registry, 4)
	keyPaths := map[any]msi.Row{}
	for _, r := range registry {
		keyPaths[r["Registry"]] = r
	}
	for _, c := range tableRows(t, db, "Component") {
		require.Equal(t, component64Bit|4, c["Attributes"])
		r := keyPaths[c["KeyPath"]]
		require.Equal(t, c["Component"], r["Component_"])
		assert.Equal(t, int16(msi.RegistryRootHKCU), r["Root"])
		if c["Component"] == "Other" {
			assert.Equal(t, "Other", r["Name"])
			continue
		}
		assert.Equal(t, c["ComponentId"], r["Name"])
		assert.Equal(t, `Software\go-msi\Folders`, r["Key"])
		assert.Equal(t, "#1", r["Value"])
	}
	cleanup := tableRows(t, db, "RemoveFile")
	assert.Len(t, cleanup, 4)
	seen := map[any]any{}
	for _, r := range cleanup {
		assert.Nil(t, r["FileName"], "no wildcard or file deletion")
		assert.Equal(t, int16(2), r["InstallMode"], "removal only")
		seen[r["DirProperty"]] = r["Component_"]
	}
	assert.Equal(t, map[any]any{"A": "FolderA", "B": "FolderB", "Parent": "FolderParent", "INSTALLFOLDER": "FolderParent"}, seen)
}

func TestCreateFolderIdentity(t *testing.T) {
	build := func(user bool, leaf string, reverse bool, change func(msi.PackageBuilder)) ([]byte, msi.Database) {
		t.Helper()
		b, root := folderPackage(user)
		b.MajorUpgrade().Done()
		change(b)
		ids := []string{"Cache", "Spool"}
		if reverse {
			ids[0], ids[1] = ids[1], ids[0]
		}
		for _, id := range ids {
			name := id
			if id == "Cache" {
				name = leaf
			}
			c, err := msi.CreateFolder(root.Subdirectory(id, name), "Folder"+id)
			require.NoError(t, err)
			c.AssociateToFeature("Main")
		}
		return authoredBytes(t, b)
	}
	unchanged := func(msi.PackageBuilder) {}
	byID := func(db msi.Database) map[string]msi.Row {
		t.Helper()
		rows := map[string]msi.Row{}
		for _, r := range tableRows(t, db, "Component") {
			rows[r["Component"].(string)] = r
		}
		return rows
	}
	for _, user := range []bool{true, false} {
		before, v1 := build(user, "Cache", false, unchanged)
		again, _ := build(user, "Cache", true, unchanged)
		assert.Equal(t, before, again, "declaration order must not affect output")
		_, v2 := build(user, "TEMP|cache:source", true, func(b msi.PackageBuilder) {
			b.WithVersion("2.0.0").WithProductCode("{E274CEF6-1789-46F1-A590-96F70E681102}")
		})
		assert.NotEqual(t, v1.Summary().Revision(), v2.Summary().Revision())
		assert.Equal(t, byID(v1), byID(v2), "major upgrade and name aliases keep ownership")
		if user {
			for _, table := range []string{"Registry", "RemoveFile"} {
				assert.Equal(t, tableRows(t, v1, table), tableRows(t, v2, table))
			}
		}
		old := byID(v1)
		assert.NotEqual(t, old["FolderCache"]["ComponentId"], old["FolderSpool"]["ComponentId"])
		_, moved := build(user, "Elsewhere", false, unchanged)
		assert.NotEqual(t, old["FolderCache"]["ComponentId"], byID(moved)["FolderCache"]["ComponentId"])
		assert.Equal(t, old["FolderSpool"], byID(moved)["FolderSpool"])
		for _, change := range []func(msi.PackageBuilder){
			func(b msi.PackageBuilder) { b.WithUpgradeCode("{FFFFFFFF-1789-46F1-A590-96F70E681100}") },
			func(b msi.PackageBuilder) { b.WithPlatform(msi.Platform_Intel) },
		} {
			_, changed := build(user, "Cache", false, change)
			assert.NotEqual(t, old["FolderCache"]["ComponentId"], byID(changed)["FolderCache"]["ComponentId"])
		}
	}
}

func TestCreateFolderMixedWithFilesAndCustomActions(t *testing.T) {
	b, root := folderPackage(false)
	root.Component("Readme").AssociateToFeature("Main").
		WithFile("LONGDI~1", msi.FileSourceFromBytes([]byte("file contents")))
	_, before := authoredBytes(t, b)
	d := root.Subdirectory("Logs", "Long Directory")
	folder, err := msi.CreateFolder(d, "LogFolder")
	require.NoError(t, err)
	const guid = "{44444444-5555-4666-8888-999999999999}"
	folder.WithGUID(guid).WithAttributes(component64Bit).AssociateToFeature("Main")
	b.CustomAction("AfterCreate").SetProperty("TEST", "ok").ScheduleAfter(msi.InstallExecuteSequence, "CreateFolders", "")
	_, db := authoredBytes(t, b)
	for _, table := range []string{"File", "Media"} {
		assert.Equal(t, tableRows(t, before, table), tableRows(t, db, table))
	}
	assert.Contains(t, tableRows(t, db, "Directory"), msi.Row{"Directory": "Logs", "Directory_Parent": "INSTALLFOLDER", "DefaultDir": "LONGDI~2|Long Directory"})
	assert.Contains(t, tableRows(t, db, "Component"), msi.Row{"Component": "LogFolder", "ComponentId": guid, "Attributes": component64Bit, "Directory_": "Logs", "Condition": nil, "KeyPath": nil})
	assert.Contains(t, tableRows(t, db, "Component"), tableRows(t, before, "Component")[0])
	assert.Contains(t, tableRows(t, db, "InstallExecuteSequence"), msi.Row{"Action": "AfterCreate", "Condition": nil, "Sequence": int16(3701)})
}

func TestCreateFolderReservesBothTargetNames(t *testing.T) {
	b, root := folderPackage(false)
	folder, err := msi.CreateFolder(root.Subdirectory("Cache", "CACHE|ABCDEF~1.TXT"), "CacheFolder")
	require.NoError(t, err)
	folder.AssociateToFeature("Main")
	root.Component("File").AssociateToFeature("Main").
		WithFile("abcdef long.txt", msi.FileSourceFromBytes([]byte("data")))
	db := openExamplePackage(t, b)
	files := tableRows(t, db, "File")
	require.Len(t, files, 1)
	assert.Equal(t, "ABCDEF~2.TXT|abcdef long.txt", files[0]["FileName"])
}

func TestCreateFolderSharedDirectoryAndRepeatedLeafName(t *testing.T) {
	b, root := folderPackage(false)
	for _, parent := range []string{"First", "Second"} {
		cache := root.Subdirectory(parent, parent).Subdirectory(parent+"Cache", "Cache")
		c, err := msi.CreateFolder(cache, parent+"Folder")
		require.NoError(t, err)
		c.AssociateToFeature("Main")
	}
	b.Directory("FirstCache").Component("Payload").AssociateToFeature("Main").
		WithFile("readme.txt", msi.FileSourceFromBytes([]byte("existing payload")))
	db := openExamplePackage(t, b)
	assert.Len(t, tableRows(t, db, "CreateFolder"), 2)
	files := tableRows(t, db, "File")
	require.Len(t, files, 1)
	assert.Equal(t, "Payload", files[0]["Component_"])
	components := map[any]msi.Row{}
	for _, row := range tableRows(t, db, "Component") {
		components[row["Component"]] = row
	}
	require.Len(t, components, 3)
	assert.Equal(t, files[0]["File"], components["Payload"]["KeyPath"])
	assert.Equal(t, "FirstCache", components["Payload"]["Directory_"])
	assert.Nil(t, components["FirstFolder"]["KeyPath"])
	assert.NotEqual(t, components["FirstFolder"]["ComponentId"], components["SecondFolder"]["ComponentId"])
}

func TestCreateFolderUnderProfileInMachinePackage(t *testing.T) {
	var ids []any
	for _, allUsers := range []bool{false, true} {
		b, root := folderPackage(true)
		b.WithAllUsers(allUsers)
		c, err := msi.CreateFolder(root, "ProfileFolder")
		require.NoError(t, err)
		c.AssociateToFeature("Main")
		db := openExamplePackage(t, b)
		comps := tableRows(t, db, "Component")
		require.Len(t, comps, 1)
		ids = append(ids, comps[0]["ComponentId"])
		reg := tableRows(t, db, "Registry")
		require.Len(t, reg, 1)
		assert.Equal(t, int16(msi.RegistryRootHKCU), reg[0]["Root"])
		assert.Equal(t, reg[0]["Registry"], comps[0]["KeyPath"])
		assert.Equal(t, component64Bit|4, comps[0]["Attributes"])
		assert.Len(t, tableRows(t, db, "RemoveFile"), 1)
	}
	assert.NotEqual(t, ids[0], ids[1], "install scopes need distinct component GUIDs")
}

func TestCreateFolderFileCollisions(t *testing.T) {
	for _, tt := range []struct{ target, file string }{
		{"Cache", "CACHE"},
		{"ABC~1|A long cache name:source", "abc~1"},
		{"Long cache name", "long CACHE name"},
	} {
		t.Run(tt.file, func(t *testing.T) {
			b, root := folderPackage(false)
			alias := root.Subdirectory("Alias", ".:source")
			folder, err := msi.CreateFolder(alias.Subdirectory("Cache", tt.target), "CacheFolder")
			require.NoError(t, err)
			folder.AssociateToFeature("Main")
			root.Component("File").AssociateToFeature("Main").
				WithFile(tt.file, msi.FileSourceFromBytes([]byte("data")))
			pkg, err := b.Build()
			require.NoError(t, err)
			var buf bytes.Buffer
			require.ErrorContains(t, pkg.WriteMSI(&buf), "duplicate sibling")
			assert.Zero(t, buf.Len())
		})
	}
}

func TestCreateFolderRejectsConflictingOwners(t *testing.T) {
	b, root := folderPackage(false)
	cache := root.Subdirectory("Cache", "cache")
	_, err := msi.CreateFolder(cache, "Folder")
	require.NoError(t, err)
	root.Component("Other")
	for _, tt := range []struct {
		dir msi.DirectoryBuilder
		id  string
	}{
		{nil, "NoBuilder"}, {root, ""}, {root, "invalid id"}, {root, strings.Repeat("x", 73)},
		{b.Directory("TARGETDIR"), "Top"}, {b.Directory("SystemFolder"), "System"},
		{cache, "Conflicting"}, {root, "Folder"}, {root, "Other"},
	} {
		_, err := msi.CreateFolder(tt.dir, tt.id)
		assert.Error(t, err, tt.id)
	}
}

func TestCreateFolderRejectsInvalidComponents(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		configure  func(msi.ComponentBuilder)
	}{
		{"orphan", "ICE21", func(msi.ComponentBuilder) {}},
		{"missing feature", "Missing", func(c msi.ComponentBuilder) { c.AssociateToFeature("Missing") }},
		{"file", "no files", func(c msi.ComponentBuilder) {
			c.AssociateToFeature("Main").WithFile("real.txt", msi.FileSourceFromBytes([]byte("data")))
		}},
		{"key path", "key path", func(c msi.ComponentBuilder) { c.AssociateToFeature("Main").WithKeyPath("Other") }},
		{"registry", "key path", func(c msi.ComponentBuilder) {
			c.AssociateToFeature("Main").RegistryKey(msi.RegistryRootHKLM, `Software\Example`).Value("X", "1").AsKeyPath()
		}},
		{"attributes", "key path", func(c msi.ComponentBuilder) { c.AssociateToFeature("Main").WithAttributes(0x20) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, root := folderPackage(false)
			c, err := msi.CreateFolder(root, "Folder")
			require.NoError(t, err)
			tt.configure(c)
			pkg, err := b.Build()
			require.NoError(t, err)
			var buf bytes.Buffer
			require.ErrorContains(t, pkg.WriteMSI(&buf), tt.want)
			assert.Zero(t, buf.Len())
		})
	}
}

func TestCreateFolderRequiresARealTarget(t *testing.T) {
	for _, tt := range []struct {
		name string
		dir  func(msi.PackageBuilder) msi.DirectoryBuilder
		want string
	}{
		{"same directory", func(b msi.PackageBuilder) msi.DirectoryBuilder {
			return b.Directory("INSTALLFOLDER").Subdirectory("Alias", ".:src")
		}, "aliases its parent"},
		{"unparented directory", func(b msi.PackageBuilder) msi.DirectoryBuilder {
			return b.Directory("Missing")
		}, "TARGETDIR"},
		{"unparented profile", func(b msi.PackageBuilder) msi.DirectoryBuilder {
			return b.Directory("LocalAppDataFolder").Subdirectory("Missing", "Missing")
		}, "TARGETDIR"},
		{"cycle through target", func(b msi.PackageBuilder) msi.DirectoryBuilder {
			root := b.Directory("INSTALLFOLDER")
			root.Subdirectory("TARGETDIR", ".")
			return root
		}, "TARGETDIR"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, _ := folderPackage(false)
			c, err := msi.CreateFolder(tt.dir(b), "Folder")
			require.NoError(t, err)
			c.AssociateToFeature("Main")
			pkg, err := b.Build()
			require.NoError(t, err)
			var buf bytes.Buffer
			require.ErrorContains(t, pkg.WriteMSI(&buf), tt.want)
			assert.Zero(t, buf.Len())
		})
	}
}
