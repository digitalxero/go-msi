package msi

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// CreateFolder installs dir even when it contains no files. Pass a custom
// directory from [NewPackage] and an unused component ID, then associate
// the returned component with a feature. Repeating the same declaration
// reopens the component. Windows Installer creates missing parents.
//
// Keep files in separate components. The key path is the directory itself
// for machine folders, or a DWORD named by the component GUID under
// HKCU\Software\go-msi\Folders for per-user and user-profile folders.
// Uninstall removes only empty folders. Empty custom parents may also be
// removed. Files and subdirectories created by the user are left intact.
func CreateFolder(dir DirectoryBuilder, componentID string) (ComponentBuilder, error) {
	d, ok := dir.(*dirHandle)
	if !ok || d == nil {
		return nil, fmt.Errorf("msi: CreateFolder requires a directory from NewPackage")
	}
	if !msiIdentifierPattern.MatchString(d.id) || len(d.id) > 72 || isFolderRoot(d.id) {
		return nil, fmt.Errorf("msi: CreateFolder requires a custom directory, got %q", d.id)
	}
	if !msiIdentifierPattern.MatchString(componentID) || len(componentID) > 72 {
		return nil, fmt.Errorf("msi: invalid CreateFolder component ID %q", componentID)
	}
	p := d.pkg
	if owner := p.createFolders[d.id]; owner != "" {
		if owner != componentID {
			return nil, fmt.Errorf("msi: directory %q already owned by component %q", d.id, owner)
		}
		return d.Component(owner), nil
	}
	if c := p.compEntries[componentID]; c != nil {
		return nil, fmt.Errorf("msi: CreateFolder component %q already used in directory %q", componentID, c.dirID)
	}
	if p.createFolders == nil {
		p.createFolders = make(map[string]string)
	}
	p.createFolders[d.id] = componentID
	return d.Component(componentID), nil
}

// These properties always resolve to the current profile, even for ALLUSERS=1.
// See https://learn.microsoft.com/windows/win32/msi/ice91.
func isProfileFolder(id string) bool {
	switch id {
	case "AppDataFolder", "LocalAppDataFolder", "PersonalFolder", "MyPicturesFolder",
		"FavoritesFolder", "NetHoodFolder", "PrintHoodFolder", "RecentFolder", "SendToFolder":
		return true
	}
	return false
}

func isFolderRoot(id string) bool {
	return id == "TARGETDIR" || msiStandardDirectories[id] || isProfileFolder(id)
}

// folderTarget returns the installation path used for GUID derivation and
// the custom directories requiring profile cleanup, from leaf to root.
// Source names, short aliases and same-directory parents do not move a target.
func (p *msiPackage) folderTarget(dir string) (target string, profileDirs []string, err error) {
	var names []string
	id := dir
	for !isFolderRoot(id) {
		e := p.dirEntries[id]
		if e == nil || e.parent == "" {
			return "", nil, fmt.Errorf("msi: CreateFolder directory %q is not rooted at TARGETDIR", dir)
		}
		part, _, _, err := directoryNameParts(cmp.Or(e.defaultDir, id))
		if err != nil {
			return "", nil, err
		}
		if part != "." {
			_, name, _, err := shortLongName(part)
			if err != nil {
				return "", nil, err
			}
			profileDirs = append(profileDirs, id)
			names = append(names, strings.ToUpper(name))
		} else if id == dir {
			return "", nil, fmt.Errorf("msi: CreateFolder directory %q aliases its parent", id)
		}
		id = e.parent
	}
	if root := p.dirEntries[id]; id != "TARGETDIR" && (root == nil || root.parent != "TARGETDIR") {
		return "", nil, fmt.Errorf("msi: CreateFolder requires standard directory %q under TARGETDIR", id)
	}
	if p.allUsers && !isProfileFolder(id) {
		profileDirs = nil
	}
	slices.Reverse(names)
	return id + "/" + strings.Join(names, "/"), profileDirs, nil
}

type folderComponent struct {
	guid, registryID string
}

// compileCreateFolders keeps synthesized rows local to this compilation so
// repeated writes and language transforms cannot accumulate registry entries.
func compileCreateFolders(p *msiPackage, db msiDatabaseBuilder, registry msiTable) (map[string]folderComponent, error) {
	create := createMSICreateFolderTable()
	remove := createMSIRemoveFileTable()
	cleanup := make(map[string]bool)
	owners := make(map[string]folderComponent, len(p.createFolders))
	for _, dir := range slices.Sorted(maps.Keys(p.createFolders)) {
		cid := p.createFolders[dir]
		c := p.compEntries[cid]
		const keyPathBits = msidbComponentAttributesODBCDataSource | msidbComponentAttributesRegistryKeyPath
		if len(c.files) != 0 || c.keyPath != nil || c.asKeyPathRegistry || c.attrs&keyPathBits != 0 {
			return nil, fmt.Errorf("msi: CreateFolder component %q must have no files or other key path", cid)
		}
		target, profileDirs, err := p.folderTarget(dir)
		if err != nil {
			return nil, err
		}
		f := folderComponent{guid: c.guid}
		if f.guid == "" {
			seed := fmt.Sprintf("folder|%s|%s|%t|%s", cmp.Or(p.upgradeCode, p.productCode), p.platformOrDefault(), p.allUsers, target)
			f.guid, err = msiGUIDv5(msiPackageNamespaceGUID, seed)
			if err != nil {
				return nil, err
			}
		}
		row := newMSIRowBuilder().WithColumns(create.columns()...).WithValues(dir, cid).Build()
		if err := create.addRow(row); err != nil {
			return nil, fmt.Errorf("msi: CreateFolder %q: %w", dir, err)
		}
		if len(profileDirs) > 0 {
			// Use the component's stable GUID, independent of registry row order.
			f.registryID = "folder_" + strings.ReplaceAll(strings.Trim(f.guid, "{}"), "-", "")
			row := newMSIRowBuilder().WithColumns(registry.columns()...).
				WithValues(f.registryID, int16(RegistryRootHKCU), `Software\go-msi\Folders`, f.guid, "#1", cid).Build()
			if err := registry.addRow(row); err != nil {
				return nil, fmt.Errorf("msi: CreateFolder registry key path %q: %w", dir, err)
			}
			// A roaming profile can already contain these folders (ICE64).
			// NULL FileName removes only an empty folder, mode 2 only on removal.
			for _, id := range profileDirs {
				// Each explicit parent must follow its own feature, even if
				// the first child is optional. Share implicit ancestors once.
				if cleanup[id] || (id != dir && p.createFolders[id] != "") {
					break
				}
				cleanup[id] = true
				hash := sha256.Sum256([]byte(id))
				key := fmt.Sprintf("rmfolder_%x", hash[:16])
				row := newMSIRowBuilder().WithColumns(remove.columns()...).WithValues(key, cid, nil, id, int16(2)).Build()
				if err := remove.addRow(row); err != nil {
					return nil, fmt.Errorf("msi: RemoveFile folder %q: %w", id, err)
				}
			}
		}
		owners[cid] = f
	}
	db.WithTable(create)
	if len(remove.rows()) != 0 {
		db.WithTable(remove)
	}
	return owners, nil
}
