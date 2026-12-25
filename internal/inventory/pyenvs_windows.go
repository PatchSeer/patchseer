//go:build windows

package inventory

import (
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

// pythonKeys are where PEP 514 registers Pythons: per user, and machine-wide in the 64-bit and the
// 32-bit view (by access flag, as uninstallKeys reads them).
var pythonKeys = []struct {
	root registry.Key
	view uint32
}{
	{registry.CURRENT_USER, 0},
	{registry.LOCAL_MACHINE, registry.WOW64_64KEY},
	{registry.LOCAL_MACHINE, registry.WOW64_32KEY},
}

// PythonRegistryPaths returns the install folder of every Python registered under PEP 514
// (Software\Python\<Company>\<Tag>\InstallPath, its default value), cleaned, absolute paths only,
// each once. A key that cannot be opened names nothing. Only the registry is read.
func PythonRegistryPaths() []string {
	var out []string
	seen := map[string]bool{}
	for _, pk := range pythonKeys {
		for _, company := range subKeys(pk.root, `Software\Python`, pk.view) {
			for _, tag := range subKeys(pk.root, `Software\Python\`+company, pk.view) {
				k, err := registry.OpenKey(pk.root, `Software\Python\`+company+`\`+tag+`\InstallPath`, registry.QUERY_VALUE|pk.view)
				if err != nil {
					continue
				}
				v, _, err := k.GetStringValue("")
				k.Close()
				if err != nil {
					continue
				}
				p, _ := cleanText(v)
				if p == "" || !filepath.IsAbs(p) || seen[fileKey(p)] {
					continue
				}
				seen[fileKey(p)] = true
				out = append(out, p)
			}
		}
	}
	return out
}

func subKeys(root registry.Key, path string, view uint32) []string {
	k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|view)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil
	}
	return names
}
