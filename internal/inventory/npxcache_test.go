package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRaw writes body to path, making its folder.
func writeRaw(t *testing.T, path, body string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func npxEntry(t *testing.T, root, hash, name, spec, version, resolved string, withLock bool) {
	t.Helper()
	d := filepath.Join(root, "_npx", hash)
	os.MkdirAll(filepath.Join(d, "node_modules", filepath.FromSlash(name)), 0o700)
	os.WriteFile(filepath.Join(d, "package.json"), []byte(`{"dependencies":{"`+name+`":"`+spec+`"},"_npx":{}}`), 0o600)
	os.WriteFile(filepath.Join(d, "node_modules", filepath.FromSlash(name), "package.json"), []byte(`{"name":"`+name+`","version":"`+version+`"}`), 0o600)
	if withLock {
		os.WriteFile(filepath.Join(d, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/`+name+`":{"version":"`+version+`","resolved":"`+resolved+`"}}}`), 0o600)
	}
}

func TestNpxCacheVersions(t *testing.T) { // Review Focus 3; probe finding 8
	root := t.TempDir()
	npxEntry(t, root, "6583fba12287d067", "qrcode", "^1.5.4", "1.5.4", "https://registry.npmjs.org/qrcode/-/qrcode-1.5.4.tgz", true)
	npxEntry(t, root, "934e343ed3b069fe", "qrcode", "^1.6.0", "1.6.0", "https://registry.npmjs.org/qrcode/-/qrcode-1.6.0.tgz", true)
	npxEntry(t, root, "9833c18b2d85bc59", "@acme/secret", "^2.0.0", "2.0.0", "https://npm.acme.example/@acme/secret/-/secret-2.0.0.tgz", true)
	npxEntry(t, root, "e4dca21eace38e3e", "tsx", "^4.23.12", "4.23.12", "", false)
	os.MkdirAll(filepath.Join(root, "_npx", "9120cd5faef07a08"), 0o700) // an empty entry
	os.MkdirAll(filepath.Join(root, "_npx", "f19f78a55038d137"), 0o700)
	os.WriteFile(filepath.Join(root, "_npx", "f19f78a55038d137", "package.json"), []byte(`{"dependencies":{"a":"^1.0.0","b":"^1.0.0"}}`), 0o600)
	v, sk := NpxCacheVersions(root)
	if len(v) != 1 || strings.Join(v["qrcode"], ",") != "1.5.4,1.6.0" {
		t.Fatalf("versions %v", v)
	}
	if sk["npx cache entry not from the public registry"] != 1 || sk["npx cache entry without a lock"] != 1 || sk["npx cache entry without package.json"] != 1 || sk["npx cache entry with several packages"] != 1 {
		t.Fatalf("skipped %v", sk)
	}
	if v, _ := NpxCacheVersions(filepath.Join(root, "none")); len(v) != 0 {
		t.Fatal("no cache: nothing")
	}
}

// A dependency name is used as a path under node_modules: one that climbs out ("../escape") is
// refused, even when a matching file and lock entry are planted where it points.
func TestNpxCacheRefusesANameThatIsAPath(t *testing.T) {
	root := t.TempDir()
	e := filepath.Join(root, "_npx", "0123456789abcdef")
	writeRaw(t, filepath.Join(e, "package.json"), `{"dependencies":{"../escape":"^1.0.0"}}`)
	writeRaw(t, filepath.Join(e, "escape", "package.json"), `{"version":"1.0.0"}`) // node_modules\..\escape
	writeRaw(t, filepath.Join(e, "package-lock.json"), `{"packages":{"node_modules/../escape":{"version":"1.0.0","resolved":"https://registry.npmjs.org/x/-/x-1.0.0.tgz"}}}`)
	os.MkdirAll(filepath.Join(e, "node_modules"), 0o700)
	v, sk := NpxCacheVersions(root)
	if len(v) != 0 || sk["npx cache entry unreadable"] != 1 {
		t.Fatalf("versions %v skipped %v", v, sk)
	}
}

func TestNpmCacheDir(t *testing.T) {
	if d := NpmCacheDir(func(k string) string { return "" }, `C:\L`); d != `C:\L\npm-cache` {
		t.Fatal(d)
	}
	set := func(k string) string {
		if k == "npm_config_cache" {
			return `D:\c`
		}
		return ""
	}
	if d := NpmCacheDir(set, `C:\L`); d != `D:\c` {
		t.Fatal(d)
	}
}
