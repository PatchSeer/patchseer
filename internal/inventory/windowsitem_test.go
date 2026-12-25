package inventory

import "testing"

// The architecture is the PC's own, not the build's: an x64 build runs emulated on an ARM64 PC,
// and Windows updates for that PC are ARM64 ones (portability P20).
func TestArchName(t *testing.T) {
	cases := []struct {
		machine uint16
		goarch  string
		want    string
	}{
		{0x8664, "amd64", "x64"},
		{0xAA64, "amd64", "arm64"}, // x64 emulation on an ARM64 PC
		{0xAA64, "arm64", "arm64"},
		{0x8664, "386", "x64"}, // a 32-bit build under WOW64 on an x64 PC
		{0x014C, "386", "x86"},
		{0, "amd64", "x64"}, // Windows could not say (before 1709, which never ran on ARM64)
		{0, "arm64", "arm64"},
		{0, "386", "unknown"}, // may be WOW64 on an x64 PC: cannot tell
		{0x01C4, "arm", "unknown"},
	}
	for _, c := range cases {
		if got := archName(c.machine, c.goarch); got != c.want {
			t.Errorf("archName(%#x, %q) = %q, want %q", c.machine, c.goarch, got, c.want)
		}
	}
}

func TestWindowsFamily(t *testing.T) {
	cases := []struct {
		build int
		typ   string
		want  string
	}{
		{22000, "Client", "windows11"}, // the first Windows 11 build
		{21999, "Client", "windows10"},
		{19045, "Client", "windows10"},
		{10240, "Client", "windows10"}, // the first Windows 10 build
		{26200, "Client", "windows11"},
		{22631, "", "windows11"}, // InstallationType missing: the build decides
		{19045, "", "windows10"},
		{20348, "Server", "server"},
		{26100, "Server Core", "server"},
		{20348, "Nano Server", "server"},
		{9600, "Client", "unknown"}, // older than Windows 10 (Go itself needs Windows 10)
		{0, "Client", "unknown"},    // CurrentBuild was not a number
	}
	for _, c := range cases {
		if got := windowsFamily(c.build, c.typ); got != c.want {
			t.Errorf("windowsFamily(%d, %q) = %q, want %q", c.build, c.typ, got, c.want)
		}
	}
}

// ProductName says "Windows 10" on Windows 11 (Microsoft never changed it), so the family comes
// from the build number and InstallationType only.
func TestWindowsItemRecordsArchAndFamily(t *testing.T) {
	it := windowsItem("22631", 4317, "23H2", "Windows 10 Pro", "Client", "arm64")
	want := map[string]string{"arch": "arm64", "installation_type": "Client", "family": "windows11",
		"product_name": "Windows 10 Pro", "display_version": "23H2"}
	for k, v := range want {
		if it.Extra[k] != v {
			t.Errorf("Extra[%q] = %q, want %q (Extra %q)", k, it.Extra[k], v, it.Extra)
		}
	}
	if it.Version != "22631.4317" || flagged(it) {
		t.Errorf("Version = %q, flagged = %v", it.Version, flagged(it))
	}
	if f := windowsItem("20348", 2700, "", "Windows Server 2022 Datacenter", "Server Core", "x64").Extra["family"]; f != "server" {
		t.Errorf("Server Core family = %q, want server", f)
	}
	if f := windowsItem("x", 1, "", "Windows 11 Pro", "Client", "x64").Extra["family"]; f != "unknown" {
		t.Errorf("a build that is not a number: family = %q, want unknown (never guessed from ProductName)", f)
	}
}
