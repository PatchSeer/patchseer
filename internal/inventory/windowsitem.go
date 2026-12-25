package inventory

import (
	"fmt"
	"strconv"
	"strings"
)

// IMAGE_FILE_MACHINE_* values (winnt.h), as IsWow64Process2 reports them.
const (
	machineI386  = 0x014C
	machineAMD64 = 0x8664
	machineARM64 = 0xAA64
)

// windowsItem builds the Windows item from the registry's CurrentVersion values and the PC's
// architecture (archName). It is pure and carries no build tag, so it is tested on every system;
// registry text is cleaned like all other text read (spec §7.2).
func windowsItem(build string, ubr uint64, display, product, installType, arch string) Item {
	b, r1 := cleanText(build)
	d, r2 := cleanText(display)
	p, r3 := cleanText(product)
	it, r4 := cleanText(installType)
	n, _ := strconv.Atoi(b) // not a number: 0, and the family is "unknown"
	return markHidden(Item{Kind: KindWindows, Name: "Windows", Version: fmt.Sprintf("%s.%d", b, ubr),
		Source: "registry", Extra: map[string]string{"display_version": d, "product_name": p,
			"installation_type": it, "arch": arch, "family": windowsFamily(n, it)}}, r1, r2, r3, r4)
}

// archName names the PC's own architecture from the native machine type. machine 0 means Windows
// could not say (IsWow64Process2 arrived in Windows 10 1709); the build's own architecture is then
// the PC's for amd64 and arm64 (no ARM64 Windows predates 1709), and unknown for 386, which may be
// running under WOW64 on an x64 PC.
func archName(machine uint16, goarch string) string {
	switch machine {
	case machineAMD64:
		return "x64"
	case machineARM64:
		return "arm64"
	case machineI386:
		return "x86"
	case 0:
		switch goarch {
		case "amd64":
			return "x64"
		case "arm64":
			return "arm64"
		}
	}
	return "unknown"
}

// windowsFamily is "server" for any server installation (Server, Server Core, Nano Server), else
// decided by the build number: Windows 11 starts at 22000, Windows 10 at 10240. It never reads
// ProductName, which still says "Windows 10" on Windows 11.
func windowsFamily(build int, installationType string) string {
	switch {
	case strings.Contains(installationType, "Server"):
		return "server"
	case build >= 22000:
		return "windows11"
	case build >= 10240:
		return "windows10"
	}
	return "unknown"
}
