//go:build windows

package inventory

import (
	"context"
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const uninstallPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

// uninstallKey is one registry view of the Uninstall key. The machine-wide key is read in the
// 64-bit and the 32-bit view by access flag, which means the same on any build: a 32-bit build
// asking for the literal WOW6432Node path would be redirected. The per-user key is shared by both
// views.
type uninstallKey struct {
	root  registry.Key
	view  uint32 // registry.WOW64_64KEY, registry.WOW64_32KEY, or 0
	label string
}

var uninstallKeys = []uninstallKey{
	{registry.LOCAL_MACHINE, registry.WOW64_64KEY, "HKLM"},
	{registry.LOCAL_MACHINE, registry.WOW64_32KEY, "HKLM32"},
	{registry.CURRENT_USER, 0, "HKCU"},
}

func (uk uninstallKey) open() (registry.Key, error) {
	return registry.OpenKey(uk.root, uninstallPath, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|uk.view)
}

type RegistryPrograms struct{}

func (RegistryPrograms) Name() string { return "programs" }

func (RegistryPrograms) Read(ctx context.Context) Result {
	res := newResult("programs")
	var raw []rawProgram
	for _, uk := range uninstallKeys {
		k, err := uk.open()
		if err != nil {
			if errors.Is(err, registry.ErrNotExist) {
				res.Skipped["missing hive key "+uk.label]++
				continue
			}
			res.Err = fmt.Sprintf("open %s uninstall key: %v", uk.label, err)
			return res
		}
		names, err := k.ReadSubKeyNames(-1)
		if err != nil {
			k.Close()
			res.Err = fmt.Sprintf("list %s uninstall key: %v", uk.label, err)
			return res
		}
		for _, n := range names {
			sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE)
			if err != nil {
				res.Skipped["unreadable key"]++
				continue
			}
			p := rawProgram{hive: uk.label}
			p.name, _, _ = sk.GetStringValue("DisplayName")
			p.version, _, _ = sk.GetStringValue("DisplayVersion")
			p.publisher, _, _ = sk.GetStringValue("Publisher")
			p.parent, _, _ = sk.GetStringValue("ParentKeyName")
			p.releaseType, _, _ = sk.GetStringValue("ReleaseType")
			if v, _, err := sk.GetIntegerValue("SystemComponent"); err == nil && v == 1 {
				p.systemComponent = true
			}
			sk.Close()
			raw = append(raw, p)
		}
		k.Close()
	}
	res = programsFromRaw(raw, res)
	chrome, edge := readBrowserChannels() // the stable installs' channel (milestone 3d)
	applyBrowserChannels(res.Items, chrome, edge)
	return res
}

type WindowsBuild struct{}

func (WindowsBuild) Name() string { return "windows" }

// Read returns Windows' build AND update revision (e.g. 22631.4317): the revision is what shows
// whether a patch is installed (spec §2.1).
func (WindowsBuild) Read(ctx context.Context) Result {
	res := newResult("windows")
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		res.Err = fmt.Sprintf("open CurrentVersion: %v", err)
		return res
	}
	defer k.Close()
	build, _, err := k.GetStringValue("CurrentBuild")
	if err != nil || build == "" {
		res.Err = "CurrentBuild missing"
		return res
	}
	ubr, _, err := k.GetIntegerValue("UBR")
	if err != nil {
		res.Err = "UBR (update revision) missing"
		return res
	}
	display, _, _ := k.GetStringValue("DisplayVersion")
	product, _, _ := k.GetStringValue("ProductName")
	installType, _, _ := k.GetStringValue("InstallationType") // Client, Server or Server Core
	res.Count = 1
	res.Items = []Item{windowsItem(build, ubr, display, product, installType, archName(nativeMachine(), runtime.GOARCH))}
	return res
}

// nativeMachine is the PC's own machine type, not this process's: an x64 build emulated on an
// ARM64 PC gets ARM64. 0 when Windows cannot say (IsWow64Process2 is missing before 1709).
func nativeMachine() uint16 {
	var process, native uint16
	if err := windows.IsWow64Process2(windows.CurrentProcess(), &process, &native); err != nil {
		return 0
	}
	return native
}
