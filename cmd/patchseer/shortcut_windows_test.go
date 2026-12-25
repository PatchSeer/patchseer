//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// windowsReadsShortcut gives the path Windows itself gets from a .url file: the URL as the shell
// reads it from the file, turned into a path as the shell turns it.
func windowsReadsShortcut(t *testing.T, file string) string {
	t.Helper()
	u16 := func(s string) uintptr {
		p, err := windows.UTF16PtrFromString(s)
		if err != nil {
			t.Fatal(err)
		}
		return uintptr(unsafe.Pointer(p))
	}
	var u, p [2084]uint16
	n, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetPrivateProfileStringW").Call(
		u16("InternetShortcut"), u16("URL"), u16(""), uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)), u16(file))
	if n == 0 {
		t.Fatalf("Windows reads no URL from %s", file)
	}
	size := uint32(len(p))
	if hr, _, _ := windows.NewLazySystemDLL("shlwapi.dll").NewProc("PathCreateFromUrlW").Call(
		uintptr(unsafe.Pointer(&u[0])), uintptr(unsafe.Pointer(&p[0])), uintptr(unsafe.Pointer(&size)), 0); hr != 0 {
		t.Fatalf("Windows makes no path of %q: 0x%X", windows.UTF16ToString(u[:]), hr)
	}
	return windows.UTF16ToString(p[:])
}

// Live test, 2026-12-14: in a digest folder with an accent the Start menu entry said "Windows cannot
// find" the page, because Windows decodes %XX in a file URL in its old code page, not as UTF-8.
// Whatever the folder is called, Windows must read back the very page that was written.
func TestStartMenuFileLeadsWindowsToThePage(t *testing.T) {
	r := func(codes ...rune) string { return string(codes) }
	for name, folder := range map[string]string{
		"plain":       "security-digest",
		"space":       "Test User",
		"accent":      "R" + r(0xE9) + "sum" + r(0xE9) + " digest",
		"greek":       r(0x3B1, 0x3B2, 0x3B3),
		"chinese":     r(0x5F20, 0x4F1F),
		"beyond-bmp":  "a" + r(0x1F600) + "b",
		"url-special": "100% #1 & a+b;c=d %41 [x]",
	} {
		t.Run(name, func(t *testing.T) {
			page := filepath.Join(t.TempDir(), folder, "report.html")
			file := filepath.Join(t.TempDir(), "PatchSeer report.url")
			if err := writeShortcut(file, page); err != nil {
				t.Fatal(err)
			}
			if got := windowsReadsShortcut(t, file); got != page {
				t.Errorf("Windows opens %q, want %q", got, page)
			}
		})
	}
}

// Live test, 2026-12-14: uninstall run from inside bin left bin and its parent behind, empty, because
// the waiting cmd.exe stood in bin itself.
func TestSelfDeleteFromInsideTheFolder(t *testing.T) {
	outer := filepath.Join(t.TempDir(), "Zo! & co")
	bin := filepath.Join(outer, "bin")
	os.MkdirAll(bin, 0o700)
	file := filepath.Join(bin, "patchseer.exe")
	os.WriteFile(file, []byte("x"), 0o600)
	here, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// Not t.Chdir: it keeps the folder it leaves open until the test ends.
	if err := os.Chdir(bin); err != nil {
		t.Fatal(err)
	}
	err = selfDelete(file, []string{bin, outer})
	// Leave, as the program exiting does: only the waiting cmd.exe may still stand in bin.
	if back := os.Chdir(here); err != nil || back != nil {
		t.Fatal(err, back)
	}
	waitGone(t, outer)
}
