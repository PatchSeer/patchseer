//go:build windows

package main

import (
	"runtime"

	"golang.org/x/sys/windows"
)

// openReport hands the report file to Windows, which opens it in the default browser. It is not a
// server, and it is not given a URL: the only argument is the file this command just wrote.
func openReport(path string) error { return shellOpen(path, windows.SW_SHOWNORMAL) }

// shellOpen opens the file as a double-click does, and gives Windows' own error when it cannot (a
// missing file, no program for it). The path goes over as Unicode: rundll32 url.dll, used before, turned
// it into the PC's old code page and lost a Chinese folder on an English Windows (live test, 2026-12-14).
func shellOpen(path string, show int32) error {
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	// Windows may hand the file to a COM component, so COM is started on this one thread first, as
	// ShellExecute's documentation asks. A failure here is not fatal: most openers do not need it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED|windows.COINIT_DISABLE_OLE1DDE) == nil {
		defer windows.CoUninitialize()
	}
	return windows.ShellExecute(0, windows.StringToUTF16Ptr("open"), file, nil, nil, show)
}
