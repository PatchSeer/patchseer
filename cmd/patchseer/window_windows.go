//go:build windows

package main

import "golang.org/x/sys/windows"

var getConsoleWindow = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetConsoleWindow")

// consoleWindow is whether this process has a console window, for a scheduled run's status.json:
// "visible" when it has one, "none" when it has none, "unknown" when Windows cannot be asked.
// Any window counts as visible: the probe of 2026-12-13 found that under Windows Terminal the
// console's window is an invisible stand-in while Terminal shows the real one, so asking whether
// that window is visible would say "none" for a task that showed a window. Over-reporting a window
// is the safe direction: the report then says so, and the user looks.
func consoleWindow() string {
	if err := getConsoleWindow.Find(); err != nil {
		return "unknown"
	}
	h, _, _ := getConsoleWindow.Call()
	if h == 0 {
		return "none"
	}
	return "visible"
}
