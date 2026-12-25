//go:build windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Live test, 2026-12-14: after an install with a Chinese digest folder on an English Windows the report
// did not open, because the old opener (rundll32 url.dll) turns the path into the PC's old code page.
// A script stands in for the page, so the test sees that Windows opened this very file and puts no
// browser on the screen: the script writes a file beside itself.
func TestShellOpenReachesAFileInAnyFolder(t *testing.T) {
	r := func(codes ...rune) string { return string(codes) }
	for name, folder := range map[string]string{
		"plain":      "security-digest",
		"space":      "Test User & co",
		"accent":     "R" + r(0xE9) + "sum" + r(0xE9) + " digest",
		"greek":      r(0x3B1, 0x3B2, 0x3B3),
		"chinese":    r(0x5F20, 0x4F1F),
		"beyond-bmp": "a" + r(0x1F600) + "b",
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), folder)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			page := filepath.Join(dir, "page.cmd")
			if err := os.WriteFile(page, []byte("@echo off\r\necho x> \"%~dp0opened.txt\"\r\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := shellOpen(page, windows.SW_HIDE); err != nil {
				t.Fatalf("Windows could not open the file: %v", err)
			}
			for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
				if _, err := os.Stat(filepath.Join(dir, "opened.txt")); err == nil {
					return
				}
			}
			t.Fatal("no error, yet the file was not opened after 15 s")
		})
	}
}

// Install says "Opened the report." only on a nil error, so a page that is not there must be one.
func TestOpenReportOfAMissingPageIsAnError(t *testing.T) {
	if err := openReport(filepath.Join(t.TempDir(), "report.html")); err == nil {
		t.Fatal("no error for a page that does not exist")
	}
}
