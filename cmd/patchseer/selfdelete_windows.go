//go:build windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// selfDelete starts cmd.exe from the system folder, detached and with no window, to wait about 3
// seconds (until this program has exited) and then delete exactly file and remove each of dirs in
// order, each only if empty (rmdir without /s). A path cmd.exe would read specially (a quote or a
// percent sign) is refused rather than escaped, and /v:off keeps a "!" in a path as it is.
func selfDelete(file string, dirs []string) error {
	root := os.Getenv("SystemRoot")
	if root == "" || !filepath.IsAbs(root) {
		return errors.New("SystemRoot is not an absolute path")
	}
	sys := filepath.Join(root, "System32")
	for _, p := range append([]string{file, sys}, dirs...) {
		if strings.ContainsAny(p, `"%`) || !filepath.IsAbs(p) {
			return errors.New("a path cmd.exe cannot be given safely")
		}
	}
	line := `"` + filepath.Join(sys, "PING.EXE") + `" -n 4 127.0.0.1 >NUL & del /f /q "` + file + `"`
	for _, d := range dirs {
		line += ` & rmdir "` + d + `"`
	}
	cmdExe := filepath.Join(sys, "cmd.exe")
	cmd := exec.Command(cmdExe)
	cmd.Dir = sys // never a folder it has to remove: Windows keeps a folder a program stands in
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       `"` + cmdExe + `" /d /v:off /c "` + line + `"`,
		CreationFlags: 0x08000000 | 0x00000200, // CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
