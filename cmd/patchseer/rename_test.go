package main

import (
	"bytes"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Sharing design §3.8: the task is \PatchSeer and runs %LOCALAPPDATA%\PatchSeer\bin\patchseer.exe.
func TestTaskXMLNamesPatchSeer(t *testing.T) {
	local := scheduleEnv(t)
	writeV1Settings(t, local)
	exe := filepath.Join(local, "prog.exe")
	os.WriteFile(exe, []byte("x"), 0o600)
	file, _ := os.Stat(exe)
	var out, errb bytes.Buffer
	code := cmdSchedule(&out, &errb, goodSID, func(string) (fs.FileInfo, error) { return file, nil }, time.Now())
	var d taskDef
	if err := xml.Unmarshal(out.Bytes(), &d); code != 0 || err != nil {
		t.Fatalf("exit %d, err %v, stderr %q", code, err, errb.String())
	}
	if d.RegistrationInfo.URI != `\PatchSeer` {
		t.Errorf("URI %q, want \\PatchSeer", d.RegistrationInfo.URI)
	}
	if !strings.HasSuffix(d.Actions.Exec.Command, `\PatchSeer\bin\patchseer.exe`) {
		t.Errorf("Exec Command %q, want it to end in \\PatchSeer\\bin\\patchseer.exe", d.Actions.Exec.Command)
	}
}
