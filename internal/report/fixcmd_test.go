package report

import (
	"slices"
	"testing"
)

func TestCommandsExactForms(t *testing.T) {
	cases := []struct{ got, want string }{
		{wingetUpgrade("Notepad++.Notepad++"), "winget upgrade --id Notepad++.Notepad++ --exact --source winget"},
		{npmAuditFix(`C:\Users\u\projects\app-one`), `Set-Location -LiteralPath 'C:\Users\u\projects\app-one' -ErrorAction Stop; npm audit fix`},
		{uvUpgrade(`C:\Users\u\projects\app-two`, "pyasn1"), `Set-Location -LiteralPath 'C:\Users\u\projects\app-two' -ErrorAction Stop; uv lock --upgrade-package 'pyasn1'; uv sync`},
		{pipUpgrade(`C:\Users\u\projects\app-two\.venv\Scripts\python.exe`, "pyasn1"), `& 'C:\Users\u\projects\app-two\.venv\Scripts\python.exe' -m pip install --upgrade 'pyasn1'; & 'C:\Users\u\projects\app-two\.venv\Scripts\python.exe' -m pip check`},
		{windowsUpdateCommand, "Start-Process ms-settings:windowsupdate"},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("got %q, want %q", c.got, c.want)
		}
	}
}

// TestCommandsRefuseUnsafeText: text that could make PowerShell run something extra is refused,
// never escaped. A right single quote (U+2019) is read by PowerShell as a plain '.
func TestCommandsRefuseUnsafeText(t *testing.T) {
	q := string(rune(0x2019))
	badPaths := []string{`C:\it's here`, `C:\it` + q + `s here`, `C:\a'; Remove-Item x; '`, `C:\a` + q + `; calc; ` + q, "C:\\a`b", `C:\a$(calc)`,
		`C:\a;b`, "C:\\a\nb", `C:\Users\D` + string(rune(0xE4)) + `vid`, `\\server\share`, `projects\app`,
		`C:\a\..\b`, `C:\a"b`, `C:\a&b`, `C:\a|b`, `C:\a\\b`, `C:\a\`, ``}
	for _, p := range badPaths {
		if safePath(p) || npmAuditFix(p) != "" || uvUpgrade(p, "pyasn1") != "" || pipUpgrade(p+`\python.exe`, "pyasn1") != "" {
			t.Errorf("unsafe path %q was accepted", p)
		}
	}
	for _, p := range []string{`C:\`, `C:\Users\u\projects\app (old)\x+y_z-1.2`} {
		if !safePath(p) {
			t.Errorf("plain path %q was refused", p)
		}
	}
	badNames := []string{"x'; calc; '", "x" + q, "-r", "--index-url=http://h", "a b", "a;b", "a`b", "$(calc)", ""}
	for _, n := range badNames {
		if uvUpgrade(`C:\p`, n) != "" || pipUpgrade(`C:\p\python.exe`, n) != "" {
			t.Errorf("unsafe name %q was accepted", n)
		}
	}
	if !safeName("npm", "@vitest/mocker") || !safeName("PyPI", "pyasn1") {
		t.Error("a plain registry name was refused")
	}
	for _, id := range []string{"", "a b", "x;calc", "x'", "-x", "x" + q, "x`y"} {
		if wingetUpgrade(id) != "" {
			t.Errorf("unsafe winget ID %q was accepted", id)
		}
	}
}

// A command's note says what that command may leave undone (2026-12-09: winget could not upgrade a
// per-user Docker and lagged the fix for VS Code and Node.js; npm audit fix left 22 findings. 2026-12-10:
// pip upgraded pytest past what pytest-asyncio allowed, and a project's tests stopped loading).
func TestStepNotes(t *testing.T) {
	winget := fixStep{Command: wingetUpgrade("A.B")}
	npm := fixStep{Where: `C:\a`, Command: npmAuditFix(`C:\a`)}
	npm2 := fixStep{Where: `C:\b`, Command: npmAuditFix(`C:\b`)}
	pip := fixStep{Where: `C:\a`, Command: pipUpgrade(`C:\a\python.exe`, "pytest")}
	pip2 := fixStep{Where: `C:\b`, Command: pipUpgrade(`C:\b\python.exe`, "pytest")}
	cases := []struct {
		name  string
		steps []fixStep
		want  []string
	}{
		{"winget", []fixStep{winget}, []string{wingetNote}},
		{"npm in two folders, said once", []fixStep{npm, npm2}, []string{npmNote}},
		{"both, winget first", []fixStep{npm, winget}, []string{wingetNote, npmNote}},
		{"both, in the other order", []fixStep{winget, npm}, []string{wingetNote, npmNote}},
		{"pip in two environments, said once", []fixStep{pip, pip2}, []string{pipNote}},
		{"npm and pip", []fixStep{pip, npm}, []string{npmNote, pipNote}},
		{"uv", []fixStep{{Command: uvUpgrade(`C:\a`, "pyasn1")}}, nil},
		{"Windows Update", []fixStep{{Command: windowsUpdateCommand}}, nil},
		{"a folder with no command", []fixStep{{Where: `C:\a`}}, nil},
		{"no steps", nil, nil},
	}
	for _, c := range cases {
		if got := stepNotes(c.steps); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestPymanagerUpdateForms(t *testing.T) {
	if got, want := pymanagerUpdate("3.14-64"), "pymanager install --update 3.14-64"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	for _, tag := range []string{"3.14", "3.14-64; calc", "-u", "3.14.11150.0", "", "3.14-64\n", "x3.14-64"} {
		if got := pymanagerUpdate(tag); got != "" {
			t.Errorf("tag %q gave %q", tag, got)
		}
	}
}
