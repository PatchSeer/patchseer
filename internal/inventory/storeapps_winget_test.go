package inventory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseAppxMarksSparsePackages(t *testing.T) { // Review Focus 2; probe 2026-10-23
	rows := `[{"Name":"NotepadPlusPlus","Version":"1.0.0.0","Publisher":"CN=Notepad++, O=Notepad++","IsFramework":false,"PackageFamilyName":"NotepadPlusPlus_2247w0b46hfww","SignatureKind":"Developer","ExternalContent":"true"},
{"Name":"Claude","Version":"3.6556.1.0","Publisher":"CN=Anthropic, O=Anthropic","IsFramework":false,"PackageFamilyName":"Claude_pzs8sxrjxfjjc","SignatureKind":"Developer","ExternalContent":""},
{"Name":"Vendor.App","Version":"2.0.0.0","Publisher":"CN=Vendor","IsFramework":false,"PackageFamilyName":"Vendor.App_abcdefghijklm","SignatureKind":"Store","ExternalContent":"unread"}]`
	res := parseAppx([]byte(rows), newResult("store_apps"))
	if res.Err != "" || res.Count != 3 || len(res.Items) != 3 {
		t.Fatalf("%+v", res)
	}
	by := map[string]Item{}
	for _, it := range res.Items {
		by[it.Name] = it
	}
	if by["NotepadPlusPlus"].Extra["sparse"] != "1" || by["NotepadPlusPlus"].Extra["family"] != "NotepadPlusPlus_2247w0b46hfww" || by["NotepadPlusPlus"].Extra["signature"] != "developer" {
		t.Fatalf("sparse package: %+v", by["NotepadPlusPlus"])
	}
	if by["Claude"].Extra["sparse"] != "" || by["Claude"].Extra["family"] != "Claude_pzs8sxrjxfjjc" {
		t.Fatalf("a real app: %+v", by["Claude"])
	}
	if by["Vendor.App"].Extra["sparse"] != "" || res.Skipped["package manifest not read"] != 1 {
		t.Fatalf("unread manifest is a product, counted: %+v skipped %v", by["Vendor.App"], res.Skipped)
	}
}

func TestStoreAppsCommandReadsTheManifestFlag(t *testing.T) {
	var got []string
	fake := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		got = args
		return []byte(`[]`), nil
	}
	StoreApps{Run: fake, SystemRoot: `C:\Windows`}.Read(context.Background())
	cmd := got[len(got)-1]
	for _, want := range []string{"Get-AppxPackageManifest", "AllowExternalContent", "PackageFamilyName", "SignatureKind", "ConvertTo-Json -Compress"} {
		if !strings.Contains(cmd, want) {
			t.Fatalf("command lacks %q: %s", want, cmd)
		}
	}
}

func TestParseAppxArrayWithBOM(t *testing.T) {
	r := parseAppx(fixture(t, "appx-array.json"), newResult("store_apps"))
	if r.Err != "" || r.Count != 2 || len(r.Items) != 2 {
		t.Fatalf("got %+v", r)
	}
	if r.Items[0].Publisher != "Anthropic, PBC" || r.Items[1].Extra["framework"] != "1" {
		t.Fatalf("items = %+v", r.Items)
	}
}

func TestParseAppxSingleObject(t *testing.T) {
	r := parseAppx(fixture(t, "appx-single.json"), newResult("store_apps"))
	if r.Err != "" || r.Count != 1 || r.Items[0].Name != "com.tinyspeck.slackdesktop" {
		t.Fatalf("got %+v", r)
	}
}

func TestParseAppxGarbageIsAnError(t *testing.T) {
	if r := parseAppx([]byte("WARNING: something"), newResult("store_apps")); r.Err == "" {
		t.Fatal("unparseable output must be an error, never zero apps")
	}
}

func TestStoreAppsRunsPowerShellSafely(t *testing.T) {
	var gotExe string
	var gotArgs []string
	fake := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		gotExe, gotArgs = exe, args
		return []byte(`[]`), nil
	}
	StoreApps{Run: fake, SystemRoot: `C:\Windows`}.Read(context.Background())
	if gotExe != `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` {
		t.Fatalf("exe = %q", gotExe)
	}
	if gotArgs[0] != "-NoProfile" || gotArgs[1] != "-NonInteractive" {
		t.Fatalf("args = %q", gotArgs)
	}
}

func TestParseWingetExport(t *testing.T) {
	r := parseWingetExport(fixture(t, "winget-export.json"), newResult("winget"))
	if r.Err != "" || r.Count != 2 || r.Items[0].ID != "Git.Git" || r.Items[0].Version != "2.51.0" {
		t.Fatalf("got %+v", r)
	}
}

// winget is a packaged app: Windows hides other apps' AppData\Local folders from it, so it can
// only write its export to a temp folder (found on the first practice run, 2026-10-14). Each run
// gets its own folder, removed after reading, so a practice and a real run never collide.
func TestWingetExportsToAPrivateTempFolderAndRemovesIt(t *testing.T) {
	base := t.TempDir()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "Microsoft", "WindowsApps"), 0o700)
	os.WriteFile(filepath.Join(dir, "Microsoft", "WindowsApps", "winget.exe"), nil, 0o600)
	var outPath string
	fake := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		for i, a := range args {
			if a == "--output" {
				outPath = args[i+1]
			}
		}
		return nil, os.WriteFile(outPath, fixture(t, "winget-export.json"), 0o600)
	}
	r := Winget{Run: fake, LocalAppData: dir, TempDir: base}.Read(context.Background())
	if r.Err != "" || r.Count != 2 {
		t.Fatalf("got %+v", r)
	}
	folder := filepath.Dir(outPath)
	if filepath.Dir(folder) != base || !strings.HasPrefix(filepath.Base(folder), "patchseer-winget-") {
		t.Fatalf("export written to %q, want a patchseer-winget-* folder directly under %q", outPath, base)
	}
	if _, err := os.Stat(folder); err == nil {
		t.Fatalf("temp folder %q was left behind (it lists installed software)", folder)
	}
}

func TestWingetAbsentIsNotPresentOnlyWhenAppInstallerIsAbsent(t *testing.T) { // Question 44
	for _, c := range []struct {
		name, answer string
		fail         error
		present      bool
		errContains  string
	}{
		{"no App Installer", "0\r\n", nil, false, ""},
		{"App Installer present, alias off", "1\r\n", nil, true, "winget.exe is missing"},
		{"the check failed", "", errors.New("powershell exited with code 1"), true, "could not be checked"},
		{"the check answered no count", "\r\n", nil, true, "could not be checked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			local := t.TempDir() // no WindowsApps\winget.exe
			var calls []string
			fake := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
				calls = append(calls, filepath.Base(exe)+" "+strings.Join(args, " "))
				return []byte(c.answer), c.fail
			}
			res := Winget{Run: fake, LocalAppData: local, TempDir: t.TempDir(), SystemRoot: `C:\Windows`}.Read(context.Background())
			if res.Present != c.present || (c.errContains == "" && res.Err != "") || (c.errContains != "" && !strings.Contains(res.Err, c.errContains)) {
				t.Fatalf("%+v", res)
			}
			if !c.present && res.Skipped["winget not installed"] != 1 {
				t.Fatalf("not present must be counted: %v", res.Skipped)
			}
			if len(calls) != 1 || !strings.Contains(calls[0], "Get-AppxPackage Microsoft.DesktopAppInstaller") || strings.Contains(calls[0], "winget.exe export") {
				t.Fatalf("calls %q", calls)
			}
		})
	}
}

func TestWingetNeverAcceptsAgreementsAndExplainsFailure(t *testing.T) {
	var gotArgs []string
	fake := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		gotArgs = args
		return nil, errors.New("winget.exe: exit status 0x8a150015")
	}
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "Microsoft", "WindowsApps"), 0o700)
	os.WriteFile(filepath.Join(dir, "Microsoft", "WindowsApps", "winget.exe"), nil, 0o600)
	r := Winget{Run: fake, LocalAppData: dir, TempDir: t.TempDir()}.Read(context.Background())
	for _, a := range gotArgs {
		if strings.Contains(a, "accept") {
			t.Fatalf("winget was passed %q: the program must never accept agreements for the user", a)
		}
	}
	if r.Err == "" || !strings.Contains(r.Err, "run `winget list` once yourself") {
		t.Fatalf("Err = %q", r.Err)
	}
}

// wingetHome is a LocalAppData folder holding a winget.exe.
func wingetHome(t *testing.T) string {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "Microsoft", "WindowsApps"), 0o700)
	os.WriteFile(filepath.Join(dir, "Microsoft", "WindowsApps", "winget.exe"), nil, 0o600)
	return dir
}

func outputArg(args []string) string {
	for i, a := range args {
		if a == "--output" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// 2026-10-27: winget spent 53 s refreshing a source 4.7 days old, and the 60 s limit stopped it
// mid-export. The refresh survives the kill, so winget is tried once more after a timeout, and the
// file a stopped try may have half written is never read.
func TestWingetRetriesOnceAfterATimeout(t *testing.T) {
	timedOut := fmt.Errorf("winget.exe %w after 60 s", errCommandTimedOut)
	for _, c := range []struct {
		name    string
		second  func(out string) error // the second try
		wantErr string                 // a part of Err; empty means the read succeeds
	}{
		{"the second try writes the export", func(out string) error {
			return os.WriteFile(out, fixture(t, "winget-export.json"), 0o600)
		}, ""},
		{"the second try writes nothing: the first try's half file is not read", func(string) error {
			return errors.New("winget.exe exited with code 1")
		}, "winget export timed out, then its second try wrote no file (winget.exe exited with code 1)"},
		{"both time out", func(string) error { return timedOut },
			"winget export timed out twice (winget.exe timed out after 60 s)"},
	} {
		calls := 0
		fake := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
			calls++
			if calls == 1 {
				os.WriteFile(outputArg(args), []byte(`{"Sources": [`), 0o600) // stopped mid-write
				return nil, timedOut
			}
			return nil, c.second(outputArg(args))
		}
		r := Winget{Run: fake, LocalAppData: wingetHome(t), TempDir: t.TempDir()}.Read(context.Background())
		if calls != 2 {
			t.Errorf("%s: winget ran %d times, want 2", c.name, calls)
		}
		switch {
		case c.wantErr == "" && (r.Err != "" || r.Count != 2 || r.Skipped["winget timed out once and was tried again"] != 1):
			t.Errorf("%s: %+v", c.name, r)
		case c.wantErr != "" && (!strings.Contains(r.Err, c.wantErr) || strings.Contains(r.Err, "agreement")):
			t.Errorf("%s: Err = %q, want it to contain %q and no agreement", c.name, r.Err, c.wantErr)
		}
	}
}

// A try stopped after it wrote a whole export (a winget that hangs on exit) is read, as before the
// retry existed, never thrown away for a second try (review of d417629). A half-written file is
// never a whole JSON document.
func TestWingetTimeoutAfterAWholeExportIsRead(t *testing.T) {
	calls := 0
	fake := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		calls++
		os.WriteFile(outputArg(args), fixture(t, "winget-export.json"), 0o600)
		return nil, fmt.Errorf("winget.exe %w after 60 s", errCommandTimedOut)
	}
	r := Winget{Run: fake, LocalAppData: wingetHome(t), TempDir: t.TempDir()}.Read(context.Background())
	if calls != 1 || r.Err != "" || r.Count != 2 || r.Skipped["winget timed out after writing its export"] != 1 {
		t.Fatalf("winget ran %d times (want 1): %+v", calls, r)
	}
}

// When the stopped try's file cannot be removed, the reader says so instead of trying again and
// later reading that half file under another cause (review of d417629). A folder at the export's
// path, with something in it, is a file os.Remove cannot remove.
func TestWingetHalfFileThatCannotBeRemovedIsNamed(t *testing.T) {
	calls := 0
	fake := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		calls++
		os.MkdirAll(filepath.Join(outputArg(args), "held"), 0o700)
		return nil, fmt.Errorf("winget.exe %w after 60 s", errCommandTimedOut)
	}
	r := Winget{Run: fake, LocalAppData: wingetHome(t), TempDir: t.TempDir()}.Read(context.Background())
	if calls != 1 || !strings.Contains(r.Err, "winget export timed out, and its half-written file could not be removed") {
		t.Fatalf("winget ran %d times (want 1), Err = %q", calls, r.Err)
	}
}

// A timeout is never explained as an agreement to accept; any other failure still is, and is not
// tried again (an agreement or a broken winget will not change in a second try).
func TestWingetTimeoutIsNotAnAgreementProblem(t *testing.T) {
	calls := 0
	timeouts := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		calls++
		return nil, fmt.Errorf("winget.exe %w after 60 s", errCommandTimedOut)
	}
	r := Winget{Run: timeouts, LocalAppData: wingetHome(t), TempDir: t.TempDir()}.Read(context.Background())
	if strings.Contains(r.Err, "agreement") || !strings.Contains(r.Err, "timed out") {
		t.Errorf("two timeouts: Err = %q, want a timeout and no agreement", r.Err)
	}
	calls = 0
	exits := func(ctx context.Context, exe string, args ...string) ([]byte, error) {
		calls++
		return nil, errors.New("winget.exe exited with code 1")
	}
	r = Winget{Run: exits, LocalAppData: wingetHome(t), TempDir: t.TempDir()}.Read(context.Background())
	if calls != 1 || !strings.Contains(r.Err, "source agreement") {
		t.Errorf("an exit code: winget ran %d times (want 1), Err = %q", calls, r.Err)
	}
}
