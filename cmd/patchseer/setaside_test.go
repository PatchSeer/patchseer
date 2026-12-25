package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/lock"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/state"
)

// asideSetup is a state with two findings to fix soon and one urgent item, all found by the last
// scan: the IDs of the three.
func asideSetup(t *testing.T) (p paths.Paths, one, two, urgent string) {
	t.Helper()
	p, err := paths.Resolve(t.TempDir(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	return p, asideState(t, p, "CVE-2026-1"), asideState(t, p, "CVE-2026-2"), asideState(t, p, "CVE-2026-3")
}

// asideState writes the state into p (the same state every time) and returns adv's ID.
func asideState(t *testing.T, p paths.Paths, adv string) string {
	t.Helper()
	s := findings.Store{}
	soon := func(adv string) findings.Finding {
		return findings.Finding{Advisory: adv, Item: "program:python", Reader: "programs", Tier: findings.AffectsYou, Reason: findings.ReasonAffected,
			Product: "Python" + "\x1b[31m 3.14.11", Installed: "3.14.11", What: "A flaw", Fixed: "3.16.0"}
	}
	urgent := soon("CVE-2026-3")
	urgent.Tier, urgent.Reason = findings.Urgent, findings.ReasonExploitedAffected
	s.Apply(ackNow, []findings.Finding{soon("CVE-2026-1"), soon("CVE-2026-2"), urgent}, func(findings.Record) bool { return true })
	os.MkdirAll(p.State, 0o700)
	for name, v := range map[string]any{
		"findings.json": s, "delivery.json": map[string]any{"last_matched": ackNow},
		"status.json": map[string]any{"outcome": "ok", "launched_by": "hand", "started_at": ackNow.Add(-time.Minute).Format(time.RFC3339), "finished_at": ackNow.Format(time.RFC3339)},
	} {
		if err := state.WriteJSON(filepath.Join(p.State, name), v); err != nil {
			t.Fatal(err)
		}
	}
	return findings.UrgentID(findings.Key(adv, "program:python"))
}

func runAside(p paths.Paths, ids []string, input string, interactive bool) (int, string) {
	var out, errb bytes.Buffer
	code := cmdSetAside(ids, "", strings.NewReader(input), &out, &errb, func() bool { return interactive }, p, func() time.Time { return ackNow })
	return code, out.String() + errb.String()
}

func runBack(p paths.Paths, ids ...string) (int, string) {
	var out, errb bytes.Buffer
	code := cmdBringBack(ids, &out, &errb, p, func() time.Time { return ackNow })
	return code, out.String() + errb.String()
}

func storeOf(t *testing.T, p paths.Paths) findings.Store {
	t.Helper()
	var s findings.Store
	if found, err := state.ReadJSON(filepath.Join(p.State, "findings.json"), &s); !found || err != nil {
		t.Fatal(found, err)
	}
	return s
}

func rawStore(t *testing.T, p paths.Paths) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(p.State, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSetAsideTypedYes(t *testing.T) {
	p, one, two, _ := asideSetup(t)
	code, out := runAside(p, []string{one, two, one}, "my reason\r\nyes\r\n", true)
	for _, want := range []string{"2 findings:", "3.14.11, CVE-2026-1", "3.14.11, CVE-2026-2", "Why? (optional, Enter to skip)", "Type yes to set them aside:", "2 set aside. Refresh the report page."} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if strings.Contains(out, "3.14.11 3.14.11") {
		t.Errorf("the version is said twice: %q", out)
	}
	s := storeOf(t, p)
	for _, adv := range []string{"CVE-2026-1", "CVE-2026-2"} {
		if r := s[findings.Key(adv, "program:python")]; !r.IsSetAside(ackNow) || r.SetAside.Why != "my reason" {
			t.Errorf("%s: %+v", adv, r.SetAside)
		}
	}
	if _, err := os.Stat(filepath.Join(p.Digest, "report.html")); code != 0 || err != nil {
		t.Errorf("exit %d, page %v", code, err)
	}
}

func TestSetAsideOneWithoutAReason(t *testing.T) {
	p, one, _, _ := asideSetup(t)
	code, out := runAside(p, []string{one}, "\nyes\n", true)
	if r := storeOf(t, p)[findings.Key("CVE-2026-1", "program:python")]; code != 0 || !r.IsSetAside(ackNow) || r.SetAside.Why != "" {
		t.Errorf("%d %q %+v", code, out, r.SetAside)
	}
	if !strings.Contains(out, "1 finding:") || !strings.Contains(out, "Type yes to set it aside:") || !strings.Contains(out, "1 set aside.") {
		t.Errorf("%q", out)
	}
}

func TestSetAsideAnythingButYesDeclines(t *testing.T) {
	p, one, _, _ := asideSetup(t)
	before := rawStore(t, p)
	for _, in := range []string{"\ny\n", "\nYES\n", "\nyes please\n", "", "\n", "yes\n"} {
		if code, out := runAside(p, []string{one}, in, true); code != 0 || !strings.Contains(out, "nothing was set aside") || rawStore(t, p) != before {
			t.Errorf("%q: %d %q", in, code, out)
		}
	}
}

func TestSetAsideRefusals(t *testing.T) {
	p, one, _, urgent := asideSetup(t)
	before := rawStore(t, p)
	many := make([]string, 41)
	for i := range many {
		many[i] = fmt.Sprintf("%08x", i)
	}
	for _, c := range []struct {
		name        string
		ids         []string
		interactive bool
		want        string
	}{
		{"not interactive", []string{one}, false, "must be typed in a console window"},
		{"an unknown ID among good ones", []string{one, "00000000"}, true, "00000000"},
		{"malformed", []string{"../x"}, true, "needs"},
		{"none", nil, true, "needs"},
		{"too many", many, true, "40"},
		{"an urgent item", []string{urgent}, true, "use ack"},
	} {
		if code, out := runAside(p, c.ids, "\nyes\n", c.interactive); code != 3 || !strings.Contains(out, c.want) || rawStore(t, p) != before {
			t.Errorf("%s: %d %q", c.name, code, out)
		}
	}
	l, err := lock.Acquire(filepath.Join(p.State, "run.lock"), "test scan")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if code, out := runAside(p, []string{one}, "\nyes\n", true); code != 3 || !strings.Contains(out, "a scan is running") {
		t.Errorf("lock held: %d %q", code, out)
	}
	if code, out := runBack(p, one); code != 3 || !strings.Contains(out, "a scan is running") {
		t.Errorf("lock held, bring-back: %d %q", code, out)
	}
	if rawStore(t, p) != before {
		t.Error("the store changed under a held lock")
	}
}

// The reason is typed text stored in a file the page reads: cleaned, one line, at most 200 long.
func TestSetAsideCleansTheReason(t *testing.T) {
	p, one, two, _ := asideSetup(t)
	runAside(p, []string{one}, "a\x1b[31m"+string(rune(0x202E))+"  b\nyes\n", true)
	runAside(p, []string{two}, strings.Repeat(string(rune(0xE9)), 300)+"\nyes\n", true)
	s := storeOf(t, p)
	if got := s[findings.Key("CVE-2026-1", "program:python")].SetAside.Why; strings.ContainsAny(got, "\x1b"+string(rune(0x202E))) || !strings.HasPrefix(got, "a") || !strings.HasSuffix(got, " b") {
		t.Errorf("%q", got)
	}
	if got := s[findings.Key("CVE-2026-2", "program:python")].SetAside.Why; got != strings.Repeat(string(rune(0xE9)), 200) {
		t.Errorf("%d bytes: %q", len(got), got)
	}
}

func TestSetAsidePrintsCleanText(t *testing.T) {
	p, one, _, _ := asideSetup(t)
	s := storeOf(t, p)
	s[findings.Key("CVE-2026-1", "program:python")].What = "x"
	s[findings.Key("CVE-2026-1", "program:python")].Installed = "3\x1b[2J"
	dirty := s[findings.Key("CVE-2026-2", "program:python")]
	dirty.Advisory = "CVE\x1b[2J"
	state.WriteJSON(filepath.Join(p.State, "findings.json"), s)
	if _, out := runAside(p, []string{one, findings.UrgentID(findings.Key("CVE-2026-2", "program:python"))}, "\nyes\n", true); strings.Contains(out, "\x1b") || !strings.Contains(out, "2 set aside") {
		t.Errorf("an escape character reached the console: %q", out)
	}
}

func TestBringBack(t *testing.T) {
	p, one, two, _ := asideSetup(t)
	runAside(p, []string{one, two}, "\nyes\n", true)
	if code, out := runBack(p, one); code != 0 || !strings.Contains(out, "1 brought back. Refresh the report page.") {
		t.Errorf("%d %q", code, out)
	}
	s := storeOf(t, p)
	if s[findings.Key("CVE-2026-1", "program:python")].SetAside != nil || s[findings.Key("CVE-2026-2", "program:python")].SetAside == nil {
		t.Error("only the first comes back")
	}
	if code, _ := runBack(p, one); code != 3 {
		t.Error("one that is not set aside must be refused")
	}
	if code, _ := runBack(p, "../x"); code != 3 {
		t.Error("a malformed ID must be refused")
	}
}

// The two commands through realMain: a practice decision stays in the practice state.
func TestBringBackPracticeLeavesTheRealState(t *testing.T) {
	_, local := reportDirs(t)
	home := os.Getenv("USERPROFILE")
	var ids []string
	for _, practice := range []bool{false, true} {
		p, err := paths.Resolve(local, home, practice)
		if err != nil {
			t.Fatal(err)
		}
		id := asideState(t, p, "CVE-2026-1")
		s := storeOf(t, p)
		if _, err := s.SetAside([]string{id}, "", time.Now().Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		state.WriteJSON(filepath.Join(p.State, "findings.json"), s)
		ids = append(ids, id)
	}
	var out, errb bytes.Buffer
	if code := realMain([]string{"bring-back", "--practice", ids[0]}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	real, _ := paths.Resolve(local, home, false)
	prac, _ := paths.Resolve(local, home, true)
	if storeOf(t, real)[findings.Key("CVE-2026-1", "program:python")].SetAside == nil {
		t.Error("a practice bring-back changed the real state")
	}
	if storeOf(t, prac)[findings.Key("CVE-2026-1", "program:python")].SetAside != nil {
		t.Error("the practice state did not change")
	}
	if page, err := os.ReadFile(filepath.Join(prac.Digest, "report.html")); err != nil || !strings.Contains(string(page), "CVE-2026-1") || strings.Contains(string(page), "Set it aside") {
		t.Errorf("the practice page is missing or offers a command for the real state: %v", err)
	}
	if code := realMain([]string{"set-aside", "--practice", "--seen", "1a2b3c4d", ids[0]}, &out, &errb); code != 3 || !strings.Contains(errb.String(), "console window") {
		t.Errorf("set-aside from a test exits %d, want 3: %s", code, errb.String())
	}
}

// A command copied from an old page is refused once anything it would set aside changed: the user
// did not see it (the final review, I2). One with no code, typed by hand, is not.
func TestSetAsideRefusesAnOldPagesCommand(t *testing.T) {
	p, one, _, _ := asideSetup(t)
	key := findings.Key("CVE-2026-1", "program:python")
	code := findings.Shown([]*findings.Record{storeOf(t, p)[key]})
	run := func(seen string) (int, string) {
		var out, errb bytes.Buffer
		c := cmdSetAside([]string{one}, seen, strings.NewReader("\nyes\n"), &out, &errb, func() bool { return true }, p, func() time.Time { return ackNow })
		return c, out.String() + errb.String()
	}
	s := storeOf(t, p)
	s[key].Fixed = "3.14.12" // named by a scan after the page was written
	state.WriteJSON(filepath.Join(p.State, "findings.json"), s)
	if c, out := run(code); c != 3 || !strings.Contains(out, "something about these changed") || strings.Contains(out, "Type yes") || storeOf(t, p)[key].SetAside != nil {
		t.Errorf("the old page's command: %d %q", c, out)
	}
	if c, out := run(findings.Shown([]*findings.Record{s[key]})); c != 0 || storeOf(t, p)[key].SetAside == nil {
		t.Errorf("the new page's command: %d %q", c, out)
	}
}

// readerFunc is a console that does something when it is read.
type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

// While the question waits, a scan may run (a forgotten window must not stop it), and what it
// changes is not set aside.
func TestSetAsideWaitsWithoutTheLock(t *testing.T) {
	for _, changes := range []bool{false, true} {
		p, one, _, _ := asideSetup(t)
		key := findings.Key("CVE-2026-1", "program:python")
		asked := false
		console := readerFunc(func(b []byte) (int, error) {
			if !asked {
				asked = true
				l, err := lock.Acquire(filepath.Join(p.State, "run.lock"), "test scan")
				if err != nil {
					t.Errorf("the question holds the run lock: %v", err)
					return copy(b, "\nyes\n"), nil
				}
				s := storeOf(t, p)
				s[key].LastSeen = s[key].LastSeen.Add(time.Hour)
				if changes {
					s[key].Fixed = "3.14.12"
				}
				state.WriteJSON(filepath.Join(p.State, "findings.json"), s)
				l.Release()
			}
			return copy(b, "\nyes\n"), nil
		})
		var out, errb bytes.Buffer
		code := cmdSetAside([]string{one}, "", console, &out, &errb, func() bool { return true }, p, func() time.Time { return ackNow })
		r := storeOf(t, p)[key]
		if changes && (code != 3 || r.SetAside != nil || r.Fixed != "3.14.12") {
			t.Errorf("a scan changed it: %d %q %+v", code, errb.String(), r.SetAside)
		}
		if !changes && (code != 0 || r.SetAside == nil || !r.LastSeen.Equal(ackNow.Add(time.Hour))) {
			t.Errorf("a scan that changed nothing, its work kept: %d %q %+v", code, errb.String(), r)
		}
	}
}

// The decision stands when the page cannot be written, and the exit code says it was not.
func TestSetAsidePageNotWritten(t *testing.T) {
	p, one, _, _ := asideSetup(t)
	os.MkdirAll(filepath.Dir(p.Digest), 0o700)
	os.WriteFile(p.Digest, []byte("a file where the folder should be"), 0o600)
	code, out := runAside(p, []string{one}, "\nyes\n", true)
	if code != 3 || !strings.Contains(out, "1 set aside.") || !strings.Contains(out, "could not be written") || storeOf(t, p)[findings.Key("CVE-2026-1", "program:python")].SetAside == nil {
		t.Errorf("%d %q", code, out)
	}
}

func TestSetAsideSurvivesABrokenRecord(t *testing.T) {
	p, one, _, _ := asideSetup(t)
	path := filepath.Join(p.State, "findings.json")
	b, _ := os.ReadFile(path)
	os.WriteFile(path, append([]byte(`{"broken":null,`), b[1:]...), 0o600)
	if code, out := runAside(p, []string{findings.UrgentID("broken")}, "\nyes\n", true); code != 3 {
		t.Errorf("the broken one: %d %q", code, out)
	}
	if code, out := runAside(p, []string{one}, "\nyes\n", true); code != 0 {
		t.Errorf("%d %q", code, out)
	}
}
