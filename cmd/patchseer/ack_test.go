package main

import (
	"bytes"
	"io"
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

var ackNow = time.Date(2026, 10, 21, 9, 0, 0, 0, time.UTC)

func ackSetup(t *testing.T) (paths.Paths, string) {
	p, err := paths.Resolve(t.TempDir(), t.TempDir(), false)
	if err != nil {
		t.Fatal(err)
	}
	s := findings.Store{}
	s.Apply(ackNow, []findings.Finding{{Advisory: "CVE-2026-1", Item: "windows", Reader: "windows", Tier: findings.Urgent,
		Reason: findings.ReasonExploitedAffected, Product: "Windows", What: "Remote code execution", Do: "Install the update"}}, func(findings.Record) bool { return true })
	os.MkdirAll(p.State, 0o700)
	if err := state.WriteJSON(filepath.Join(p.State, "findings.json"), s); err != nil {
		t.Fatal(err)
	}
	return p, findings.UrgentID(findings.Key("CVE-2026-1", "windows"))
}

func runAck(p paths.Paths, args []string, input string, interactive bool) (int, string) {
	var out, errb bytes.Buffer
	code := cmdAck(args, strings.NewReader(input), &out, &errb, func() bool { return interactive }, p, func() time.Time { return ackNow })
	return code, out.String() + errb.String()
}

func TestAckTypedYes(t *testing.T) {
	p, id := ackSetup(t)
	code, out := runAck(p, []string{id}, "yes\n", true)
	if code != 0 || !strings.Contains(out, "Remote code execution") || !strings.Contains(out, "acknowledged. It comes back if it gets worse, if a fix is named or changes, or after 90 days.") {
		t.Fatalf("%d %q", code, out)
	}
	var s findings.Store
	state.ReadJSON(filepath.Join(p.State, "findings.json"), &s)
	if r := s[findings.Key("CVE-2026-1", "windows")]; r.Urgent.AckedAt.IsZero() {
		t.Fatal("not recorded")
	}
	if b, _ := os.ReadFile(filepath.Join(p.Digest, "URGENT.md")); !strings.Contains(string(b), "Acknowledged") {
		t.Fatalf("URGENT.md not rewritten: %q", b)
	}
}

func TestAckAnythingButYesDeclines(t *testing.T) {
	p, id := ackSetup(t)
	for _, in := range []string{"y\n", "YES\n", "yes please\n", ""} {
		if code, out := runAck(p, []string{id}, in, true); code != 0 || !strings.Contains(out, "not acknowledged") {
			t.Errorf("%q: %d %q", in, code, out)
		}
	}
}

func TestAckRefusals(t *testing.T) {
	p, id := ackSetup(t)
	if code, out := runAck(p, []string{id}, "yes\n", false); code != 3 || !strings.Contains(out, "must be typed in a console window") {
		t.Fatalf("not interactive: %d %q", code, out)
	}
	if code, _ := runAck(p, []string{"00000000"}, "yes\n", true); code != 3 {
		t.Fatal("an unknown ID must be refused")
	}
	if code, _ := runAck(p, []string{"../x"}, "yes\n", true); code != 3 {
		t.Fatal("a malformed ID must be refused")
	}
	l, err := lock.Acquire(filepath.Join(p.State, "run.lock"), "test scan")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	if code, out := runAck(p, []string{id}, "yes\n", true); code != 3 || !strings.Contains(out, "a scan is running") {
		t.Fatalf("lock held: %d %q", code, out)
	}
}

// While the question waits, a scan may run (a forgotten window must not stop it), and the answer is
// for what the question showed: the item as it was, still open.
func TestAckWaitsWithoutTheLock(t *testing.T) {
	key := findings.Key("CVE-2026-1", "windows")
	for _, c := range []struct {
		name   string
		scan   func(*findings.Record)
		acked  bool
		answer string
	}{
		{"nothing changes", func(r *findings.Record) { r.LastSeen = r.LastSeen.Add(time.Hour) }, true, "acknowledged. It comes back if it gets worse, if a fix is named or changes, or after 90 days."},
		{"another version", func(r *findings.Record) { r.Installed = "11" }, false, "not acknowledged: this item changed"},
		{"other advice", func(r *findings.Record) { r.Do = "Remove it" }, false, "not acknowledged: this item changed"},
		{"another copy", func(r *findings.Record) { r.Places = findings.Places{"1|C:\\other": nil} }, false, "not acknowledged: this item changed"},
		{"resolved", func(r *findings.Record) { r.Urgent.ResolvedAt = ackNow }, false, "no open urgent item has ID"},
	} {
		p, id := ackSetup(t)
		asked := false
		console := readerFunc(func(b []byte) (int, error) {
			if asked {
				return 0, io.EOF
			}
			asked = true
			l, err := lock.Acquire(filepath.Join(p.State, "run.lock"), "test scan")
			if err != nil {
				t.Errorf("%s: the question holds the run lock: %v", c.name, err)
				return copy(b, "no\n"), nil
			}
			defer l.Release()
			s := storeOf(t, p)
			c.scan(s[key])
			if err := state.WriteJSON(filepath.Join(p.State, "findings.json"), s); err != nil {
				t.Error(err)
			}
			return copy(b, "yes\n"), nil
		})
		var out, errb bytes.Buffer
		code := cmdAck([]string{id}, console, &out, &errb, func() bool { return true }, p, func() time.Time { return ackNow })
		if got := out.String() + errb.String(); (code == 0) != c.acked || !strings.Contains(got, c.answer) {
			t.Errorf("%s: exit %d, %q", c.name, code, got)
		}
		r := storeOf(t, p)[key]
		if !r.Urgent.AckedAt.IsZero() != c.acked {
			t.Errorf("%s: acknowledged at %v", c.name, r.Urgent.AckedAt)
		}
		if c.name == "nothing changes" && r.LastSeen.Equal(ackNow) {
			t.Error("the scan's own change was written over")
		}
	}
}

// A scan that is running when "yes" is typed is not disturbed.
func TestAckAnsweredDuringAScan(t *testing.T) {
	p, id := ackSetup(t)
	var held *lock.Lock
	console := readerFunc(func(b []byte) (int, error) {
		if held == nil {
			var err error
			if held, err = lock.Acquire(filepath.Join(p.State, "run.lock"), "test scan"); err != nil {
				t.Fatalf("the question holds the run lock: %v", err)
			}
		}
		return copy(b, "yes\n"), nil
	})
	var out, errb bytes.Buffer
	code := cmdAck([]string{id}, console, &out, &errb, func() bool { return true }, p, func() time.Time { return ackNow })
	held.Release()
	if code != 3 || !strings.Contains(errb.String(), "a scan is running") || !storeOf(t, p)[findings.Key("CVE-2026-1", "windows")].Urgent.AckedAt.IsZero() {
		t.Errorf("exit %d, %q", code, errb.String())
	}
}

// An item that came back, by the calendar or by a change, is acknowledged like a new one.
func TestAckAgainAfterItCameBack(t *testing.T) {
	key := findings.Key("CVE-2026-1", "windows")
	for _, c := range []struct {
		name   string
		urgent findings.UrgentItem
	}{
		{"90 days, no scan since", findings.UrgentItem{AckedAt: ackNow.Add(-findings.AckFor)}},
		{"90 days, recorded", findings.UrgentItem{BackFrom: ackNow.Add(-findings.AckFor), BackWhy: findings.EndedTime}},
		{"a change", findings.UrgentItem{BackFrom: ackNow.Add(-time.Hour), BackWhy: findings.EndedCopy}},
	} {
		p, id := ackSetup(t)
		s := storeOf(t, p)
		c.urgent.ID, c.urgent.OpenedAt = id, ackNow.Add(-findings.AckFor)
		s[key].Urgent = &c.urgent
		if err := state.WriteJSON(filepath.Join(p.State, "findings.json"), s); err != nil {
			t.Fatal(err)
		}
		if code, out := runAck(p, []string{id}, "yes\n", true); code != 0 {
			t.Errorf("%s: %d %q", c.name, code, out)
		}
		r := storeOf(t, p)[key]
		if _, why := r.Back(ackNow); !r.Urgent.AckedAt.Equal(ackNow) || !r.Acknowledged(ackNow) || why != "" {
			t.Errorf("%s: %+v", c.name, r.Urgent)
		}
	}
}

// An open item whose finding is no longer urgent is on no acknowledged list afterwards.
func TestAckOfAnItemNoLongerUrgent(t *testing.T) {
	p, id := ackSetup(t)
	s := storeOf(t, p)
	s[findings.Key("CVE-2026-1", "windows")].Tier = findings.AffectsYou
	if err := state.WriteJSON(filepath.Join(p.State, "findings.json"), s); err != nil {
		t.Fatal(err)
	}
	if code, out := runAck(p, []string{id}, "yes\n", true); code != 0 || !strings.Contains(out, "acknowledged. It is no longer urgent: the report page lists it under Fix soon or Watching.") || strings.Contains(out, "90 days") {
		t.Errorf("%d %q", code, out)
	}
}
