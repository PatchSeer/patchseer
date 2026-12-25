package version

import (
	"testing"
)

func TestSatisfiesKnownForms(t *testing.T) {
	for _, c := range []struct {
		installed, expr string
		in, ok          bool
	}{
		{"2.1.304", ">= 1.0.0, < 2.0.0", false, true},
		{"1.0.0", "< v1.0.111", true, true},
		{"1.0.0", "<1.0.111", true, true},
		{"1.0.0", "> 0.2.116 < 1.0.24", true, true},
		{"0.2.116", "> 0.2.116 < 1.0.24", false, true},
		{"2.55.0.3", ">= v2.44.0.windows.1 through v2.54.0.windows.1", false, true},
		{"2.50.0.1", ">= v2.44.0.windows.1 through v2.54.0.windows.1", true, true},
		{"2.54.0.1", ">= v2.44.0.windows.1 through v2.54.0.windows.1", true, true}, // through is inclusive
		{"8.9.7", "<=8.9.8", true, true},
		{"8.9.7", "8.9.8", false, true}, // a bare version is that version
		{"8.9.8", "8.9.8", true, true},
		{"8.9.9", "8.9.8", false, true}, // above a bare version is outside it
		{"24.18.1", "22.x || 24.x || 26.x", true, true},
		{"25.0.0", "22.x || 24.x || 26.x", false, true},
		{"24.18.1", "^22.23.2 || ^24.18.1 || ^26.5.1", true, true},
		{"24.18.0", "^22.23.2 || ^24.18.1 || ^26.5.1", false, true},
		{"0.4.9", "^0.4.0", true, true},
		{"0.5.0", "^0.4.0", false, true},
		{"20.17.0", ">=20.0.0 <20.17.0 || 22.x", false, true},
	} {
		in, ok := Satisfies(c.installed, c.expr)
		if in != c.in || ok != c.ok {
			t.Errorf("Satisfies(%q, %q) = %v, %v; want %v, %v", c.installed, c.expr, in, ok, c.in, c.ok)
		}
	}
}

// Review Focus 3: every form the samples hold that is not a range is refused, never guessed.
func TestSatisfiesRefusesWhatItDoesNotKnow(t *testing.T) {
	for _, c := range []struct{ installed, expr string }{
		{"1.0.0", "> 0.1.1 [Beta] < 0.1.9 [Beta]"},
		{"2.55.0.3", "<2.53.0(3)"},
		{"2.55.0.3", "Confirmed in `v2.53.0.windows.3` and current `main`"},
		{"8.9.7", "old versions - v8.9.7"},
		{"8.9.7", "<= 8.9.8 (MSI installer)"},
		{"8.9.7", "v8.9.6 & v8.9.7"},
		{"24.18.1-rc1", "24.x"},
		{"1.0", ""},
		{"1.0", "<"},
	} {
		if _, ok := Satisfies(c.installed, c.expr); ok {
			t.Errorf("Satisfies(%q, %q): ok, want not comparable", c.installed, c.expr)
		}
	}
}

func TestOpenEndedMatch(t *testing.T) {
	for _, c := range []struct {
		installed, expr string
		want            bool
	}{
		{"29.9.3", ">= 1.12", true},
		{"2.103.3", ">=v2.28.0", true},
		{"2.103.3", "> v1.6.0", true},
		{"1.9.0", ">= 1.0.0, < 2.0.0", false},
		{"29.9.2", ">= 25.0.0, < 29.9.3", false},
		{"8.9.8", "8.9.8", false},
		{"8.9.7", "<= 8.9.8", false},
		{"2.5.0", ">= 1.0.0, < 1.5.0 || >= 2.0.0", true},
		{"1.2.0", ">= 1.0.0, < 1.5.0 || >= 2.0.0", false},
		{"1.0.0", "Confirmed in v2.53", false},
	} {
		if got := OpenEndedMatch(c.installed, c.expr); got != c.want {
			t.Errorf("OpenEndedMatch(%q, %q) = %v, want %v", c.installed, c.expr, got, c.want)
		}
	}
}

func TestPatchedVerdict(t *testing.T) {
	for _, c := range []struct {
		installed, patched string
		verdict            PatchVerdict
		fixed              string
	}{
		// Docker CVE-2023-28840: `>= 23.0.3, >= 20.10.24` against `>= 1.12`.
		{"29.9.3", ">= 23.0.3, >= 20.10.24", PatchClear, ""},
		{"23.0.3", ">= 23.0.3, >= 20.10.24", PatchClear, ""},
		{"24.0.0", ">= 23.0.3, >= 20.10.24", PatchClear, ""},
		{"23.0.2", ">= 23.0.3, >= 20.10.24", PatchAffected, "23.0.3"},
		{"20.10.24", ">= 23.0.3, >= 20.10.24", PatchClear, ""},
		{"20.10.25", ">= 23.0.3, >= 20.10.24", PatchClear, ""},
		{"20.10.23", ">= 23.0.3, >= 20.10.24", PatchAffected, "20.10.24"},
		{"22.0.0", ">= 23.0.3, >= 20.10.24", PatchUnknown, ""},
		{"1.13.1", ">= 23.0.3, >= 20.10.24", PatchAffected, "23.0.3"},
		// GitHub Desktop 3.6.10: `3.6.6-beta1, 3.6.6`.
		{"3.6.10", "3.6.6-beta1, 3.6.6", PatchClear, ""},
		{"3.6.6", "3.6.6-beta1, 3.6.6", PatchClear, ""},
		{"3.6.5", "3.6.6-beta1, 3.6.6", PatchAffected, "3.6.6"},
		{"3.6.6", "3.6.6-beta1", PatchUnknown, ""},
		{"3.6.10", "3.6.6-beta1", PatchClear, ""},
		// GitHub CLI: a bare v-prefixed fix.
		{"2.103.3", "v2.98.0", PatchClear, ""},
		{"2.98.0", "v2.98.0", PatchClear, ""},
		{"2.97.0", "v2.98.0", PatchAffected, "v2.98.0"},
		{"3.4.11", ">= 3.4.12", PatchAffected, "3.4.12"},
		{"3.4.12", ">= 3.4.12", PatchClear, ""},
		{"", "", PatchAffected, ""},
		{"9.0.0", "", PatchAffected, ""},
		{"9.0.0", "None / unpatched", PatchAffected, ""},
		{"9.0.0", "see the advisory", PatchUnknown, ""},
		{"2.54.0.1", "v2.54.0.windows.1", PatchClear, ""},
	} {
		got, fixed := PatchedVerdict(c.installed, c.patched)
		if got != c.verdict || fixed != c.fixed {
			t.Errorf("PatchedVerdict(%q, %q) = %v, %q; want %v, %q", c.installed, c.patched, got, fixed, c.verdict, c.fixed)
		}
	}
}

func TestLowerBound(t *testing.T) {
	for _, c := range []struct{ installed, expr, want string }{
		{"24.18.0", "^22.23.2 || ^24.18.1 || ^26.5.1", "24.18.1"},
		{"22.23.1", "^22.23.2 || ^24.18.1 || ^26.5.1", "22.23.2"},
		{"20.0.0", "^22.23.2 || ^24.18.1 || ^26.5.1", "22.23.2"}, // no shared first number: the smallest
		{"8.9.7", ">= 8.9.9", "8.9.9"},
		{"8.9.7", "", ""},
	} {
		if got := LowerBound(c.installed, c.expr); got != c.want {
			t.Errorf("LowerBound(%q, %q) = %q, want %q", c.installed, c.expr, got, c.want)
		}
	}
}

// Probe finding 6: Git for Windows is 2.55.0.3 in the registry and v2.55.0.windows.3 in its advisories.
func TestLooseReadsGitForWindowsTail(t *testing.T) {
	for _, c := range []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"2.55.0.3", "v2.54.0.windows.1", 1, true},
		{"2.54.0.1", "2.54.0.windows.1", 0, true},
		{"2.54.0", "2.54.0.windows.1", -1, true},
		{"2.54.0.windows", "2.54.0", 0, false},
	} {
		if cmp, ok := Loose(c.a, c.b); cmp != c.cmp || ok != c.ok {
			t.Errorf("Loose(%q, %q) = %d, %v; want %d, %v", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
	}
}
