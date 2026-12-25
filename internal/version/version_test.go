package version

import "testing"

func TestDotted(t *testing.T) {
	cases := []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"10.0.26200.9711", "10.0.26200.9711", 0, true},
		{"26200.9710", "26200.9711", -1, true},
		{"155.0.8059.80", "155.0.8059.79", 1, true},
		{"1.2", "1.2.0", 0, true},
		{"1.10", "1.9", 1, true},
		{"01.2", "1.2", 0, true},
		{"20260925.100", "20260925.99", 1, true},
		{"1.2a", "1.2", 0, false},
		{"v1.2", "1.2", 0, false},
		{"", "1", 0, false},
		{"1..2", "1.2", 0, false},
		{"99999999999999999999", "1", 0, false},
	}
	for _, c := range cases {
		if cmp, ok := Dotted(c.a, c.b); cmp != c.cmp || ok != c.ok {
			t.Errorf("Dotted(%q, %q) = %d %v, want %d %v", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
	}
}

func TestLoose(t *testing.T) {
	cases := []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"v1.2.3", "1.2.3", 0, true},
		{"4.17.21", "4.17.3", 1, true},
		{"17.1", "17", 1, true},
		{"1.0.0+build5", "1.0.0", 0, true},
		{"11.2.4-h22", "11.2.16", -1, true},
		{"11.2.4-h21", "11.2.4-h22", -1, true},
		{"11.2.4-h22", "11.2.4-h22", 0, true},
		{"2.0.0-rc1", "2.0.0-rc2", -1, true},
		{"0.1.5", "0.0.0-0", 1, true},
		{"11.2.4", "11.2.4-h22", 0, false},
		{"1.2.3-beta.1", "1.2.3", 0, false},
		{"2.0.0-alpha", "2.0.0-beta", 0, false},
		{"abc", "1", 0, false},
		{"1.2.3-h2", "1.2.3-p2", 0, false},
	}
	for _, c := range cases {
		if cmp, ok := Loose(c.a, c.b); cmp != c.cmp || ok != c.ok {
			t.Errorf("Loose(%q, %q) = %d %v, want %d %v", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
	}
}
