package sysinfo

import (
	"testing"
	"time"
)

func TestSlept(t *testing.T) {
	w0 := time.Date(2026, 10, 15, 7, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		wall  time.Duration
		awake time.Duration
		want  time.Duration
	}{
		{"no sleep", 3 * time.Minute, 3 * time.Minute, 0},
		{"slept 4 minutes", 5 * time.Minute, 1 * time.Minute, 4 * time.Minute},
		{"clock noise never negative", 1 * time.Minute, 61 * time.Second, 0},
	}
	for _, c := range cases {
		if got := Slept(w0, w0.Add(c.wall), 10*time.Hour, 10*time.Hour+c.awake); got != c.want {
			t.Errorf("%s: Slept = %v, want %v", c.name, got, c.want)
		}
	}
}
