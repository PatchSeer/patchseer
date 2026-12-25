package delivery

import (
	"testing"
	"time"
)

func TestNewTalksMergeFiles(t *testing.T) {
	at := func(m int) time.Time { return pendingNow.Add(time.Duration(m) * time.Minute) }
	items := []PendingItem{
		{Source: "defcon-rss", SourceName: "DEF CON media", Role: "talks", ID: "1", Title: "DEF CON 33 - Talk Title.pdf", Link: "https://media.example/1", Published: at(1)},
		{Source: "defcon-rss", SourceName: "DEF CON media", Role: "talks", ID: "2", Title: "DEF CON 33 - Talk Title v2.pdf", Published: at(5)},
		{Source: "defcon-rss", SourceName: "DEF CON media", Role: "talks", ID: "3", Title: "DEF CON 33 - Talk Title - demo.mp4", Published: at(2)},
		{Source: "media-defcon", SourceName: "DEF CON folder", Role: "talks", ID: "DEF%20CON%2033%2F", Link: "https://folder.example/", Published: at(3)},
		{Source: "media-defcon", SourceName: "DEF CON folder", Role: "talks", ID: "DEF CON 33/", Published: at(4)},
		{Source: "ccc", SourceName: "CCC", Role: "talks", ID: "x", Title: "Other Talk", Published: at(0)},
		{Source: "news", SourceName: "News", Role: "headline", ID: "h", Title: "DEF CON 33 - Talk Title.pdf", Published: at(9)},
	}
	got := NewTalks(items)
	if len(got) != 3 {
		t.Fatalf("%d talks, want 3: %+v", len(got), got)
	}
	tt, folder, other := got[0], got[1], got[2] // newest first: 5, 4, 0
	if tt.Title != "DEF CON 33 - Talk Title.pdf" || tt.Files != 3 || tt.Source != "DEF CON media" || tt.Link != "https://media.example/1" || !tt.Published.Equal(at(5)) {
		t.Errorf("the three files are one talk, titled by the first: %+v", tt)
	}
	if folder.Title != "DEF CON 33" || folder.Files != 2 || folder.Link != "https://folder.example/" {
		t.Errorf("the two folder names are one talk: %+v", folder)
	}
	if other.Title != "Other Talk" || other.Files != 1 {
		t.Errorf("%+v", other)
	}
}

func TestTalkKey(t *testing.T) {
	cases := map[string]string{
		"Talk.pdf":           "talk",
		"Talk v2.pdf":        "talk",
		"Talk-v3.mp4":        "talk",
		"Talk_v10.pdf":       "talk",
		"Talk (v2).pdf":      "talk",
		"Talk demo.mp4":      "talk",
		"Talk-demo.mp4":      "talk",
		"Talk_demo.mp4":      "talk",
		"Talk (demo).mp4":    "talk",
		"Talk v2 - demo.mp4": "talk",
		"DEF%20CON%2033%2F":  "def con 33",
		"DEF CON 33/":        "def con 33",
		"AI Village 2026: Prompt Injection (demo)": "ai village 2026: prompt injection",
		"Demolition talk":                          "demolition talk",
		"Talkv2":                                   "talkv2",
		"A  -  B__C":                               "a b c",
	}
	for in, want := range cases {
		if got := talkKey(in); got != want {
			t.Errorf("talkKey(%q) = %q, want %q", in, got, want)
		}
	}
}
