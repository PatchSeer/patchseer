package sources

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoreRoundTripKeepsNotDueSources(t *testing.T) {
	st := Store{Dir: filepath.Join(t.TempDir(), "sources")}
	prev, err := st.Load()
	if err != nil || len(prev) != 0 {
		t.Fatalf("missing store: %v %v", prev, err)
	}
	prev = map[string]Health{"therecord": {State: OK, Items: 5}}
	outs := []Outcome{
		{Source: Source{ID: "kev"}, Health: Health{State: OK, Items: 1746}, Body: []byte("kev body")},
		{Source: Source{ID: "bleepingcomputer"}, Health: Health{State: NotModified}},
	}
	if err := st.Commit(prev, outs); err != nil {
		t.Fatal(err)
	}
	got, err := st.Load()
	if err != nil || len(got) != 3 || got["therecord"].Items != 5 || got["kev"].Items != 1746 {
		t.Fatalf("got %+v err %v", got, err)
	}
	if b, ok := st.CachedBody("kev"); !ok || string(b) != "kev body" {
		t.Fatalf("cache = %q %v", b, ok)
	}
	if _, ok := st.CachedBody("bleepingcomputer"); ok {
		t.Fatal("only snapshot bodies are cached")
	}
}

func TestStoreCorruptHealthIsAnError(t *testing.T) {
	st := Store{Dir: t.TempDir()}
	os.WriteFile(filepath.Join(st.Dir, "health.json"), []byte(`{"kev": {"state": `), 0o600)
	if _, err := st.Load(); err == nil {
		t.Fatal("a half-written health.json must be an error, never an empty history")
	}
}
