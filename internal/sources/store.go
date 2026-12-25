package sources

import (
	"os"
	"path/filepath"

	"github.com/patchseer/patchseer/internal/state"
)

// Store keeps per-source health and the cached bodies of snapshot sources (spec §3.4):
// <Dir>\health.json and <Dir>\cache\<id>.body. Source IDs are validated ([a-z0-9-]), so they are
// safe as file names.
type Store struct{ Dir string }

func (s Store) Load() (map[string]Health, error) {
	var m map[string]Health
	if _, err := state.ReadJSON(filepath.Join(s.Dir, "health.json"), &m); err != nil {
		return nil, err
	}
	if m == nil {
		m = map[string]Health{}
	}
	return m, nil
}

func (s Store) CachedBody(id string) ([]byte, bool) {
	b, err := os.ReadFile(filepath.Join(s.Dir, "cache", id+".body"))
	return b, err == nil
}

// Commit writes the new cache bodies, then health.json: previous entries (sources not due this
// run) are kept, this run's outcomes replace theirs.
func (s Store) Commit(prev map[string]Health, outs []Outcome) error {
	next := map[string]Health{}
	for id, h := range prev {
		next[id] = h
	}
	for _, o := range outs {
		if o.Body != nil {
			if err := state.WriteFile(filepath.Join(s.Dir, "cache", o.Source.ID+".body"), o.Body); err != nil {
				return err
			}
		}
		next[o.Source.ID] = o.Health
	}
	return state.WriteJSON(filepath.Join(s.Dir, "health.json"), next)
}
