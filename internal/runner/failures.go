package runner

import (
	"slices"

	"github.com/patchseer/patchseer/internal/state"
)

// failures records why a run failed: each cause code once (status.json failed_because) and its
// fixed note. Codes and notes are fixed text, never an error's text, which can carry a user path
// or a software name (a JSON type error quotes the map key).
type failures struct {
	st     *Status
	failed bool
}

func (f *failures) fail(code, note string) {
	f.failed = true
	if !slices.Contains(f.st.FailedBecause, code) {
		f.st.FailedBecause = append(f.st.FailedBecause, code)
	}
	if note != "" {
		f.st.Notes = append(f.st.Notes, note)
	}
}

// readState reads one map-shaped state file of this run; milestone 3b's stores read through it too.
// A missing file is an empty map. A file that cannot be read or decoded, or that holds JSON null (a
// nil map: the next write to it panics), fails the run once with the fixed note and cause code, and
// the run re-baselines from an empty map: never a silent reset. The map returned is never nil;
// sound is false when the file was unusable.
func readState[M ~map[K]V, K comparable, V any](f *failures, path, code, note string) (m M, sound bool) {
	found, err := state.ReadJSON(path, &m)
	if err != nil || (found && m == nil) {
		f.fail(code, note)
		return M{}, false
	}
	if m == nil {
		m = M{}
	}
	return m, true
}

// readStruct is readState for a struct-shaped state file (push.json, delivery.json): missing is the
// zero value; unreadable, undecodable or JSON null fails the run once with the fixed note and cause
// code, and the run re-baselines from the zero value. sound is false when the file was unusable.
func readStruct[T any](f *failures, path, code, note string) (v T, sound bool) {
	var p *T
	found, err := state.ReadJSON(path, &p)
	if err != nil || (found && p == nil) {
		f.fail(code, note)
		return v, false
	}
	if p != nil {
		v = *p
	}
	return v, true
}
