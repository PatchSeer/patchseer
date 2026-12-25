package runner

import (
	"errors"
	"fmt"
	"strings"

	"github.com/patchseer/patchseer/internal/settings"
	"github.com/patchseer/patchseer/internal/sources"
)

// ErrSettings marks a settings.json that names what the source list does not hold. The texts
// are fixed: the value itself is never printed (a source ID can name a product).
var (
	ErrSettings           = errors.New("settings.json invalid")
	errUnknownAlwaysFetch = fmt.Errorf("%w: always_fetch names an unknown source", ErrSettings)
	errUnknownBulletin    = fmt.Errorf("%w: phone_bulletins names an unknown bulletin", ErrSettings)
)

// checkSettings refuses an always_fetch ID that is no source's, and a phone bulletin that no
// source's "phone_bulletins:<name>" gate uses. sources.json is the one list of both, so a new
// bulletin source needs no code change and no product name is written into the program.
func checkSettings(list []sources.Source, set settings.Resolved) error {
	ids, bulletins := map[string]bool{}, map[string]bool{}
	for _, s := range list {
		ids[s.ID] = true
		if s.WhenInstalled != nil {
			if b, ok := strings.CutPrefix(s.WhenInstalled.Setting, "phone_bulletins:"); ok {
				bulletins[b] = true
			}
		}
	}
	for id := range set.AlwaysFetch {
		if !ids[id] {
			return errUnknownAlwaysFetch
		}
	}
	for b := range set.PhoneBulletins {
		if !bulletins[b] {
			return errUnknownBulletin
		}
	}
	return nil
}

// settingsOn is the user's own choices as the source gates name them ("phone_bulletins:<name>"),
// for sources.FetchList: the only thing that may leave a source out of a run's fetch.
func settingsOn(set settings.Resolved) map[string]bool {
	on := map[string]bool{}
	for b, chosen := range set.PhoneBulletins {
		if chosen {
			on["phone_bulletins:"+b] = true
		}
	}
	return on
}
