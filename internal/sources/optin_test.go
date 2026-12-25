package sources

import (
	"slices"
	"testing"
)

// The Register is off on a new install (TestFetchListOnTheRealList: its feed often answers with a page
// that is not a feed). always_fetch, by source ID, brings it in.
func TestRegisterIsFetchedWhenChosen(t *testing.T) {
	const register = "theregister-security"
	list, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	fetch, skipped := FetchList(list, map[string]bool{"phone_bulletins:android": true}, map[string]bool{register: true})
	if !slices.ContainsFunc(fetch, func(s Source) bool { return s.ID == register }) || !slices.Equal(skipped, []string{"samsung-smr"}) {
		t.Fatalf("chosen: left out %v", skipped)
	}
}

func TestGateSettingNames(t *testing.T) {
	for setting, ok := range map[string]bool{"always_fetch": true, "phone_bulletins:android": true, "always_fetch:x": false, "Always_fetch": false, "phone_bulletins:": false, "popups": false} {
		if err := (Gate{Setting: setting}).validate(); (err == nil) != ok {
			t.Errorf("%q: %v", setting, err)
		}
	}
}

// The run history hides the ID of a source that can tell which product this PC has, and only that.
func TestNamesProduct(t *testing.T) {
	for name, c := range map[string]struct {
		gate *Gate
		want bool
	}{
		"no gate":                     {nil, false},
		"off until chosen":            {&Gate{Setting: "always_fetch"}, false},
		"a phone":                     {&Gate{Setting: "phone_bulletins:alpha"}, true},
		"a program":                   {&Gate{ProgramNames: []string{"widget"}}, true},
		"a program, off until chosen": {&Gate{Setting: "always_fetch", ProgramNames: []string{"widget"}}, true},
	} {
		if got := (Source{WhenInstalled: c.gate}).NamesProduct(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
