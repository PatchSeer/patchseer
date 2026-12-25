package sources

// FetchList returns the sources to fetch on this PC, and the IDs of those it left out (kept in
// memory only: a source ID can name a product). Every source is fetched, with every repo,
// whatever is installed: a fetch that followed the inventory would tell GitHub, the vendors and
// any DNS observer which products this PC has (Question 17). The one exception is the user's
// own choice: a source whose when_installed names a setting ("phone_bulletins:<name>", or
// "always_fetch" for one that is off until its ID is listed there) is left out unless
// settings[that setting] is set or always[its ID] forces it. A gate's inventory
// entries (winget_ids, program_names, readers, packages) are never read here; the matchers read
// them (GateItems). list is never changed.
func FetchList(list []Source, settings map[string]bool, always map[string]bool) (fetch []Source, skipped []string) {
	for _, s := range list {
		if g := s.WhenInstalled; g != nil && g.Setting != "" && !settings[g.Setting] && !always[s.ID] {
			skipped = append(skipped, s.ID)
			continue
		}
		fetch = append(fetch, s)
	}
	return fetch, skipped
}
