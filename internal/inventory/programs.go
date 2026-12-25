package inventory

type rawProgram struct {
	hive, name, version, publisher, parent, releaseType string
	systemComponent                                     bool
}

// programsFromRaw turns registry rows into items: entries without a DisplayName are skipped, update
// and hotfix entries are counted but not inventoried, and the same program seen in two hives is
// merged. Count is every row that had a DisplayName.
func programsFromRaw(raw []rawProgram, res Result) Result {
	type programKey struct{ name, version, publisher string }
	seen := map[programKey]bool{}
	for _, p := range raw {
		if p.name == "" {
			res.Skipped["no display name"]++
			continue
		}
		res.Count++
		if p.parent != "" || p.releaseType == "Update" || p.releaseType == "Hotfix" || p.releaseType == "Security Update" {
			res.Skipped["update entry"]++
			continue
		}
		name, r1 := cleanText(p.name)
		ver, r2 := cleanText(p.version)
		pub, r3 := cleanText(p.publisher)
		key := programKey{name, ver, pub}
		if seen[key] {
			continue
		}
		seen[key] = true
		extra := map[string]string{"hive": p.hive}
		if p.systemComponent {
			extra["system_component"] = "1"
		}
		if r1 || r2 || r3 {
			extra["hidden_text_removed"] = "1"
		}
		res.Items = append(res.Items, Item{Kind: KindProgram, Name: name, Version: ver, Publisher: pub, Source: "registry", Extra: extra})
	}
	return res
}
