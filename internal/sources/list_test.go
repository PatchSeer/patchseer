package sources

import (
	"strings"
	"testing"
)

const one = `{"schema": "patchseer-sources@1", "sources": [%s]}`

const good = `{"id": "x", "name": "X", "outlet": "X", "url": "https://example.com/feed", "type": "rss",
  "role": "headline", "cadence_days": 1, "min_items": 3, "licence": "unknown"}`

func doc(entries ...string) []byte {
	return []byte(strings.Replace(one, "%s", strings.Join(entries, ","), 1))
}

func TestLoadEmbedded(t *testing.T) {
	list, err := Load()
	if err != nil || len(list) == 0 {
		t.Fatalf("embedded list: %d sources, err %v", len(list), err)
	}
}

func TestParseDefaultsAndValid(t *testing.T) {
	list, err := Parse(doc(good))
	if err != nil || list[0].FetchEveryHours != 6 {
		t.Fatalf("list=%+v err=%v", list, err)
	}
}

// No field can carry a User-Agent or headers: unknown fields are refused (spec §5.1).
func TestParseRefusesHeaderOverrides(t *testing.T) {
	for _, extra := range []string{`"user_agent": "Mozilla/5.0"`, `"headers": {"Cookie": "x"}`} {
		bad := strings.Replace(good, `"licence"`, extra+`, "licence"`, 1)
		if _, err := Parse(doc(bad)); err == nil {
			t.Fatalf("accepted %s", extra)
		}
	}
}

func TestParseRefusesBadEntries(t *testing.T) {
	cases := map[string]string{
		"http url":         strings.Replace(good, "https://example.com", "http://example.com", 1),
		"ip url":           strings.Replace(good, "example.com", "93.184.216.34", 1),
		"unknown type":     strings.Replace(good, `"rss"`, `"osv_api"`, 1),
		"unknown role":     strings.Replace(good, `"headline"`, `"gossip"`, 1),
		"no licence":       strings.Replace(good, `"licence": "unknown"`, `"licence": ""`, 1),
		"negative min":     strings.Replace(good, `"min_items": 3`, `"min_items": -1`, 1),
		"repos on rss":     strings.Replace(good, `"licence"`, `"repos": ["a/b"], "licence"`, 1),
		"bad redirect":     strings.Replace(good, `"licence"`, `"redirect_hosts": ["evil.com/x"], "licence"`, 1),
		"github no {repo}": strings.Replace(strings.Replace(good, `"rss"`, `"github_advisories"`, 1), `"licence"`, `"repos": ["a/b"], "licence"`, 1),
	}
	for name, entry := range cases {
		if _, err := Parse(doc(entry)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse(doc(good, good)); err == nil {
		t.Error("duplicate ids accepted")
	}
	if _, err := Parse(doc(strings.Replace(good, `"licence"`, `"gap_fallback": "nope", "licence"`, 1))); err == nil {
		t.Error("gap_fallback naming no source accepted")
	}
	if _, err := Parse([]byte(`{"schema": "other", "sources": []}`)); err == nil {
		t.Error("unknown schema accepted")
	}
}

// Milestone 3c: a gated product feed's finding patterns (Question 38) are data, checked on load.
func TestParseFeedFindings(t *testing.T) {
	gated := strings.Replace(good, `"licence"`, `"when_installed": {"program_names": ["acme"]}, "licence"`, 1)
	if list, err := Parse(doc(strings.Replace(gated, `"licence"`, `"finding": {"key_pattern": "AC-[0-9]+", "needs_pattern": "(?i)secur"}, "licence"`, 1))); err != nil ||
		list[0].Finding == nil || list[0].Finding.KeyPattern != "AC-[0-9]+" || list[0].Finding.NeedsPattern != "(?i)secur" {
		t.Fatalf("%+v %v", list, err)
	}
	for name, entry := range map[string]string{
		"finding on an ungated source":          strings.Replace(good, `"licence"`, `"finding": {"key_pattern": "AC-[0-9]+"}, "licence"`, 1),
		"a key pattern that does not compile":   strings.Replace(gated, `"licence"`, `"finding": {"key_pattern": "("}, "licence"`, 1),
		"a needs pattern that does not compile": strings.Replace(gated, `"licence"`, `"finding": {"key_pattern": "x", "needs_pattern": "["}, "licence"`, 1),
		"no key pattern":                        strings.Replace(gated, `"licence"`, `"finding": {}, "licence"`, 1),
		"a pattern over 200 characters":         strings.Replace(gated, `"licence"`, `"finding": {"key_pattern": "`+strings.Repeat("a", 201)+`"}, "licence"`, 1),
	} {
		if _, err := Parse(doc(entry)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	list, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	with := map[string]string{}
	for _, s := range list {
		if s.Finding != nil {
			with[s.ID] = s.Finding.KeyPattern + "|" + s.Finding.NeedsPattern
		}
	}
	if len(with) != 3 || with["python-security-announce"] != "CVE-[0-9]{4}-[0-9]{4,}|" || with["tailscale-bulletins"] != "TS-[0-9]{4}-[0-9]{3}|" ||
		with["protonvpn-win-releases"] != `[0-9]+\.[0-9]+\.[0-9]+|(?i)secur` {
		t.Fatalf("the three product feeds' patterns: %v", with)
	}
}
