package advisory

import (
	"slices"
	"strconv"
	"testing"
)

func TestParseNodeIndexRefusesAShortIndex(t *testing.T) { // Review Focus 1
	if _, _, err := ParseNodeIndex([]byte(`{"1":{"cve":["CVE-2026-1234"],"vulnerable":"22.x","patched":"^22.1.0"},"2":{"vulnerable":"24.x","patched":"^24.1.0"}}`)); err == nil {
		t.Fatal("2 entries must be an error: the index holds about 200")
	}
	if _, _, err := ParseNodeIndex([]byte(`[]`)); err == nil {
		t.Fatal("an array is not the index")
	}
}

func TestParseNodeIndexRules(t *testing.T) {
	body := []byte(`{`)
	for i := 1; i <= 150; i++ {
		if i > 1 {
			body = append(body, ',')
		}
		body = append(body, []byte(`"`+strconv.Itoa(i)+`":{"cve":["CVE-2026-`+strconv.Itoa(1000+i)+`"],"vulnerable":"22.x","patched":"^22.1.0","ref":"https://nodejs.org/x"}`)...)
	}
	body = append(body, []byte(`,"x":{"vulnerable":"1.x"},"151":{"cve":["CVE-1-1","CVE-2026-9999"],"ref":"http://nodejs.org/x","vulnerable":"20.x","patched":"^20.1.0"}}`)...)
	vs, bad, err := ParseNodeIndex(body)
	if err != nil || bad != 2 || len(vs) != 151 {
		t.Fatalf("%d entries, %d bad (want 2: the key x, the CVE-1-1), err %v", len(vs), bad, err)
	}
	if v := vs[150]; v.Key != "151" || !slices.Equal(v.CVEs, []string{"CVE-2026-9999"}) || v.Ref != "" {
		t.Fatalf("%+v", v)
	}
}
