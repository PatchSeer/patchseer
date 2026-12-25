package advisory

import "testing"

func TestRemovalMalicious(t *testing.T) {
	for typ, want := range map[string]bool{"Malware": true, "malware": true, "Spam / Malware": true, "Impersonation, Malware": true,
		"Typo-squatting": true, "Impersonation": true, "Potentially malicious": true, "Untrustworthy": false, "Spam": false,
		"Owner Request": false, "Copyright violation": false, "Deprecated": false} {
		if removalMalicious(typ) != want {
			t.Errorf("%q: %v", typ, !want)
		}
	}
}
