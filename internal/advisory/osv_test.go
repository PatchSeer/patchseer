package advisory

import (
	"testing"
)

// Hand-made, not a real body: the verdict attributes were not seen on 2026-10-20; their names are the
// 2026-10-13 catalog probe's (probe Limits).
func TestParseUpdateCheckFlags(t *testing.T) {
	x := `<gupdate><app appid="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" status="ok"><updatecheck status="noupdate" _malware="true" _policy_violation="true" _potentially_uws="true"/></app></gupdate>`
	vs, err := ParseUpdateCheck([]byte(x))
	if err != nil || len(vs) != 1 || !vs[0].Malware || !vs[0].PolicyViolation || !vs[0].PotentiallyUnwanted {
		t.Fatalf("%+v err %v", vs, err)
	}
}
