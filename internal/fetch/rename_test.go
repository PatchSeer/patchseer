package fetch

import "testing"

// Sharing design §3.8 and the rename plan's call 1: the honest User-Agent names PatchSeer and points
// at the organisation. The literal, not a copy of the constant.
func TestUserAgentIsPatchSeer(t *testing.T) {
	if UserAgent != "PatchSeer/0.2 (personal feed reader; +https://github.com/patchseer)" {
		t.Errorf("UserAgent %q", UserAgent)
	}
}
