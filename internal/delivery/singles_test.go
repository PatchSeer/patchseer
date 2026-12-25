package delivery

import (
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/findings"
)

// The digest says why in words, never the reason's code.
func TestDigestSingleVersionsWording(t *testing.T) {
	d := fullDigest()
	d.Possibly[0].Reason = findings.ReasonSingleVersions
	out := string(DigestMarkdown(d))
	if !strings.Contains(out, "- **Why:** The advisory lists single versions only: it could not be told whether yours is affected\n") || strings.Contains(out, "single_versions") || strings.Contains(out, "single\\_versions") {
		t.Fatal(out)
	}
}
