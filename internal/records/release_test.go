package records

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
)

// releaseServer answers every request with one status and body, and keeps what it was asked.
type releaseServer struct {
	asked  []fetch.Request
	status int
	body   string
	err    error
}

func (s *releaseServer) get(_ context.Context, r fetch.Request) (*fetch.Response, error) {
	s.asked = append(s.asked, r)
	if s.err != nil {
		return nil, s.err
	}
	return &fetch.Response{Status: s.status, Body: []byte(s.body)}, nil
}

func releaseBody(tag string) string {
	return `{"tag_name":"` + tag + `","draft":false,"prerelease":false,"html_url":"https://evil.example/x","body":"<script>"}`
}

func TestReleaseNumber(t *testing.T) {
	for v, want := range map[string]string{"v1.2.3": "1.2.3", "v0.10.0": "0.10.0", "v0.0.1": "0.0.1", "v999999.0.0": "999999.0.0"} {
		if got, ok := ReleaseNumber(v); !ok || got != want {
			t.Errorf("%q: %q, %v; want %q", v, got, ok, want)
		}
	}
	for _, v := range []string{"", "dev", "1.2.3", "v1.2", "v1.2.3.4", "v01.2.3", "v1.2.3-rc1", "v1.2.3+x", " v1.2.3", "v1.2.3\n",
		"V1.2.3", "v1.2.3<script>", "v1234567.0.0", "182d15be03f3", "v\u0661.0.0"} {
		if got, ok := ReleaseNumber(v); ok || got != "" {
			t.Errorf("%q was taken as the version %q", v, got)
		}
	}
}

func TestCompareReleases(t *testing.T) {
	for _, c := range []struct {
		a, b string
		cmp  int
		ok   bool
	}{
		{"v0.2.0", "v0.1.0", 1, true}, {"v0.1.0", "v0.1.0", 0, true}, {"v0.1.0", "v0.2.0", -1, true},
		{"v0.10.0", "v0.9.0", 1, true}, {"v1.0.0", "v0.99.99", 1, true},
		{"v0.2.0", "dev", 0, false}, {"", "v0.1.0", 0, false},
	} {
		if cmp, ok := CompareReleases(c.a, c.b); cmp != c.cmp || ok != c.ok {
			t.Errorf("%q against %q: %d, %v; want %d, %v", c.a, c.b, cmp, ok, c.cmp, c.ok)
		}
	}
}

func TestFetchReleaseKeepsTheVersion(t *testing.T) {
	s := &releaseServer{status: 200, body: releaseBody("v0.2.0")}
	before := ReleaseState{Latest: "v0.1.0", FailedRuns: 3, FailingSince: t0.Add(-48 * time.Hour)}
	st, err := FetchRelease(context.Background(), s.get, before, t0)
	if err != nil || st != (ReleaseState{Latest: "v0.2.0", CheckedAt: t0}) {
		t.Fatalf("%+v, %v", st, err)
	}
	if len(s.asked) != 1 || s.asked[0].URL != "https://api.github.com/repos/patchseer/patchseer/releases/latest" ||
		s.asked[0].ETag != "" || s.asked[0].LastModified != "" || len(s.asked[0].RedirectHosts) != 0 {
		t.Fatalf("asked %+v: want the one fixed address and nothing else", s.asked)
	}
}

// Every answer that is not a published release with a plain version is a failed check: it is counted,
// and what was known before stands.
func TestFetchReleaseFailuresKeepWhatIsKnown(t *testing.T) {
	for name, s := range map[string]*releaseServer{
		"no network":        {err: errors.New("dial tcp 203.0.113.9:443: refused")},
		"404":               {status: 404, body: `{"message":"Not Found"}`},
		"403":               {status: 403, body: releaseBody("v0.3.0")},
		"429":               {status: 429, body: releaseBody("v0.3.0")},
		"304":               {status: 304},
		"a web page":        {status: 200, body: "<html>v0.3.0</html>"},
		"empty":             {status: 200},
		"null":              {status: 200, body: "null"},
		"no version":        {status: 200, body: `{"draft":false,"prerelease":false}`},
		"draft":             {status: 200, body: `{"tag_name":"v0.3.0","draft":true,"prerelease":false}`},
		"prerelease":        {status: 200, body: `{"tag_name":"v0.3.0","draft":false,"prerelease":true}`},
		"draft not said":    {status: 200, body: `{"tag_name":"v0.3.0","prerelease":false}`},
		"prerelease unsaid": {status: 200, body: `{"tag_name":"v0.3.0","draft":false}`},
		"odd version":       {status: 200, body: releaseBody("v1.2.3<script>")},
		"a word":            {status: 200, body: releaseBody("latest")},
	} {
		known := ReleaseState{Latest: "v0.2.0", CheckedAt: t0.Add(-30 * time.Hour)}
		st, err := FetchRelease(context.Background(), s.get, known, t0)
		want := known
		want.FailedRuns, want.FailingSince = 1, t0
		if err == nil || st != want {
			t.Errorf("%s: %+v, %v; want %+v and an error", name, st, err, want)
			continue
		}
		again, err := FetchRelease(context.Background(), s.get, st, t0.Add(6*time.Hour))
		want.FailedRuns = 2
		if err == nil || again != want {
			t.Errorf("%s, again: %+v; want the first failure's date kept: %+v", name, again, want)
		}
	}
}

func TestFetchReleaseErrorsAreFixedText(t *testing.T) {
	s := &releaseServer{err: errors.New("dial tcp 203.0.113.9:443: C:\\Users\\someone")}
	if _, err := FetchRelease(context.Background(), s.get, ReleaseState{}, t0); err == nil || err.Error() != "release check: request failed" {
		t.Fatalf("%v", err)
	}
}

// Once a day. The day is 23 hours, so a scan starting a second earlier than yesterday's still asks.
func TestReleaseDue(t *testing.T) {
	for _, c := range []struct {
		name string
		st   ReleaseState
		want bool
	}{
		{"never asked", ReleaseState{}, true},
		{"6 hours ago", ReleaseState{Latest: "v0.1.0", CheckedAt: t0.Add(-6 * time.Hour)}, false},
		{"yesterday, a second short", ReleaseState{Latest: "v0.1.0", CheckedAt: t0.Add(-24*time.Hour + time.Second)}, true},
		{"the last check failed", ReleaseState{Latest: "v0.1.0", CheckedAt: t0.Add(-30 * time.Hour), FailedRuns: 1, FailingSince: t0.Add(-6 * time.Hour)}, true},
		{"checked in the future: the clock was moved back", ReleaseState{Latest: "v0.1.0", CheckedAt: t0.Add(400 * 24 * time.Hour)}, true},
		{"a version nobody could have stored", ReleaseState{Latest: "<b>", CheckedAt: t0.Add(-time.Hour)}, true},
	} {
		if got := c.st.Due(t0); got != c.want {
			t.Errorf("%s: due %v, want %v", c.name, got, c.want)
		}
	}
}

func TestReleasePage(t *testing.T) {
	if u, ok := ReleasePage("v0.2.0"); !ok || u != "https://github.com/patchseer/patchseer/releases/tag/v0.2.0" {
		t.Errorf("%q %v", u, ok)
	}
	for _, v := range []string{"", "../../evil", "v0.2.0/../x", "latest"} {
		if u, ok := ReleasePage(v); ok || u != "" {
			t.Errorf("%q gave the link %q", v, u)
		}
	}
}
