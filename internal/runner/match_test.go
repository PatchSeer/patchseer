package runner

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/osv"
)

type matchFixture struct {
	osvAnswer                         string
	osvStatus, posts, matchGets       int
	cveRecordPrefix, msrcURL, msrcDoc string
	pushURL                           string // what Getenv returns for THREAT_FORGE_PUSH_URL
	pushStatus, pushes                int
}

func (fx *matchFixture) deps() *MatchDeps {
	return &MatchDeps{
		Post: func(_ context.Context, url, ct string, body []byte) (*fetch.Response, error) {
			if fx.pushURL != "" && url == fx.pushURL {
				fx.pushes++
				return &fetch.Response{Status: fx.pushStatus}, nil
			}
			fx.posts++
			if url != osv.BatchURL {
				return nil, fmt.Errorf("unexpected POST")
			}
			return &fetch.Response{Status: fx.osvStatus, Body: []byte(fx.osvAnswer)}, nil
		},
		Get: func(_ context.Context, r fetch.Request) (*fetch.Response, error) {
			fx.matchGets++
			switch {
			case strings.HasPrefix(r.URL, "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"):
				id := strings.TrimSuffix(r.URL[strings.LastIndex(r.URL, "/")+1:], ".json")
				return &fetch.Response{Status: 200, Body: []byte(fmt.Sprintf(`{"cveMetadata":{"cveId":%q,"state":"PUBLISHED"},"containers":{"cna":{"affected":[]}}}`, id))}, nil
			case r.URL == fx.msrcURL:
				return &fetch.Response{Status: 200, Body: []byte(fx.msrcDoc)}, nil
			case strings.HasPrefix(r.URL, osv.VulnURL):
				id := strings.TrimPrefix(r.URL, osv.VulnURL)
				if b, err := os.ReadFile(filepath.Join("..", "advisory", "testdata", "real", "osv-vuln-"+id+".json")); err == nil {
					return &fetch.Response{Status: 200, Body: b}, nil
				}
				return &fetch.Response{Status: 404, Body: []byte(`{"code":5,"message":"Bug not found."}`)}, nil
			}
			return &fetch.Response{Status: 404}, nil
		},
		Pace:   func(time.Duration) func(context.Context) error { return func(context.Context) error { return nil } },
		Getenv: func(k string) string {
			if k == "THREAT_FORGE_PUSH_URL" {
				return fx.pushURL
			}
			return ""
		},
		Loc:    time.UTC,
	}
}

