package records

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/fetch"
)

// The Chrome Web Store's update-check (spec §2.3 item 2): only Chrome-store extension IDs of the
// Chrome reader are sent, to the address Chrome itself sends them to. Brave and Edge are checked by
// the downloaded lists only. One GET answers up to 25 IDs, one <app> per ID (probe finding 16).
const (
	updateCheckBase    = "https://clients2.google.com/service/update2/crx"
	defaultChromeMajor = "150" // when the installed Chrome's major version is unknown
	updateCheckPerURL  = 25
)

var (
	storeID     = regexp.MustCompile(`^[a-p]{32}$`)
	chromeMajor = regexp.MustCompile(`^[0-9]{1,4}$`)
)

// UpdateCheckURLs builds the requests: only IDs of the Chrome Web Store's form, sorted and
// distinct, at most 25 per URL; nothing but the IDs and Chrome's major version leaves. Other IDs
// are refused and counted.
func UpdateCheckURLs(ids []string, major string) (urls []string, refused int) {
	chunks, refused := updateCheckChunks(ids)
	if !chromeMajor.MatchString(major) {
		major = defaultChromeMajor
	}
	for _, c := range chunks {
		var b strings.Builder
		b.WriteString(updateCheckBase + "?response=updatecheck&acceptformat=crx3&prodversion=" + major + ".0.0.0")
		for _, id := range c {
			b.WriteString("&x=id%3D" + id + "%26uc")
		}
		urls = append(urls, b.String())
	}
	return urls, refused
}

func updateCheckChunks(ids []string) (chunks [][]string, refused int) {
	seen := map[string]bool{}
	var valid []string
	for _, id := range ids {
		switch {
		case !storeID.MatchString(id):
			refused++
		case !seen[id]:
			seen[id] = true
			valid = append(valid, id)
		}
	}
	sort.Strings(valid)
	for len(valid) > 0 {
		n := min(updateCheckPerURL, len(valid))
		chunks = append(chunks, valid[:n])
		valid = valid[n:]
	}
	return chunks, refused
}

// UpdateCheck asks the store about the IDs. A request that fails, is not answered 200 or does not
// parse leaves all its IDs not checked; an ID asked but absent from the answer is not checked
// either. Refused IDs (not of the store's form) are never asked.
func UpdateCheck(ctx context.Context, ids []string, major string, get GetFunc) (verdicts map[string]advisory.ExtensionVerdict, notChecked int) {
	chunks, _ := updateCheckChunks(ids)
	urls, _ := UpdateCheckURLs(ids, major)
	verdicts = map[string]advisory.ExtensionVerdict{}
	for i, u := range urls {
		res, err := get(ctx, fetch.Request{URL: u})
		if err != nil || res.Status != http.StatusOK {
			notChecked += len(chunks[i])
			continue
		}
		vs, err := advisory.ParseUpdateCheck(res.Body)
		if err != nil {
			notChecked += len(chunks[i])
			continue
		}
		answered := map[string]advisory.ExtensionVerdict{}
		for _, v := range vs {
			answered[v.ID] = v
		}
		for _, id := range chunks[i] {
			if v, ok := answered[id]; ok {
				verdicts[id] = v
			} else {
				notChecked++
			}
		}
	}
	return verdicts, notChecked
}
