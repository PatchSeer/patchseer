// Package records fetches documents by ID from whole lists: a CVE record for every KEV entry, an
// MSRC document for every changed row, and the Chrome update-check for the extensions the Chrome
// reader found. What is asked, and in which order, depends only on those lists (Question 6): never
// on a match, so no request reveals what is installed.
package records

import (
	"context"
	"net/http"

	"github.com/patchseer/patchseer/internal/fetch"
)

// GetFunc is fetch.Client.Get, or a test's fake.
type GetFunc func(context.Context, fetch.Request) (*fetch.Response, error)

// rateLimited: a 429 stops that fetcher for the run (counted, never a failure of the run).
func rateLimited(res *fetch.Response) bool {
	return res != nil && res.Status == http.StatusTooManyRequests
}

// maxErrorsInARow stops a fetcher whose requests keep failing (a network outage): the rest waits,
// counted as pending, for the next run instead of spending the run's 15 minutes on timeouts.
const maxErrorsInARow = 3
