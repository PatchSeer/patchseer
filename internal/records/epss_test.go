package records

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/patchseer/patchseer/internal/fetch"
)

type epssServer struct {
	asked  []fetch.Request
	status int
	body   []byte
	etag   string
}

func (s *epssServer) get(_ context.Context, r fetch.Request) (*fetch.Response, error) {
	s.asked = append(s.asked, r)
	return &fetch.Response{Status: s.status, Body: s.body, ETag: s.etag, LastModified: "Tue, 20 Oct 2026 13:30:00 GMT"}, nil
}

var gzBody = []byte{0x1f, 0x8b, 8, 0, 1, 2, 3}

func TestFetchEPSSWritesReadsAndCounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "epss.csv.gz")
	s := &epssServer{status: 200, body: gzBody, etag: `"e1"`}
	st, body, err := FetchEPSS(context.Background(), s.get, path, EPSSState{}, t0)
	if err != nil || !bytes.Equal(body, gzBody) || st.ETag != `"e1"` || !st.FetchedAt.Equal(t0) || st.FailedRuns != 0 {
		t.Fatalf("%+v %v", st, err)
	}
	if s.asked[0].ETag != "" || s.asked[0].LastModified != "" {
		t.Fatal("no file yet: no validators")
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, gzBody) {
		t.Fatal("file not written")
	}
	s.status, s.body = 304, nil
	st, body, err = FetchEPSS(context.Background(), s.get, path, st, t0.Add(24*time.Hour))
	if err != nil || !bytes.Equal(body, gzBody) || s.asked[1].ETag != `"e1"` || !st.FetchedAt.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("a 304 reads the file: %+v %v", st, err)
	}
	s.status, s.body = 500, nil
	st, body, err = FetchEPSS(context.Background(), s.get, path, st, t0.Add(48*time.Hour))
	if err == nil || !bytes.Equal(body, gzBody) || st.FailedRuns != 1 || !st.FetchedAt.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("a failure keeps the file and counts: %+v %v", st, err)
	}
	s.status, s.body = 200, []byte("<html>")
	st, body, err = FetchEPSS(context.Background(), s.get, path, st, t0.Add(72*time.Hour))
	if err == nil || !bytes.Equal(body, gzBody) || st.FailedRuns != 2 {
		t.Fatalf("a 200 that is not gzip never overwrites the file: %+v %v", st, err)
	}
	if b, _ := os.ReadFile(path); !bytes.Equal(b, gzBody) {
		t.Fatal("the good file was overwritten")
	}
	s.status, s.body = 200, gzBody
	if st, _, err = FetchEPSS(context.Background(), s.get, path, st, t0.Add(96*time.Hour)); err != nil || st.FailedRuns != 2 {
		t.Fatalf("a success leaves the streak to the row check (milestone 3e): %+v %v", st, err)
	}
}

// Milestone 3e, Task 9 (3c minor M3): a 200 or a 304 is not a usable file yet; only the runner's
// row check resets the streak, so a file that is always short keeps counting.
func TestFetchEPSSLeavesTheStreakToTheRowCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "epss.csv.gz")
	s := &epssServer{status: 200, body: gzBody, etag: `"e1"`}
	st, _, err := FetchEPSS(context.Background(), s.get, path, EPSSState{FailedRuns: 3}, t0)
	if err != nil || st.FailedRuns != 3 || !st.FetchedAt.Equal(t0) || st.ETag != `"e1"` {
		t.Fatalf("a 200: %+v %v", st, err)
	}
	s.status, s.body = 304, nil
	st, _, err = FetchEPSS(context.Background(), s.get, path, st, t0.Add(24*time.Hour))
	if err != nil || st.FailedRuns != 3 || !st.FetchedAt.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("a 304: %+v %v", st, err)
	}
}

func TestFetchEPSSLostFileIsRefetchedWithoutValidators(t *testing.T) { // Review Focus 5
	path := filepath.Join(t.TempDir(), "epss.csv.gz")
	s := &epssServer{status: 304}
	_, body, err := FetchEPSS(context.Background(), s.get, path, EPSSState{ETag: `"e1"`}, t0)
	if len(s.asked) != 1 || s.asked[0].ETag != "" {
		t.Fatalf("with no file the stored validators are not sent: %+v", s.asked)
	}
	if err == nil || body != nil {
		t.Fatal("a 304 to a request without validators is a failure")
	}
	fail := func(context.Context, fetch.Request) (*fetch.Response, error) { return nil, errors.New("dial epss.empiricalsecurity.com") }
	if _, _, err := FetchEPSS(context.Background(), fail, path, EPSSState{}, t0); err == nil || bytes.Contains([]byte(err.Error()), []byte("empiricalsecurity")) {
		t.Fatalf("fixed error text: %v", err)
	}
}
