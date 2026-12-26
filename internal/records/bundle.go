package records

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/fetch"
	"github.com/patchseer/patchseer/internal/state"
)

// The CVE List's daily end-of-day bundle (spec §5.2): one whole file a day, the same for everyone,
// so no request depends on what is installed (§2.3). Its download redirects once to GitHub's
// release-asset host (probe finding 1).
const (
	bundleBase     = "https://github.com/CVEProject/cvelistV5/releases/download/"
	bundleMaxEntry = 8 << 20 // the largest record seen is 162 KB
)

// BundleRedirectHosts are the hosts the bundle's download may redirect to.
var BundleRedirectHosts = []string{"release-assets.githubusercontent.com"}

var (
	bundleEntry = regexp.MustCompile(`^deltaCves/(CVE-\d{4}-\d{4,})\.json$`)
	bundleDay   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// BundleURL is the bundle of one UTC day, which must be a real YYYY-MM-DD date.
func BundleURL(day string) (string, error) {
	if !bundleDay.MatchString(day) {
		return "", errors.New("bundle: not a day")
	}
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return "", errors.New("bundle: not a day")
	}
	return bundleBase + "cve_" + day + "_at_end_of_day/" + day + "_delta_CVEs_at_end_of_day.zip", nil
}

// BundleDays lists the day-bundles to read this run, oldest first: the days after lastRead up to
// yesterday (UTC), at most maxDays of them. Days more than lookback days back are counted in missed
// and never fetched (Question 40). With lastRead empty or malformed, only yesterday. A lastRead after
// yesterday was saved by a wrong clock and says nothing: every day looked back to is read again.
func BundleDays(lastRead string, now time.Time, maxDays, lookback int) (days []string, missed int) {
	n := now.UTC()
	yesterday := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, -1)
	last, err := time.Parse(time.DateOnly, lastRead)
	if err != nil {
		return []string{yesterday.Format(time.DateOnly)}, 0
	}
	start, oldest := last.AddDate(0, 0, 1), yesterday.AddDate(0, 0, -(lookback-1))
	if last.After(yesterday) {
		start = oldest
	}
	if start.Before(oldest) {
		missed = int(oldest.Sub(start).Hours() / 24)
		start = oldest
	}
	for d := start; !d.After(yesterday) && len(days) < maxDays; d = d.AddDate(0, 0, 1) {
		days = append(days, d.Format(time.DateOnly))
	}
	return days, missed
}

// FetchBundle downloads one day's bundle to zipPath (a fixed name, overwritten). A 404 with
// notYetOK (yesterday, before its publication at about 00:35 UTC) is "not yet", never a failure.
// Errors are fixed text: never the URL, never the body.
func FetchBundle(ctx context.Context, get GetFunc, day, zipPath string, notYetOK bool) (notYet bool, err error) {
	url, err := BundleURL(day)
	if err != nil {
		return false, err
	}
	res, err := get(ctx, fetch.Request{URL: url, RedirectHosts: BundleRedirectHosts})
	if err != nil {
		return false, errors.New("bundle: request failed")
	}
	switch {
	case res.Status == http.StatusNotFound && notYetOK:
		return true, nil
	case res.Status != http.StatusOK:
		return false, fmt.Errorf("bundle: HTTP %d", res.Status)
	case !bytes.HasPrefix(res.Body, []byte("PK\x03\x04")):
		return false, errors.New("bundle: not a zip")
	}
	if err := state.WriteFile(zipPath, res.Body); err != nil {
		return false, errors.New("bundle: could not be saved")
	}
	return false, nil
}

// BundleStat counts one bundle read: its entries, the records parsed (REJECTED ones included), the
// REJECTED, the kept, the entries refused (a name outside deltaCves/CVE-*.json, or over the size
// cap), and the entries that failed (not a record, or a record whose ID is not its name's).
type BundleStat struct {
	Day                                              string
	Entries, Parsed, Rejected, Kept, Refused, Failed int
}

// ReadBundle reads the saved bundle entry by entry, keeping the records keep accepts (never a
// REJECTED one). rejected lists the day's REJECTED IDs, sorted, so a record kept before is replaced
// (3c minor M2). Zero entries, or zero records parsed, is an error: a shape change, never "nothing
// new". A bundle whose central directory holds more than bundleMaxEntries headers is refused before
// it is opened (3c minor M8).
func ReadBundle(zipPath string, keep func(advisory.CVERecord) bool) (kept map[string]advisory.CVERecord, rejected []string, st BundleStat, err error) {
	return readBundle(zipPath, keep, bundleMaxEntries)
}

// bundleMaxEntries bounds a bundle's central directory: about 11 times the largest day measured
// (4,306 entries, 3c probe), far below the 900,000 headers a 64 MB hostile directory could hold.
const bundleMaxEntries = 50_000

// The zip format's fixed parts that centralDirectoryEntries reads (APPNOTE 4.3.12, 4.3.16).
const (
	zipEndLen       = 22 // end of central directory record, before its comment
	zipHeaderLen    = 46 // central directory header, before its name, extra and comment
	zipEndSearchLen = 65 * 1024
)

// centralDirectoryEntries counts the zip's central-directory headers from the file itself, as Go's
// reader will read them (it reads headers until one fails and checks the end record's count only
// modulo 65,536, so that count bounds nothing): the last end-record signature whose comment fits is
// taken (archive/zip stops at the nearest one even when its comment does not fit, and then refuses
// the file, so where the two differ Go refuses), the directory is walked from its offset, and the
// count stops at the first non-header. Nothing is allocated per entry; more than limit is an error.
// Refused before any walk: a zip64 end record (a bundle under 64 MB never needs one) and data
// before the archive (a real bundle has none, and archive/zip's shift for it depends on whether a
// whole header parses at the stated offset, which a decoy can steer: final review I1).
func centralDirectoryEntries(path string, limit int) (int, error) {
	malformed := errors.New("bundle: not a readable zip")
	f, err := os.Open(path)
	if err != nil {
		return 0, malformed
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, malformed
	}
	size := fi.Size()
	n := min(size, zipEndSearchLen)
	buf := make([]byte, n)
	if _, err := f.ReadAt(buf, size-n); err != nil && err != io.EOF {
		return 0, malformed
	}
	end := -1
	for i := len(buf) - zipEndLen; i >= 0; i-- { // the last signature whose comment fits
		if binary.LittleEndian.Uint32(buf[i:]) == 0x06054b50 && i+zipEndLen+int(binary.LittleEndian.Uint16(buf[i+20:])) <= len(buf) {
			end = i
			break
		}
	}
	if end < 0 {
		return 0, malformed
	}
	rec := buf[end:]
	records, dirSize, dirOffset := binary.LittleEndian.Uint16(rec[10:]), int64(binary.LittleEndian.Uint32(rec[12:])), int64(binary.LittleEndian.Uint32(rec[16:]))
	if records == 0xffff || dirSize == 0xffffffff || dirOffset == 0xffffffff {
		return 0, malformed // zip64
	}
	// The directory must end where the end record begins: anything else is data before the archive
	// (or a directory that lies about its size), refused rather than followed.
	if size-n+int64(end)-dirSize-dirOffset != 0 || dirOffset >= size {
		return 0, malformed
	}
	var head [zipHeaderLen]byte
	r := bufio.NewReader(io.NewSectionReader(f, dirOffset, size-dirOffset))
	count := 0
	for {
		if _, err := io.ReadFull(r, head[:]); err != nil || binary.LittleEndian.Uint32(head[:]) != 0x02014b50 {
			return count, nil
		}
		skip := int(binary.LittleEndian.Uint16(head[28:])) + int(binary.LittleEndian.Uint16(head[30:])) + int(binary.LittleEndian.Uint16(head[32:]))
		if d, _ := r.Discard(skip); d < skip {
			return count, nil // a header cut short: archive/zip stops here too
		}
		count++
		if count > limit {
			return count, errors.New("bundle: too many entries")
		}
	}
}

// readBundle is ReadBundle with the entry limit as a parameter (tests use a small one).
func readBundle(zipPath string, keep func(advisory.CVERecord) bool, maxEntries int) (kept map[string]advisory.CVERecord, rejected []string, st BundleStat, err error) {
	if _, err := centralDirectoryEntries(zipPath, maxEntries); err != nil {
		return nil, nil, st, err
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nil, nil, st, errors.New("bundle: not a readable zip")
	}
	defer zr.Close()
	kept = map[string]advisory.CVERecord{}
	for _, f := range zr.File {
		st.Entries++
		m := bundleEntry.FindStringSubmatch(f.Name)
		if m == nil || f.UncompressedSize64 > bundleMaxEntry {
			st.Refused++
			continue
		}
		b, err := readEntry(f)
		if err != nil {
			st.Failed++
			continue
		}
		r, err := advisory.ParseCVERecord(b)
		if err != nil || r.ID != m[1] {
			st.Failed++
			continue
		}
		st.Parsed++
		if strings.EqualFold(r.State, "REJECTED") {
			st.Rejected++
			rejected = append(rejected, r.ID)
			continue
		}
		if keep != nil && keep(r) {
			kept[r.ID] = r
			st.Kept++
		}
	}
	if st.Entries == 0 || st.Parsed == 0 {
		return nil, nil, st, errors.New("bundle: no records")
	}
	slices.Sort(rejected)
	return kept, rejected, st, nil
}

// readEntry reads one entry through a limit: a size header can lie.
func readEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, bundleMaxEntry+1))
	if err != nil {
		return nil, err
	}
	if len(b) > bundleMaxEntry {
		return nil, errors.New("bundle: entry over the cap")
	}
	return b, nil
}
