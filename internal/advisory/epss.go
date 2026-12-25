package advisory

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	// EPSSMinRows is the runner's floor: a file with fewer rows is a shape change, and the stored
	// scores stand (the file held 391,915 rows on 2026-10-20).
	EPSSMinRows = 100000
	// EPSSMaxDecompressed caps the inflated file (spec §5.4 counts decompressed bytes; 12 MB seen).
	EPSSMaxDecompressed = 64 << 20
	epssMaxLine         = 4096
)

// EPSSScore is one CVE's exploit prediction score and its percentile, each within [0, 1].
type EPSSScore struct {
	Score, Percentile float64
}

// ReadEPSS inflates the EPSS file and reads it line by line, keeping only the rows of wanted CVEs
// (the findings store's), so the whole file never sits in memory. The first line is a comment
// whose score_date is kept when it is a timestamp; the second must be the column header. rows
// counts every later non-empty line; a row that is not wanted or whose numbers are not within
// [0, 1] is only counted. Over the size cap, a line over epssMaxLine bytes, a body that is not
// gzip, or one cut short is an error.
func ReadEPSS(gz []byte, wanted map[string]bool) (scores map[string]EPSSScore, scoreDate string, rows int, err error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, "", 0, errors.New("epss: not gzip")
	}
	lr := &io.LimitedReader{R: zr, N: EPSSMaxDecompressed + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 0, epssMaxLine+1), epssMaxLine+1) // a line of epssMaxLine bytes and its newline
	scores = map[string]EPSSScore{}
	line := 0
	for sc.Scan() {
		line++
		s := sc.Text()
		switch line {
		case 1:
			if !strings.HasPrefix(s, "#") {
				return nil, "", 0, errors.New("epss: no comment line")
			}
			for _, f := range strings.Split(strings.TrimPrefix(s, "#"), ",") {
				if v, ok := strings.CutPrefix(f, "score_date:"); ok {
					if _, err := time.Parse(time.RFC3339, v); err == nil {
						scoreDate = v
					}
				}
			}
			continue
		case 2:
			if s != "cve,epss,percentile" {
				return nil, "", 0, errors.New("epss: the column header changed")
			}
			continue
		}
		if s == "" {
			continue
		}
		rows++
		f := strings.Split(s, ",")
		if len(f) != 3 || !wanted[f[0]] {
			continue
		}
		score, err1 := strconv.ParseFloat(f[1], 64)
		pct, err2 := strconv.ParseFloat(f[2], 64)
		if err1 != nil || err2 != nil || score < 0 || score > 1 || pct < 0 || pct > 1 {
			continue
		}
		scores[f[0]] = EPSSScore{score, pct}
	}
	if lr.N <= 0 {
		return nil, "", 0, errors.New("epss: over the size cap")
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, "", 0, errors.New("epss: a line over the cap")
		}
		return nil, "", 0, errors.New("epss: the file is cut short")
	}
	if line < 2 {
		return nil, "", 0, errors.New("epss: no header")
	}
	return scores, scoreDate, rows, nil
}
