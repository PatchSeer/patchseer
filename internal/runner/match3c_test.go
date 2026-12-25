package runner

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"sync"

)

var (
	epssOnce sync.Once
	epssGz   []byte
)

// epssBody is a gzip of 100,001 rows: CVE-2026-100407 (a Git for Windows advisory's CVE) and
// 100,000 others no store names.
func epssBody() []byte {
	epssOnce.Do(func() {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		fmt.Fprint(w, "#model_version:v1,score_date:2026-10-14T12:00:00Z\ncve,epss,percentile\nCVE-2026-100407,0.50000,0.99000\n")
		for i := 1; i <= 100000; i++ {
			fmt.Fprintf(w, "CVE-1999-%06d,0.00100,0.10000\n", i)
		}
		w.Close()
		epssGz = b.Bytes()
	})
	return epssGz
}

