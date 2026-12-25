package advisory

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func gz(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

var epssWanted = map[string]bool{"CVE-1999-0001": true, "CVE-2026-96951": true, "CVE-2024-10979": true, "CVE-2026-0322": true,
	"CVE-2023-22894": true, "CVE-2026-110136": true, "CVE-2026-32157": true}

func TestReadEPSSHeaderOnlyIsUnusable(t *testing.T) { // Review Focus 1
	scores, _, rows, err := ReadEPSS(gz(t, []byte("#model_version:v1,score_date:2026-10-20T12:03:06Z\ncve,epss,percentile\n")), epssWanted)
	if err != nil || rows != 0 || len(scores) != 0 || rows >= EPSSMinRows {
		t.Fatalf("rows %d scores %d err %v: the caller's floor must see 0", rows, len(scores), err)
	}
}

func TestReadEPSSCaps(t *testing.T) { // Review Focus 5
	long := "#score_date:x\ncve,epss,percentile\n" + strings.Repeat("x", epssMaxLine+1) + "\n"
	if _, _, _, err := ReadEPSS(gz(t, []byte(long)), nil); err == nil {
		t.Error("a line over the cap must be an error")
	}
	bomb := gz(t, append([]byte("#score_date:x\ncve,epss,percentile\n"), bytes.Repeat([]byte("CVE-2026-1,0.5,0.5\n"), (EPSSMaxDecompressed/19)+1)...))
	if _, _, _, err := ReadEPSS(bomb, nil); err == nil {
		t.Error("over 64 MB decompressed must be an error")
	}
}
