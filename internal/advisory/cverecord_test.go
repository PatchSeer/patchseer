package advisory

import (
	"testing"
)

func product(t *testing.T, r CVERecord, container, name string) Product {
	t.Helper()
	for _, p := range r.Products {
		if p.Container == container && p.Name == name {
			return p
		}
	}
	t.Fatalf("%s: no %s product %q", r.ID, container, name)
	return Product{}
}

func TestParseCVERecordCleansAndRefuses(t *testing.T) {
	rlo := string(rune(0x202E))
	r, err := ParseCVERecord([]byte(`{"cveMetadata":{"cveId":"CVE-2026-1234","state":"PUBLISHED"},"containers":{"cna":{"affected":[{"vendor":"V","product":"Note` + rlo + `pad","versions":[{"version":"1","status":"affected"}]}]}}}`))
	if err != nil || r.Products[0].Name != "Notepad" || !r.Hidden {
		t.Fatalf("%+v err %v", r, err)
	}
	for _, bad := range []string{`{`, `{"cveMetadata":{"cveId":"CVE-12-1"},"containers":{"cna":{}}}`, `{"containers":{"cna":{}}}`} {
		if _, err := ParseCVERecord([]byte(bad)); err == nil {
			t.Errorf("%s: no error", bad)
		}
	}
}
