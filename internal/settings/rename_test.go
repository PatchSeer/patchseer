package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/legacy"
)

// Sharing design §3.8: the new schema loads; the old one is refused with the way out.
func TestSettingsSchemaIsPatchSeer(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	os.WriteFile(good, []byte(`{"schema":"patchseer-settings@1"}`), 0o600)
	if _, found, err := Load(good); err != nil || !found {
		t.Fatalf("new schema: found %v, err %v", found, err)
	}
	old := filepath.Join(dir, "old.json")
	os.WriteFile(old, []byte(`{"schema":"`+legacy.SettingsSchema+`"}`), 0o600)
	_, _, err := Load(old)
	if err == nil || !strings.Contains(err.Error(), "patchseer migrate") {
		t.Fatalf("old schema: err %v, want a refusal naming patchseer migrate", err)
	}
}
