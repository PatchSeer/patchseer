package inventory

import "testing"

func TestProgramsFromRaw(t *testing.T) {
	esc, bel := string(rune(0x1B)), string(rune(0x07)) // control characters, written as code points
	raw := []rawProgram{
		{hive: "HKLM", name: "Notepad++ (64-bit x64)", version: "8.8.1", publisher: "Notepad++ Team"},
		{hive: "HKLM32", name: "Notepad++ (64-bit x64)", version: "8.8.1", publisher: "Notepad++ Team"}, // duplicate
		{hive: "HKLM", name: "", version: "1"},                                                              // no display name
		{hive: "HKLM", name: "Update for x64-based Windows Systems (KB5001716)", parent: "Windows"},          // update entry
		{hive: "HKCU", name: "Evil" + esc + "]52;c;x" + bel + "App", version: "1.0", publisher: "x"},         // control chars
	}
	r := programsFromRaw(raw, newResult("programs"))
	if r.Count != 4 { // every entry with a display name was parsed, updates included
		t.Fatalf("Count = %d, want 4", r.Count)
	}
	if len(r.Items) != 2 {
		t.Fatalf("Items = %d, want 2 (duplicate merged, update skipped): %+v", len(r.Items), r.Items)
	}
	if r.Skipped["no display name"] != 1 || r.Skipped["update entry"] != 1 {
		t.Fatalf("Skipped = %v", r.Skipped)
	}
	var evil Item
	for _, it := range r.Items {
		if it.Extra["hive"] == "HKCU" {
			evil = it
		}
	}
	if evil.Name != "Evil]52;c;xApp" || evil.Extra["hidden_text_removed"] != "1" {
		t.Fatalf("control characters not cleaned/flagged: %+v", evil)
	}
}
