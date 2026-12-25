package match

import (
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/advisory"
	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/sources"
)

var nodeGate = sources.Gate{WingetIDs: []string{"OpenJS.NodeJS", "OpenJS.NodeJS.LTS"}, ProgramNames: []string{"node.js"}}

func node(v string) []inventory.Item {
	return []inventory.Item{{Kind: inventory.KindProgram, Name: "Node.js", Publisher: "Node.js Foundation", Version: v}}
}

func TestNodeKeysAndAbsence(t *testing.T) {
	idx := []advisory.NodeVuln{
		{Key: "2", Vulnerable: "4.x", Patched: "^4.1.0"},
		{Key: "7", CVEs: []string{"CVE-2026-2000", "CVE-2026-1000"}, Vulnerable: "4.x", Patched: "^4.1.0", Ref: "https://nodejs.org/x"},
	}
	found, _ := Node(idx, nodeGate, node("4.0.0"), nil, nil, nil)
	if len(found) != 2 || found[0].Advisory != "node-security-wg:2" || found[1].Advisory != "CVE-2026-1000" || found[1].Aliases[0] != "CVE-2026-2000" || found[1].Links[0] != "https://nodejs.org/x" || found[1].Inputs[0] != "node-security-wg" {
		t.Fatalf("%+v", found)
	}
	found, cov := Node(idx, nodeGate, nil, nil, nil, nil)
	if len(found) != 0 || cov.Status != StatusNotPresent {
		t.Fatalf("%+v", cov)
	}
	_, cov = Node(idx, nodeGate, nil, nil, map[string]bool{"winget": true}, nil)
	if cov.Causes[0] != "gate_undecided" {
		t.Fatalf("%+v", cov)
	}
}

func TestNodeEntryWithoutAPatchedRange(t *testing.T) { // 3c minor M1
	at := node("24.18.1")
	// Inside a readable vulnerable range with nothing patched: affected, no fix yet.
	found, _ := Node([]advisory.NodeVuln{{Key: "1", Vulnerable: ">= 24.0.0", Patched: ""}}, nodeGate, at, nil, nil, nil)
	if len(found) != 1 || found[0].Tier != findings.AffectsYou || found[0].Fixed != "" || !strings.Contains(found[0].Do, "names no fixed version") {
		t.Fatalf("empty patched range: %+v", found)
	}
	// The same with a KEV CVE: urgent, exploited and affected.
	found, _ = Node([]advisory.NodeVuln{{Key: "1", CVEs: []string{"CVE-2026-1"}, Vulnerable: ">= 24.0.0", Patched: ""}}, nodeGate, at, nil, nil, map[string]bool{"CVE-2026-1": true})
	if len(found) != 1 || found[0].Tier != findings.Urgent || found[0].Reason != findings.ReasonExploitedAffected {
		t.Fatalf("empty patched range, exploited: %+v", found)
	}
	// Outside a readable vulnerable range: no finding, whatever the patched range says.
	found, _ = Node([]advisory.NodeVuln{{Key: "1", Vulnerable: "< 16.0.0", Patched: "not a range"}}, nodeGate, at, nil, nil, nil)
	if len(found) != 0 {
		t.Fatalf("outside the vulnerable range: %+v", found)
	}
	// Inside it with a patched range that cannot be read: possibly (unchanged).
	found, _ = Node([]advisory.NodeVuln{{Key: "1", Vulnerable: ">= 24.0.0", Patched: "not a range"}}, nodeGate, at, nil, nil, nil)
	if len(found) != 1 || found[0].Tier != findings.Possibly {
		t.Fatalf("unreadable patched range: %+v", found)
	}
}
