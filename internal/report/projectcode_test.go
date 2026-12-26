package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/patchseer/patchseer/internal/findings"
	"github.com/patchseer/patchseer/internal/inventory"
)

// A command that works in a project folder runs that project's code: its card says so first (R9, 2026-12-25).

const (
	oneProject  = "<strong>Only for a project you trust.</strong> This command runs code from that folder. Do not use it on a project you downloaded and do not know."
	manyProject = "<strong>Only for a project you trust.</strong> A command below that works in a project folder runs code from that folder. Do not use it on a project you downloaded and do not know."
)

// onPage is the page for these copies of one package, with n advisories sharing the fix.
func onPage(t *testing.T, n int, eco, name string, inv ...inventory.Item) string {
	t.Helper()
	in := base()
	in.Store, in.Inventory, in.InventoryOK = findings.Store{}, inv, true
	for i := range n {
		adv := "GHSA-" + string(rune('a'+i))
		in.Store[adv+"|x"] = &findings.Record{Finding: findings.Finding{Advisory: adv, Item: "pkg:" + eco + ":" + name, Tier: findings.AffectsYou,
			Reason: findings.ReasonAffected, Product: name, Installed: "1.0.0", What: "Affected", Fixed: "2.0.0"}, FirstSeen: at, LastSeen: at}
	}
	return render(t, in)
}

func TestProjectCommandsWarn(t *testing.T) {
	for name, c := range map[string]struct {
		eco, pkg, cmd string
		inv           []inventory.Item
	}{
		"npm":  {"npm", "ws", "npm audit fix", []inventory.Item{pkg("npm", "ws", "1.0.0", `C:\p\a\package-lock.json`, "")}},
		"uv":   {"PyPI", "idna", "uv sync", []inventory.Item{pkg("PyPI", "idna", "1.0.0", `C:\p\a\uv.lock`, "")}},
		"venv": {"PyPI", "idna", `.venv\Scripts\python.exe`, []inventory.Item{pkg("PyPI", "idna", "1.0.0", `C:\p\a\.venv\Lib\site-packages`, "venv")}},
	} {
		for _, n := range []int{1, 2} { // a card of its own, and one card for two advisories
			html := onPage(t, n, c.eco, c.pkg, c.inv...)
			inOrder(t, html, oneProject, `<code class="cmd">`, c.cmd)
			if got := strings.Count(html, "Only for a project you trust."); got != 1 {
				t.Errorf("%s, %d advisories: said %d times", name, n, got)
			}
		}
	}
	// One of several folders is a project: the line says which commands it means.
	html := onPage(t, 1, "PyPI", "idna", pkg("PyPI", "idna", "1.0.0", `C:\Python314\Lib\site-packages`, "global"),
		pkg("PyPI", "idna", "1.0.0", `C:\p\a\venv\Lib\site-packages`, "venv"))
	inOrder(t, html, manyProject, `<code class="cmd">`)
	// Two folders, one command: the other folder's name is not safe to put in one.
	html = onPage(t, 1, "npm", "ws", pkg("npm", "ws", "1.0.0", `C:\p\a\package-lock.json`, ""), pkg("npm", "ws", "1.0.0", `C:\p\it's here\package-lock.json`, ""))
	inOrder(t, html, oneProject, `<code class="cmd">`)
}

func TestProgramCommandsDoNot(t *testing.T) {
	pages := map[string]string{
		"winget":        render(t, withAcme()),
		"global Python": onPage(t, 1, "PyPI", "idna", pkg("PyPI", "idna", "1.0.0", `C:\Python314\Lib\site-packages`, "global")),
		"no command":    onPage(t, 1, "npm", "ws", pkg("npm", "ws", "1.0.0", `C:\p\it's here\package-lock.json`, "")),
	}
	in := withAcme()
	r := in.Store["CVE-9|acme"]
	r.Item, r.Installed, r.Fixed = pyKey, "3.14.11", "3.14.12"
	in.Inventory = []inventory.Item{pyItem("3.14.11", "3.14-64")}
	pages["Python Install Manager"] = render(t, in)
	for name, html := range pages {
		mustNot(t, html, "Only for a project you trust.")
		if has := strings.Contains(html, "PatchSeer never runs it."); has == (name == "no command") {
			t.Errorf("%s: a command on the page: %v", name, has)
		}
	}
}

func TestBothLines(t *testing.T) {
	var b bytes.Buffer
	c := card{Steps: []fixStep{{Where: `C:\p\a`, Command: npmAuditFix(`C:\p\a`)}}, Lead: &lead{Bold: "Waiting since 2026-10-18."}}
	if err := pageTmpl().ExecuteTemplate(&b, "steps", c); err != nil {
		t.Fatal(err)
	}
	inOrder(t, b.String(), "Only for a project you trust.", "Waiting since 2026-10-18.", "npm audit fix")
}
