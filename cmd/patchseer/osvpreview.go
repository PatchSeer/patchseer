package main

import (
	"context"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/patchseer/patchseer/internal/inventory"
	"github.com/patchseer/patchseer/internal/osv"
	"github.com/patchseer/patchseer/internal/paths"
	"github.com/patchseer/patchseer/internal/runner"
	"github.com/patchseer/patchseer/internal/textsafe"
)

// previewReaders are the readers whose items osv.Build reads: the others are never sent to OSV.
var previewReaders = map[string]bool{"lockfiles": true, "mcp_servers": true, "claude_code": true, "python_envs": true,
	"self_build": true, "go_install": true}

// cmdOSVPreview prints exactly what a run would send to OSV, and sends nothing (Question 20: the
// user reads the list before the first real run). It reads no state, writes nothing and takes no lock.
func cmdOSVPreview(stdout, stderr io.Writer) int {
	p, err := paths.FromEnv(false)
	if err != nil {
		fmt.Fprintln(stderr, "could not run:", err)
		return 3
	}
	set, err := loadSettings(p)
	if err != nil {
		fmt.Fprintln(stderr, "settings.json invalid:", err)
		return 3
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	var items []inventory.Item
	for _, r := range runner.DefaultReaders(p, set.ProjectRoots) {
		if !previewReaders[r.Name()] {
			continue
		}
		res := r.Read(ctx)
		if res.Err != "" { // a reader that failed is named: a preview missing its items must say so
			e, _ := textsafe.Clean(res.Err)
			fmt.Fprintf(stdout, "reader %s FAILED (%s): its items are not in this list\n", r.Name(), e)
			continue
		}
		fmt.Fprintf(stdout, "reader %s: %d items read\n", r.Name(), len(res.Items))
		items = append(items, res.Items...)
	}
	osvPreview(items, stdout)
	return 0
}

// osvPreview prints the queries osv.Build would send, one per line, and the fixed not-sent counts.
func osvPreview(items []inventory.Item, w io.Writer) {
	plan := osv.Build(items)
	fmt.Fprintf(w, "osv-preview: %d queries would be sent to api.osv.dev; nothing is sent now\n", len(plan.Queries))
	for _, q := range plan.Queries {
		v := q.Version
		if v == "" {
			v = "(any version)"
		}
		eco, _ := textsafe.Clean(q.Ecosystem)
		name, _ := textsafe.Clean(q.Name)
		ver, _ := textsafe.Clean(v)
		fmt.Fprintf(w, "  %s  %s  %s\n", eco, name, ver)
	}
	// The second 3b review's "declined to judge, 2": the readers cannot tell a linked package from
	// the public one of the same name, so the user is asked to look (deviation 22).
	fmt.Fprintln(w, `check: a package run as "npx -y <name>" that is your own linked package (npm link) is listed under that name above; unlink it or mark it private before the first real run`)
	// 3d's "declined to judge, 2" (Question 60): uv's files do not record the index a tool came from,
	// so a uv tool from a private index is sent by name; the user is asked, as for npm link.
	sent := map[string]bool{}
	for _, keys := range plan.Items {
		for _, k := range keys {
			sent[k] = true
		}
	}
	if slices.ContainsFunc(items, func(it inventory.Item) bool { return it.Extra["env"] == "uv_tool" && sent[osv.ItemKey(it)] }) {
		fmt.Fprintln(w, "check: a uv tool installed from a private index (uv tool install --index-url) is listed above under its own package names, because uv's files do not record the index; uninstall such a tool, or stop here, before the first real run")
	}
	fmt.Fprintf(w, "not sent: private %d, no version %d, not a registry name %d, ecosystem not checked %d\n",
		plan.NotSent[osv.NotSentPrivate], plan.NotSent[osv.NotSentNoVersion], plan.NotSent[osv.NotSentNotRegistry],
		plan.NotSent[osv.NotSentNotChecked])
}
