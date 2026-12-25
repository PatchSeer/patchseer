package inventory

import "strings"

// browserChannels are the channel names Chrome's and Edge's updaters use (the updater's "channel"
// value; a TargetChannel policy value). "extended" is Extended Stable, an older major with its own
// fixes: from the policy documentation, not seen on the probed laptop.
var browserChannels = map[string]bool{"stable": true, "extended": true, "beta": true, "dev": true, "canary": true}

// browserChannel is a stable install's channel: the policy's value when set (it overrides the
// updater), else the updater's own value; lower-cased and trimmed, and "unknown" for any other
// word. Both empty gives "" (nothing says, so nothing is marked).
func browserChannel(policy, client string) string {
	v := strings.TrimSpace(policy)
	if v == "" {
		v = strings.TrimSpace(client)
	}
	if v == "" {
		return ""
	}
	if v = strings.ToLower(v); browserChannels[v] {
		return v
	}
	return "unknown"
}

// applyBrowserChannels marks the stable Chrome and Edge programs with their channel (probe finding
// 9): exactly the program named "Google Chrome" or "Microsoft Edge", never a name that only starts
// so (a Beta install is its own program and says so; the WebView2 runtime is not the browser).
func applyBrowserChannels(items []Item, chrome, edge string) {
	for i := range items {
		it := &items[i]
		if it.Kind != KindProgram {
			continue
		}
		ch := ""
		switch strings.ToLower(strings.TrimSpace(it.Name)) {
		case "google chrome":
			ch = chrome
		case "microsoft edge":
			ch = edge
		}
		if ch == "" {
			continue
		}
		if it.Extra == nil {
			it.Extra = map[string]string{}
		}
		it.Extra["channel"] = ch
	}
}
