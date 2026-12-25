//go:build windows

package inventory

import "golang.org/x/sys/windows/registry"

// The updaters' application IDs for stable Chrome and stable Edge.
const (
	chromeAppID = "{8A69D345-D564-463c-AFF1-A69D9E530F96}"
	edgeAppID   = "{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}"
)

// readBrowserChannels reads stable Chrome's and stable Edge's channel from the registry (probe
// 2026-10-23, finding 9): a TargetChannel policy value first, else the updater's "channel" value
// (machine-wide; per user for Chrome when the machine-wide one is absent). Only the registry is
// read; a missing key or value is "".
func readBrowserChannels() (chrome, edge string) {
	chromeClient := regString(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Google\Update\Clients\`+chromeAppID, "channel")
	if chromeClient == "" {
		chromeClient = regString(registry.CURRENT_USER, `Software\Google\Update\Clients\`+chromeAppID, "channel")
	}
	chrome = browserChannel(regString(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Google\Update`, "TargetChannel"+chromeAppID), chromeClient)
	edge = browserChannel(regString(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\EdgeUpdate`, "TargetChannel"+edgeAppID),
		regString(registry.LOCAL_MACHINE, `SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\`+edgeAppID, "channel"))
	return chrome, edge
}

func regString(root registry.Key, path, name string) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return v
}
