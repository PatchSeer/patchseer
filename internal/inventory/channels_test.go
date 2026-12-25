package inventory

import "testing"

func TestBrowserChannelToken(t *testing.T) { // Review Focus 5; probe finding 9
	for _, c := range []struct{ policy, client, want string }{
		{"", "stable", "stable"}, {"extended", "stable", "extended"}, {"", "Beta ", "beta"}, {"", "dev", "dev"},
		{"canary", "", "canary"}, {"", "x", "unknown"}, {"", "", ""},
	} {
		if got := browserChannel(c.policy, c.client); got != c.want {
			t.Errorf("browserChannel(%q, %q) = %q, want %q", c.policy, c.client, got, c.want)
		}
	}
}

func TestApplyBrowserChannels(t *testing.T) {
	items := []Item{
		{Kind: KindProgram, Name: "Google Chrome", Extra: map[string]string{}},
		{Kind: KindProgram, Name: "Google Chrome Beta", Extra: map[string]string{}},
		{Kind: KindProgram, Name: "Microsoft Edge", Extra: map[string]string{}},
		{Kind: KindProgram, Name: "Microsoft Edge WebView2 Runtime", Extra: map[string]string{}},
		{Kind: KindStoreApp, Name: "Google Chrome", Extra: map[string]string{}},
	}
	applyBrowserChannels(items, "extended", "")
	if items[0].Extra["channel"] != "extended" || items[1].Extra["channel"] != "" || items[2].Extra["channel"] != "" || items[3].Extra["channel"] != "" || items[4].Extra["channel"] != "" {
		t.Fatalf("%+v", items)
	}
}
