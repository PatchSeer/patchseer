package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
)

type StoreApps struct {
	Run        commandRunner
	SystemRoot string
}

func (StoreApps) Name() string { return "store_apps" }

// appxCommand lists the Store packages and reads each manifest's uap10:AllowExternalContent in the
// same call (Question 48, probe 2026-10-23: 1.3 s for 163 packages). A package whose manifest allows
// external content is a sparse package standing in for a desktop program (Notepad++'s context menu
// at 1.0.0.0, VS Code as 1.0.136.1); a manifest that cannot be read says "unread".
const appxCommand = "[Console]::OutputEncoding=[Text.Encoding]::UTF8; " +
	"Get-AppxPackage | ForEach-Object { $e = ''; try { $e = [string](Get-AppxPackageManifest -Package $_.PackageFullName -ErrorAction Stop).Package.Properties.AllowExternalContent } catch { $e = 'unread' }; " +
	"[pscustomobject]@{Name=$_.Name; Version=$_.Version; Publisher=$_.Publisher; IsFramework=$_.IsFramework; PackageFamilyName=$_.PackageFamilyName; SignatureKind=[string]$_.SignatureKind; ExternalContent=$e} } | ConvertTo-Json -Compress"

func (s StoreApps) Read(ctx context.Context) Result {
	res := newResult("store_apps")
	if s.SystemRoot == "" {
		res.Err = "SystemRoot is not set"
		return res
	}
	ps := filepath.Join(s.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	out, err := s.Run(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", appxCommand)
	if err != nil {
		res.Err = "Get-AppxPackage failed: " + err.Error()
		return res
	}
	return parseAppx(out, res)
}

type appxRow struct {
	Name        string `json:"Name"`
	Version     string `json:"Version"`
	Publisher   string `json:"Publisher"`
	IsFramework bool   `json:"IsFramework"`
	// PackageFamilyName is the name and the publisher's hash ("Claude_pzs8sxrjxfjjc"): fixed by the
	// signing identity, the same on every PC (a store_families gate compares it).
	PackageFamilyName string `json:"PackageFamilyName"`
	SignatureKind     string `json:"SignatureKind"`
	// ExternalContent is the manifest's AllowExternalContent as text: "true" for a sparse package,
	// "" when not set, "unread" when the manifest could not be read.
	ExternalContent string `json:"ExternalContent"`
}

// skipManifestUnread: a package whose manifest could not be read is kept as a product (never
// sparse): a false finding is loud, a hidden product is silent.
const skipManifestUnread = "package manifest not read"

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

func parseAppx(b []byte, res Result) Result {
	b = bytes.TrimSpace(bytes.TrimPrefix(b, utf8BOM))
	var rows []appxRow
	switch {
	case bytes.HasPrefix(b, []byte("[")):
		if err := json.Unmarshal(b, &rows); err != nil {
			res.Err = "Get-AppxPackage output unreadable: " + err.Error()
			return res
		}
	case bytes.HasPrefix(b, []byte("{")): // ConvertTo-Json emits a bare object for one package
		var one appxRow
		if err := json.Unmarshal(b, &one); err != nil {
			res.Err = "Get-AppxPackage output unreadable: " + err.Error()
			return res
		}
		rows = []appxRow{one}
	default:
		res.Err = "Get-AppxPackage output is not JSON"
		return res
	}
	for _, r := range rows {
		res.Count++
		name, c1 := cleanText(r.Name)
		ver, c2 := cleanText(r.Version)
		pub, c3 := cleanText(publisherName(r.Publisher))
		family, c4 := cleanText(r.PackageFamilyName)
		sig, c5 := cleanText(strings.ToLower(r.SignatureKind))
		extra := map[string]string{}
		if r.IsFramework {
			extra["framework"] = "1"
		}
		if family != "" {
			extra["family"] = family
		}
		if sig != "" {
			extra["signature"] = sig
		}
		switch ec := strings.TrimSpace(r.ExternalContent); {
		case strings.EqualFold(ec, "true"):
			extra["sparse"] = "1"
		case ec == "unread":
			res.Skipped[skipManifestUnread]++
		}
		if c1 || c2 || c3 || c4 || c5 {
			extra["hidden_text_removed"] = "1"
		}
		res.Items = append(res.Items, Item{Kind: KindStoreApp, Name: name, Version: ver, Publisher: pub, ID: name, Source: "appx", Extra: extra})
	}
	return res
}

var dnPart = regexp.MustCompile(`(?:^|,\s*)(O|CN)=("([^"]*)"|[^,]*)`)

// publisherName turns a certificate subject ("CN=..., O=Example Inc, ...") into "Example Inc".
func publisherName(dn string) string {
	org, cn := "", ""
	for _, m := range dnPart.FindAllStringSubmatch(dn, -1) {
		v := m[2]
		if m[3] != "" {
			v = m[3]
		}
		if m[1] == "O" && org == "" {
			org = v
		}
		if m[1] == "CN" && cn == "" {
			cn = v
		}
	}
	if org != "" {
		return strings.TrimSpace(org)
	}
	return strings.TrimSpace(cn)
}
