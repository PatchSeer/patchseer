package inventory

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// envNames reads an MCP server's "env" block for its key NAMES only (spec §4.3, Question 23 (a)):
// the values are never decoded, kept or logged, and the names themselves are dropped once read.
// Only whether one of them points a launcher at another registry or index leaves this type.
type envNames struct{ registry bool }

func (e *envNames) UnmarshalJSON(b []byte) error {
	if strings.TrimSpace(string(b)) == "null" {
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		// A fixed error: the json one could quote part of the value.
		return errors.New("env is not an object")
	}
	for k := range m {
		if registryEnvKey(k) {
			e.registry = true
		}
	}
	return nil
}

// registryEnvKeys are the variables that can point npm, bun, uv or pip at another registry or
// index, or at a configuration file or prefix folder that can name one (Question 22).
var registryEnvKeys = map[string]bool{
	"npm_config_registry": true, "npm_config_userconfig": true, "npm_config_globalconfig": true,
	"npm_config_prefix": true, "bun_config_registry": true,
	"uv_index_url": true, "uv_default_index": true, "uv_index": true, "uv_extra_index_url": true,
	"uv_find_links": true, "uv_no_index": true, "uv_config_file": true, "uv_insecure_host": true,
	"pip_index_url": true, "pip_extra_index_url": true, "pip_find_links": true, "pip_trusted_host": true,
	"pip_no_index": true, "pip_config_file": true,
}

// npmScopeRegistryKey is npm's per-scope registry ("npm_config_@acme:registry").
var npmScopeRegistryKey = regexp.MustCompile(`^npm_config_@[^:]+:registry$`)

// registryEnvKey reports whether an env name, read as npm and uv read them (any case, "-" as "_"),
// names a registry, an index or a file that can name one.
func registryEnvKey(name string) bool {
	n := strings.ReplaceAll(strings.ToLower(name), "-", "_")
	return registryEnvKeys[n] || npmScopeRegistryKey.MatchString(n)
}

// exactVersion is a version OSV can be asked about: digits and dots, with an optional pre-release
// or build suffix. "latest", "^1.2.0" and "~1" are ranges or tags, so no version is kept.
var exactVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*([-+][0-9A-Za-z.-]+)?$`)

// mcpPackage splits a launcher's package spec into what OSV needs: the registry's ecosystem, the
// package name and its exact version ("" when the launcher runs the newest).
func mcpPackage(id, launcher string) (ecosystem, name, version string) {
	switch launcher {
	case "npx", "bunx", "pnpx":
		ecosystem = "npm"
	case "uvx", "pipx":
		ecosystem = "PyPI"
	default:
		return "", "", ""
	}
	if id == "unknown" || id == "" {
		return "", "", ""
	}
	name = id
	if n, v, ok := strings.Cut(id, "=="); ok {
		name, version = n, v
	} else if i := strings.LastIndex(id, "@"); i > 0 {
		name, version = id[:i], id[i+1:]
	}
	exact := exactVersion // PyPI: "pkg==1.2" is an exact pin
	if ecosystem == "npm" {
		exact = npmExact // npm: "pkg@1" and "pkg@1.2" are ranges (second 3b review M6)
	}
	if !exact.MatchString(version) {
		version = ""
	}
	return ecosystem, name, version
}
