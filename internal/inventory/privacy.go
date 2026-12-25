package inventory

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"net/url"
	"path/filepath"
	"strings"
)

// GoPrivate returns the union of GOPRIVATE, GONOPROXY and GONOSUMDB, each read from the
// environment or, when unset there, from the go env file (GOENV if set and not "off", else
// %APPDATA%\go\env), as the go command reads them. Plain KEY=VALUE lines; `go` is never run.
// Modules matching the result are never public (spec §2.3). When GOSUMDB (read the same way) is
// "off" or names a checksum database other than sum.golang.org, modules are not checked against
// the public one, a common setup for private modules: the result is then "*", which matches
// every module.
func GoPrivate(getenv func(string) string, readFile func(string) ([]byte, error)) string {
	file, onShare := goEnvFile(getenv, readFile)
	if onShare { // the go env file is on a network share and was not read: what it says is not known
		return "*"
	}
	sumdb := getenv("GOSUMDB")
	if sumdb == "" {
		sumdb = file["GOSUMDB"]
	}
	if !publicSumDB(sumdb) {
		return "*"
	}
	var out []string
	seen := map[string]bool{}
	for _, key := range []string{"GOPRIVATE", "GONOPROXY", "GONOSUMDB"} {
		v := getenv(key)
		if v == "" {
			v = file[key]
		}
		for _, pat := range strings.Split(v, ",") {
			if pat = strings.TrimSpace(pat); pat != "" && !seen[pat] {
				seen[pat] = true
				out = append(out, pat)
			}
		}
	}
	return strings.Join(out, ",")
}

// publicSumDB reports whether a GOSUMDB value leaves modules checked against the public checksum
// database: unset (the default), sum.golang.org with or without its key and a mirror URL ("name"
// or "name+key", then an optional URL), or sum.golang.google.cn, which cmd/go reads as
// sum.golang.org through a mirror. "off" and any other database are not public.
func publicSumDB(v string) bool {
	f := strings.Fields(v)
	if len(f) == 0 {
		return true
	}
	name, _, _ := strings.Cut(f[0], "+")
	return name == "sum.golang.org" || (len(f) == 1 && f[0] == "sum.golang.google.cn")
}

// goEnvFile reads the go env file as cmd/go does: a line is KEY=VALUE when it starts with an
// upper-case letter and holds '=', and a later line wins. A file that cannot be read is empty,
// as it is for the go command, except one on a network share that readFile refused (onShare): the
// go command would read it, so its settings are unknown (final review I3).
func goEnvFile(getenv func(string) string, readFile func(string) ([]byte, error)) (env map[string]string, onShare bool) {
	path := getenv("GOENV")
	switch {
	case path == "off":
		return nil, false
	case path == "":
		appData := getenv("APPDATA") // os.UserConfigDir on Windows
		if appData == "" {
			return nil, false
		}
		path = filepath.Join(appData, "go", "env")
	}
	b, err := readFile(path)
	if errors.Is(err, errRemote) {
		return nil, true
	}
	if err != nil {
		return nil, false
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSuffix(line, "\r"), "=")
		if !ok || k == "" || k[0] < 'A' || k[0] > 'Z' {
			continue
		}
		m[k] = v
	}
	return m, false
}

// pipOptions are the pip settings that can make pip install from somewhere other than pypi.org.
var pipOptions = []string{"index-url", "extra-index-url", "find-links", "trusted-host", "no-index"}

// PipPrivateIndex reports whether pip is configured to use any index other than pypi.org:
// PIP_INDEX_URL whose host is not exactly pypi.org, any PIP_EXTRA_INDEX_URL, PIP_FIND_LINKS,
// PIP_TRUSTED_HOST or PIP_NO_INDEX, or a pip config file that sets index-url (host not pypi.org),
// extra-index-url, find-links, trusted-host or no-index. The config files are the ones pip reads on
// Windows: PIP_CONFIG_FILE, %APPDATA%\pip\pip.ini, %USERPROFILE%\pip\pip.ini (legacy) and
// %PROGRAMDATA%\pip\pip.ini. One that exists but cannot be read counts as private. When true,
// every requirements*.txt package is private.
func PipPrivateIndex(getenv func(string) string, readFile func(string) ([]byte, error)) bool {
	for _, opt := range pipOptions {
		if v := getenv("PIP_" + strings.ToUpper(strings.ReplaceAll(opt, "-", "_"))); v != "" && pipOptionPrivate(opt, v) {
			return true
		}
	}
	var files []string
	if f := getenv("PIP_CONFIG_FILE"); f != "" {
		files = append(files, f)
	}
	for _, env := range []string{"APPDATA", "USERPROFILE", "PROGRAMDATA"} {
		if dir := getenv(env); dir != "" {
			files = append(files, filepath.Join(dir, "pip", "pip.ini"))
		}
	}
	for _, f := range files {
		b, err := readFile(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil || pipConfigPrivate(b) {
			return true // a config pip may read but this program cannot: never guess public
		}
	}
	return false
}

// pipConfigPrivate reads a pip.ini: [section] lines, "key = value" or "key: value", # and ;
// comments. Every section counts: a setting under [install] applies as much as under [global].
// A continuation line of a multi-line value is skipped; its key's first line already counted.
func pipConfigPrivate(b []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' || line[0] == '[' {
			continue
		}
		if i := strings.IndexAny(line, "=:"); i > 0 && pipOptionPrivate(line[:i], line[i+1:]) {
			return true
		}
	}
	return false
}

// pipOptionPrivate: pip given this option may install from somewhere other than pypi.org.
// index-url (or -i) is private unless its host is exactly pypi.org; extra-index-url,
// find-links (or -f), trusted-host and no-index always are, whatever their value. no-index means
// pip installs only from find-links, never pypi.org (final review, Important 2); a no-index set
// to false is counted too: fail closed.
func pipOptionPrivate(name, value string) bool {
	switch strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "_", "-") {
	case "index-url", "i":
		return !pypiHost(value)
	case "extra-index-url", "find-links", "f", "trusted-host", "no-index":
		return true
	}
	return false
}

// pipIndexOptions are the long options pipOptionPrivate weighs. Their first letters differ, so
// a prefix names at most one.
var pipIndexOptions = []string{"index-url", "extra-index-url", "find-links", "trusted-host", "no-index"}

// pipLongOption: pip reads a requirements file's options with optparse, which accepts any
// unambiguous prefix of a long option ("--extra-index", "--find"), so a prefix of an index
// option counts as that option (plan re-review), and so does a bare "--" (fail closed). A short
// option is never expanded: "-e" is an editable install.
func pipLongOption(name string) string {
	n := strings.ToLower(name)
	for _, o := range pipIndexOptions {
		if strings.HasPrefix(o, n) {
			return o
		}
	}
	return name
}

// pypiHost: the first URL in value has exactly the host pypi.org. The URL is parsed, never
// searched: https://pypi.org.corp.example/ and https://pypi.org@corp.example/ are not pypi.org.
func pypiHost(value string) bool {
	f := strings.Fields(value)
	if len(f) == 0 {
		return false
	}
	u, err := url.Parse(f[0])
	return err == nil && strings.EqualFold(u.Hostname(), "pypi.org")
}

// requirementOption splits a requirements-file option line into its name and value:
// "--index-url URL", "--index-url=URL", "-i URL" and "-iURL". A long name is expanded
// (pipLongOption).
func requirementOption(line string) (name, value string) {
	if rest, ok := strings.CutPrefix(line, "--"); ok {
		i := strings.IndexAny(rest, "= \t")
		if i < 0 {
			return pipLongOption(rest), ""
		}
		return pipLongOption(rest[:i]), strings.TrimLeft(rest[i:], "= \t")
	}
	if len(line) < 2 {
		return "", ""
	}
	return line[1:2], strings.TrimSpace(line[2:])
}
