package match

import (
	"regexp"
	"strings"

	"github.com/patchseer/patchseer/internal/inventory"
)

var (
	plainVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	nameVersion  = regexp.MustCompile(`v?([0-9]+(?:\.[0-9]+)+)`)
)

// InstalledVersion is the version an installed item is compared at (Question 39). The release
// version is the last dotted number (at least one dot) in its name when there is one, because an
// installer may write its own version where the name carries the release ("Python 3.14.6" at
// "3.14-64", the .NET runtime "8.0.32" at "64.128.61381": final review I5). Its own version is used
// when the name has none, or when it agrees with the name's (equal, or the name's followed by more
// parts: "14.38.33130.0"); a version neither plain nor named is returned as it is, and then fails to
// compare honestly.
func InstalledVersion(it inventory.Item) string {
	nv := ""
	if m := nameVersion.FindAllStringSubmatch(it.Name, -1); len(m) > 0 {
		nv = m[len(m)-1][1]
	}
	if plainVersion.MatchString(it.Version) && (nv == "" || it.Version == nv || strings.HasPrefix(it.Version, nv+".")) {
		return it.Version
	}
	if nv != "" {
		return nv
	}
	return it.Version
}
