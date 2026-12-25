package match

import (
	"github.com/patchseer/patchseer/internal/findings"
)

func byAdvisory(fs []findings.Finding) map[string]findings.Finding {
	m := map[string]findings.Finding{}
	for _, f := range fs {
		m[f.Advisory+"|"+f.Item] = f
	}
	return m
}
