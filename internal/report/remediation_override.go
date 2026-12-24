package report

import (
	"strings"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func buildRemediationGuideWithOverride(it NormalizedFinding, override *model.Remediation) remediationGuide {
	base := buildRemediationGuide(it)
	if override == nil {
		return base
	}
	if v := strings.TrimSpace(override.Label); v != "" {
		base.Label = v
	}
	if v := strings.TrimSpace(override.Summary); v != "" {
		base.Summary = v
	}
	if v := strings.TrimSpace(override.Impact); v != "" {
		base.Impact = v
	}
	if v := strings.TrimSpace(override.Verify); v != "" {
		base.Verify = v
	}
	if len(override.Steps) > 0 {
		base.Steps = append([]string(nil), override.Steps...)
	}
	if v := strings.TrimSpace(override.ConfigLang); v != "" {
		base.ConfigLang = v
	}
	if v := strings.TrimSpace(override.ConfigSample); v != "" {
		base.ConfigSample = v
	}
	return base
}
