package guard

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

type Policy struct {
	SafeOnly          bool
	AllowActive       bool
	AllowUnrestricted bool
	Allowlist         []string
}

func ParseAllowlistCSV(csv string) []string {
	var out []string
	for _, part := range strings.Split(csv, ",") {
		v := strings.ToLower(strings.TrimSpace(part))
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (p Policy) CheckTarget(raw string) error {
	if p.AllowUnrestricted {
		return nil
	}
	if len(p.Allowlist) == 0 {
		return errors.New("allowlist is empty; set -allow or -allow-file")
	}
	host := extractHost(raw)
	if host == "" {
		return fmt.Errorf("invalid target %q", raw)
	}
	for _, rule := range p.Allowlist {
		if matchHostRule(host, rule) {
			return nil
		}
	}
	return fmt.Errorf("target %q not in allowlist", host)
}

func (p Policy) CheckTemplate(tpl model.Template) error {
	mode := strings.ToLower(strings.TrimSpace(tpl.Mode))
	if mode == "" {
		mode = "safe_check"
	}

	if p.SafeOnly && mode == "active_check" {
		return fmt.Errorf("template %s (%s) blocked by -safe-only", tpl.ID, mode)
	}
	if mode == "active_check" && !p.AllowActive {
		return fmt.Errorf("template %s requires explicit -allow-active", tpl.ID)
	}

	for i, rq := range tpl.Requests {
		proto := strings.ToLower(strings.TrimSpace(rq.Protocol))
		if proto == "" {
			proto = "http"
		}
		if proto == "http" && p.SafeOnly {
			m := strings.ToUpper(strings.TrimSpace(rq.Method))
			if m == "" {
				m = "GET"
			}
			if m != "GET" && m != "HEAD" && m != "OPTIONS" {
				return fmt.Errorf("template %s requests[%d] method %s blocked by -safe-only", tpl.ID, i, m)
			}
		}
	}
	return nil
}

func extractHost(raw string) string {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func matchHostRule(host, rule string) bool {
	if strings.HasPrefix(rule, "*.") {
		suffix := rule[1:]
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return host == rule
}
