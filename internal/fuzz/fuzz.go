package fuzz

import "strings"

const DefaultMaxPayloads = 16

type Config struct {
	MaxPayloads int
	AllowEmpty  bool
}

// Bound deduplicates, trims, and caps candidate payloads so fuzzing stays
// predictable and bounded under rate limits.
func Bound(candidates []string, cfg Config) []string {
	maxN := cfg.MaxPayloads
	if maxN <= 0 {
		maxN = DefaultMaxPayloads
	}

	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, minInt(len(candidates), maxN))

	for _, c := range candidates {
		v := strings.TrimSpace(c)
		if v == "" && !cfg.AllowEmpty {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
		if len(out) >= maxN {
			break
		}
	}
	return out
}

// SafeMarkers returns non-destructive diagnostic markers useful for reflection
// and parser boundary checks without destructive payloads.
func SafeMarkers() []string {
	return []string{
		"xgr_probe_1",
		"xgr-probe/test",
		"xgr.probe%2e1",
		"1",
		"0",
		"true",
		"null",
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
