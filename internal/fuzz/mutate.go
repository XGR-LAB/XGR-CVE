package fuzz

import (
	"fmt"
	"net/url"
	"strings"
)

type Mutant struct {
	Target string // query | header
	Key    string
	Value  string
}

// BuildParamMutants creates bounded, non-destructive probe variants for a query
// parameter or header key while enforcing DefaultMaxPayloads caps.
func BuildParamMutants(target, key string, extra []string, maxN int) []Mutant {
	t := strings.ToLower(strings.TrimSpace(target))
	if t != "query" && t != "header" {
		t = "query"
	}
	k := strings.TrimSpace(key)
	if k == "" {
		return nil
	}

	combined := append(SafeMarkers(), extra...)
	capped := Bound(combined, Config{MaxPayloads: maxN})

	out := make([]Mutant, 0, len(capped))
	for _, v := range capped {
		out = append(out, Mutant{
			Target: t,
			Key:    k,
			Value:  v,
		})
	}
	return out
}

// InjectQueryMutant returns a copy of rawURL with key set to val.
func InjectQueryMutant(rawURL, key, val string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parse url: %w", err)
	}
	q := u.Query()
	q.Set(key, val)
	u.RawQuery = q.Encode()
	return u.String(), nil
}
