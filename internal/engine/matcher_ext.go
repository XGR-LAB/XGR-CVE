package engine

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/XGR-LAB/xgr-cve/internal/model"
)

func DigestBody(algo, body string) string {
	switch strings.ToLower(strings.TrimSpace(algo)) {
	case "md5":
		sum := md5.Sum([]byte(body))
		return hex.EncodeToString(sum[:])
	case "sha256":
		sum := sha256.Sum256([]byte(body))
		return hex.EncodeToString(sum[:])
	default:
		return ""
	}
}

func MatchExtended(m model.Matcher, status int, headers map[string]string, body string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(m.Type)) {
	case "body_hash":
		algo := m.HashAlgo
		if algo == "" {
			algo = "sha256"
		}
		got := DigestBody(algo, body)
		matched := false
		for _, v := range m.Values {
			if strings.EqualFold(got, strings.TrimSpace(v)) {
				matched = true
				break
			}
		}
		if m.Negative {
			matched = !matched
		}
		return true, matched
	case "json_field":
		var doc any
		if err := json.Unmarshal([]byte(body), &doc); err != nil {
			return true, false
		}
		val, ok := lookupJSONPath(doc, m.JSONPath)
		if !ok {
			return true, m.Negative
		}
		matched := false
		for _, v := range m.Values {
			if val == v || strings.Contains(val, v) {
				matched = true
				break
			}
		}
		if m.Negative {
			matched = !matched
		}
		return true, matched
	case "status_range":
		matched := false
		for _, v := range m.Values {
			parts := strings.SplitN(strings.TrimSpace(v), "-", 2)
			if len(parts) == 2 {
				lo := parseIntSafe(parts[0])
				hi := parseIntSafe(parts[1])
				if status >= lo && status <= hi {
					matched = true
					break
				}
			}
		}
		if m.Negative {
			matched = !matched
		}
		return true, matched
	case "header_contains":
		matched := false
		for k, hv := range headers {
			for _, v := range m.Values {
				if strings.Contains(strings.ToLower(k+": "+hv), strings.ToLower(v)) {
					matched = true
					break
				}
			}
		}
		if m.Negative {
			matched = !matched
		}
		return true, matched
	default:
		return false, false
	}
}

func lookupJSONPath(doc any, path string) (string, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", false
	}
	cur := doc
	for _, seg := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		next, exists := m[seg]
		if !exists {
			return "", false
		}
		cur = next
	}
	switch v := cur.(type) {
	case string:
		return v, true
	case nil:
		return "", false
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return string(b), true
	}
}

func parseIntSafe(s string) int {
	n := 0
	for _, ch := range strings.TrimSpace(s) {
		if ch < '0' || ch > '9' {
			return -1
		}
		n = n*10 + int(ch-'0')
	}
	return n
}
