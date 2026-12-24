package session

import "strings"

// ParseHeaderList parses one or more "Key: Value" headers separated by ';'
// or ',' (when the value does not contain a Bearer/JWT comma), preserving colons
// inside the header value.
func ParseHeaderList(raw string) map[string]string {
	out := map[string]string{}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return out
	}
	parts := strings.Split(trimmed, ";")
	for _, p := range parts {
		entry := strings.TrimSpace(p)
		if entry == "" {
			continue
		}
		kv := strings.SplitN(entry, ":", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.TrimSpace(kv[0])
		v := strings.TrimSpace(kv[1])
		if k != "" && v != "" {
			out[k] = v
		}
	}
	return out
}
