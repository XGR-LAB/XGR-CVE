package report

import (
	"strings"
	"testing"
)

func TestMergeAndExtractProxySignals(t *testing.T) {
	ext := map[string]string{
		"X-Powered-By": "PHP/8.4.28",
		"Server":       "Nginx",
		"CF-Ray":       "ray-from-ext",
	}
	direct := map[string]string{
		"Server":         "LiteSpeed",
		"X-Cache-Status": "token=secret-cache-val",
	}

	merged := mergeProxySignals(direct, ext)
	if merged["server"] != "LiteSpeed" {
		t.Fatalf("expected direct server to win, got %q", merged["server"])
	}
	if merged["x_powered_by"] != "PHP/8.4.28" {
		t.Fatalf("expected normalized x_powered_by, got %q", merged["x_powered_by"])
	}
	if merged["cf_ray"] != "ray-from-ext" {
		t.Fatalf("expected cf_ray from extracted, got %q", merged["cf_ray"])
	}
	if strings.Contains(merged["x_cache_status"], "secret-cache-val") {
		t.Fatalf("expected sensitive proxy value redacted, got %q", merged["x_cache_status"])
	}

	if got := extractProxySignals(nil); got != nil {
		t.Fatalf("expected nil for empty input, got %+v", got)
	}
}
