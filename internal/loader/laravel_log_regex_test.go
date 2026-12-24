package loader

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLaravelLogRegexSamples(t *testing.T) {
	tplPath := filepath.Join("..", "..", "templates", "safe", "laravel-log-exposure.yaml")
	raw, err := os.ReadFile(tplPath)
	if err != nil {
		t.Fatalf("read template: %v", err)
	}

	var tpl struct {
		Requests []struct {
			Matchers []struct {
				Type     string   `yaml:"type"`
				Negative bool     `yaml:"negative"`
				Values   []string `yaml:"values"`
			} `yaml:"matchers"`
		} `yaml:"requests"`
	}
	if err := yaml.Unmarshal(raw, &tpl); err != nil {
		t.Fatalf("unmarshal template: %v", err)
	}

	var re *regexp.Regexp
	for _, rq := range tpl.Requests {
		for _, m := range rq.Matchers {
			if m.Type == "regex" && len(m.Values) > 0 {
				re, err = regexp.Compile(m.Values[0])
				if err != nil {
					t.Fatalf("compile regex %q: %v", m.Values[0], err)
				}
			}
		}
	}
	if re == nil {
		t.Fatal("regex matcher not found in laravel-log-exposure.yaml")
	}

	validLog := "[2026-12-22 10:15:00] production.ERROR: SQLSTATE[HY000] connection refused"
	htmlFallback := "<!DOCTYPE html><html><body>404 Not Found</body></html>"
	jsonFallback := `{"error":"not_found","message":"route missing"}`
	plainText := "LiteSpeed fallback page without laravel log header"

	if !re.MatchString(validLog) {
		t.Fatalf("expected valid Laravel log line to match")
	}
	for name, sample := range map[string]string{
		"html":  htmlFallback,
		"json":  jsonFallback,
		"plain": plainText,
	} {
		if re.MatchString(sample) {
			t.Fatalf("expected %s sample NOT to match, got match", name)
		}
	}
}
