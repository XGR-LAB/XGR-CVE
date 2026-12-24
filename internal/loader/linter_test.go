package loader

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLintDir(t *testing.T) {
	dir := t.TempDir()
	valid := `id: TEST-001
name: Valid Check
severity: low
mode: safe_check
requests:
  - method: GET
    path: /health
    extractors:
      - name: ver
        part: header
        regex: "X-Ver:\\s*(\\S+)"
        group: 1
    matchers:
      - type: status
        values: ["200"]
`
	if err := os.WriteFile(filepath.Join(dir, "valid.yaml"), []byte(valid), 0o644); err != nil {
		t.Fatal(err)
	}
	issues, err := LintDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) != 0 {
		t.Fatalf("expected 0 issues, got %+v", issues)
	}

	invalid := `id: ""
name: Broken
severity: bogus
requests:
  - method: GET
    path: no-leading-slash
    matchers:
      - type: regex
        values: ["[invalid"]
`
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(invalid), 0o644); err != nil {
		t.Fatal(err)
	}
	issues, err = LintDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(issues) < 3 {
		t.Fatalf("expected multiple lint issues, got %+v", issues)
	}
}
