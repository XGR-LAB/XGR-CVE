package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIHelpAndLint(t *testing.T) {
	root := filepath.Join("..", "..")
	cmd := exec.Command("go", "run", ".", "-lint", "-t", filepath.Join(root, "templates"))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("lint failed: %v\noutput: %s", err, string(out))
	}
	if !strings.Contains(string(out), "lint ok") {
		t.Fatalf("unexpected lint output: %s", string(out))
	}
}
