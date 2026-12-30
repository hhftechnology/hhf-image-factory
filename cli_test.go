package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIReadOnlyDeterministic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.json")
	b, err := json.Marshal(fixture())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if err := run([]string{"validate", "--catalog", path}, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\"ready_targets\": 3") {
		t.Fatal(out.String())
	}
	args := []string{"plan", "--catalog", path, "--changed", "base/one"}
	out.Reset()
	if err := run(args, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	first := out.String()
	out.Reset()
	if err := run(args, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if out.String() != first {
		t.Fatal("non-deterministic plan")
	}
	if !strings.Contains(first, "\"dry_run\": true") {
		t.Fatal(first)
	}
	out.Reset()
	if err := run([]string{"plan", "--catalog", path, "--changed", "missing/one"}, &out, &stderr); err == nil || out.Len() != 0 {
		t.Fatal("unsafe plan emitted")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, after) {
		t.Fatal("manifest modified")
	}
}
