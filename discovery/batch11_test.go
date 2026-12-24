package discovery

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Batch11 P129-P132 takeover runner truth.
func TestBatch11RateArgs(t *testing.T) {
	for tool, want := range map[string]string{
		"subjack": "-t 2", "SubOver": "-t 2",
		"subzy": "--concurrency 2", "s3scanner": "-threads 2",
		"cloudlist": "-duc", "sslyze": "--certinfo",
		"interactsh-client": "-auth=false",
	} {
		if got := strings.Join(RateArgs(tool, 5), " "); !strings.Contains(got, want) {
			t.Errorf("%s RateArgs %q missing %q", tool, got, want)
		}
	}
	if got := strings.Join(RateArgs("subjack", 5), " "); strings.Contains(got, "-axfr") || strings.Contains(got, "-ns") {
		t.Errorf("subjack dangerous arms must never pin: %s", got)
	}
}

func TestBatch11FingerprintFileValidation(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "providers.json")
	if err := os.WriteFile(empty, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if validFingerprintFile(empty) {
		t.Fatal("empty [] fingerprint file must be invalid (lab: silent 0)")
	}
	good := filepath.Join(dir, "fingerprints.json")
	if err := os.WriteFile(good, []byte(`[{"service":"github","fingerprint":"x"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !validFingerprintFile(good) {
		t.Fatal("non-empty fingerprint array must be valid")
	}
	if validFingerprintFile(filepath.Join(dir, "missing.json")) {
		t.Fatal("missing file must be invalid")
	}
}

func TestBatch11SubzyIncompleteRowsNamed(t *testing.T) {
	// Lab: 2 targets, JSON held 1 row. Hits still parse, but the
	// source string must name the incompleteness.
	raw := []byte(`[{"subdomain":"a.example.invalid","status":"http error","vulnerable":false}]`)
	_, from, err := parseSubzy(nil, raw, map[string]bool{"a.example.invalid": true, "b.example.invalid": true})
	if err != nil || !strings.Contains(from, "incomplete") {
		t.Fatalf("from=%q err=%v", from, err)
	}
}
