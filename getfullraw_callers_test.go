package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestGetFullRawCallersRestricted enforces the parent decision
// (wire-all Phase 2, Batch 3 redaction fix, extended to
// trufflehog staging): Client.GetFullRaw returns an UNREDACTED
// body and may be called ONLY from the secret-scanner staging
// functions in modules/external/secrets_extra.go and the
// trufflehog staging in modules/external/trufflehog.go. Any
// other caller fails the suite — the raw path must never become
// a general fetch.
func TestGetFullRawCallersRestricted(t *testing.T) {
	allowed := map[string]bool{
		"core/http.go":                      true, // the definition
		"modules/external/secrets_extra.go": true, // the staging call sites
		"modules/external/trufflehog.go":    true, // the trufflehog staging call sites
		"getfullraw_callers_test.go":        true, // this test
	}
	err := filepath.WalkDir(".", func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if strings.HasPrefix(name, ".") || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel := filepath.ToSlash(path)
		if allowed[rel] {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "GetFullRaw") {
			t.Errorf("GetFullRaw used outside the allowlist: %s (only modules/external/secrets_extra.go and modules/external/trufflehog.go may call it)", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking the tree: %v", err)
	}
}
