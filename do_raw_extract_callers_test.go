package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestDoRawExtractCallersRestricted enforces the NEXT55
// bare-token fix boundary: Client.DoRawExtract runs an
// extractor on the RAW response body inside core (only
// its pair leaves; Result/capture stay redacted). It may
// be called ONLY from the share-link creation arm in
// modules/share_link/share_link.go, behind --approve
// share-write. Any other caller fails the suite — the
// raw-body extractor must never become a general fetch.
func TestDoRawExtractCallersRestricted(t *testing.T) {
	allowed := map[string]bool{
		"core/http.go":                       true, // the definition
		"core/do_raw_extract_next55_test.go": true, // core proofs
		"modules/share_link/share_link.go":   true, // creation arm
		"do_raw_extract_callers_test.go":     true, // this test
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
		if strings.Contains(string(data), "DoRawExtract") {
			t.Errorf("DoRawExtract used outside the allowlist: %s (only modules/share_link/share_link.go may call it)", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking the tree: %v", err)
	}
}
