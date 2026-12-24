package external

import (
	"os"
	"path/filepath"
	"testing"
)

// Integration: nuclei proof matchers=<n> comes from the template
// file, so lane C's gate can confirm matchers>=2 and only then.
func TestCountTemplateMatchers(t *testing.T) {
	two := "id: lab-two\ninfo:\n  name: Lab\nrequests:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x\"\n    matchers-condition: and\n    matchers:\n      - type: status\n        status:\n          - 200\n      - type: word\n        words:\n          - \"lab-marker\"\n"
	if n, cond := countTemplateMatchers(two); n != 2 || cond != "and" {
		t.Fatalf("two-matcher template = %d/%s, want 2/and", n, cond)
	}
	one := "id: lab-one\nrequests:\n  - raw:\n      - |\n        GET / HTTP/1.1\n    matchers:\n      - type: word\n        words: [\"x\"]\n"
	if n, cond := countTemplateMatchers(one); n != 1 || cond != "or" {
		t.Fatalf("one-matcher template = %d/%s, want 1/or", n, cond)
	}
	if n, cond := countTemplateMatchers("id: none\ninfo:\n  name: x\n"); n != 0 || cond != "unknown" {
		t.Fatalf("no-matcher template = %d/%s, want 0/unknown", n, cond)
	}
	// Template-path resolution + id search in selected dir.
	dir := t.TempDir()
	p := filepath.Join(dir, "lab-two.yaml")
	if err := os.WriteFile(p, []byte(two), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, cond := nucleiTemplateMatchers(p, "", "lab-two"); n != 2 || cond != "and" {
		t.Fatalf("by path = %d/%s", n, cond)
	}
	if n, _ := nucleiTemplateMatchers("", dir, "lab-two"); n != 2 {
		t.Fatalf("by id search = %d, want 2", n)
	}
	if n, cond := nucleiTemplateMatchers("", dir, "missing-id"); n != 0 || cond != "unknown" {
		t.Fatalf("missing template = %d/%s, want 0/unknown (gate stays needs-review)", n, cond)
	}
}
