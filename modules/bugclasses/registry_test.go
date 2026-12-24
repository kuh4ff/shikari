package bugclasses

import (
	"fmt"
	"testing"
)

// The registry must hold exactly BC01..BC46 in order, one hunter per
// class, unique IDs and slugs, and every entry's ceiling/mode sane.
func TestRegistryComplete(t *testing.T) {
	if len(All) != 46 {
		t.Fatalf("registry: want 46 hunters, got %d", len(All))
	}
	seenID := map[string]bool{}
	seenSlug := map[string]bool{}
	for i, h := range All {
		m := h.Meta()
		wantID := fmt.Sprintf("BC%02d", i+1)
		if m.ID != wantID {
			t.Fatalf("registry[%d]: want ID %s, got %s (%s)", i, wantID, m.ID, m.Slug)
		}
		if m.Slug == "" || m.Name == "" || m.CWE == "" || m.Ceiling == "" || m.Mode == "" {
			t.Fatalf("registry[%d] %s: incomplete Meta: %+v", i, m.Slug, m)
		}
		if m.Mode != "probe" && m.Mode != "identify" {
			t.Fatalf("registry[%d] %s: bad Mode %q", i, m.Slug, m.Mode)
		}
		validCeil := map[string]bool{"Info": true, "Low": true, "Medium": true, "High": true, "Critical": true}
		if !validCeil[m.Ceiling] {
			t.Fatalf("registry[%d] %s: bad Ceiling %q", i, m.Slug, m.Ceiling)
		}
		if seenID[m.ID] {
			t.Fatalf("duplicate ID %s", m.ID)
		}
		if seenSlug[m.Slug] {
			t.Fatalf("duplicate slug %s", m.Slug)
		}
		seenID[m.ID] = true
		seenSlug[m.Slug] = true
		if BySlug(m.Slug) == nil {
			t.Fatalf("BySlug(%q) = nil", m.Slug)
		}
	}
	if BySlug("no-such-slug") != nil {
		t.Fatal("BySlug(unknown) must be nil")
	}
}
