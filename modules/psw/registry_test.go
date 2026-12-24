package psw

import (
	"testing"

	"shikari/core"
)

func TestRegistryAll(t *testing.T) {
	if len(All) != 15 {
		t.Fatalf("want 15 hunters, got %d", len(All))
	}
	seen := map[string]bool{}
	for _, h := range All {
		m := h.Meta()
		if m.ID == "" || m.Slug == "" || m.Name == "" || m.CWE == "" || m.Ceiling == "" || m.Mode == "" {
			t.Fatalf("hunter with incomplete meta: %+v", m)
		}
		if seen[m.ID] {
			t.Fatalf("duplicate hunter ID %s", m.ID)
		}
		seen[m.ID] = true
		if BySlug(m.Slug) == nil {
			t.Fatalf("BySlug(%q) returned nil", m.Slug)
		}
		if m.Mode == "identify" && m.Ceiling == "" {
			t.Fatalf("identify hunter %s has no ceiling", m.ID)
		}
	}
	if BySlug("no-such-hunter") != nil {
		t.Fatal("BySlug must return nil for an unknown slug")
	}
}

func TestReconfirmUnknown(t *testing.T) {
	ok, why := Reconfirm(nil, core.Candidate{Module: "psw_no-such"})
	if ok || why == "" {
		t.Fatalf("want (false, reason) for unknown module, got (%v, %q)", ok, why)
	}
}
