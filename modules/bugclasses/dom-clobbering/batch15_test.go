package domclobbering

import "testing"

func TestBatch15ClobberShapes(t *testing.T) {
	if got := findClobberPaths(`var c = window.config; '<div data-id="config"></div>';`); len(got) != 0 {
		t.Fatalf("data-id must not fire: %v", got)
	}
	if got := findClobberPaths(`window.config = {a:1}; var c = window.config; '<div id="config"></div>';`); len(got) != 0 {
		t.Fatalf("script-assigned window prop must not fire: %v", got)
	}
	if got := findClobberPaths(`var o = window.opener; '<div id="opener"></div>';`); len(got) != 0 {
		t.Fatalf("non-shadowable opener must not fire: %v", got)
	}
	if got := findClobberPaths(`var c = window.config; '<div id="config"></div>';`); len(got) != 1 {
		t.Fatalf("real clobber path missed: %v", got)
	}
}
