package detect

import "testing"

// Xss lane 2026-12-18: style/raw-text is not a render context,
// and a buried javascript: scheme does not render.
func TestClassifySinkStyleRawTextUnknown(t *testing.T) {
	m := "SHIKARI7x9"
	for _, body := range []string{
		"<html><style>.a{content:\"" + m + "\"}</style></html>",
		"<html><title>" + m + "</title></html>",
		"<html><textarea>" + m + "</textarea></html>",
	} {
		off := 0
		for i := 0; i+len(m) <= len(body); i++ {
			if body[i:i+len(m)] == m {
				off = i
			}
		}
		if got := ClassifySink(body, off); got != SinkUnknown {
			t.Errorf("ClassifySink(%q)=%s want unknown", body, got)
		}
	}
	if rendered, _ := RendersOnRender("<html><style><svg/onload="+m+"></style></html>", "<svg/onload="+m+">"); rendered {
		t.Error("tag payload inside style must not render")
	}
	if rendered, _ := RendersOnRender(`<html><a href="/r?u=javascript:`+m+`">x</a></html>`, "javascript:"+m); rendered {
		t.Error("buried javascript: scheme must not render")
	}
	// SinkURL is click-required and deliberately not a render
	// verdict in the detect arm (needs-review, never confirmed
	// on scheme survival alone).
	if rendered, _ := RendersOnRender(`<html><a href="javascript:`+m+`">x</a></html>`, "javascript:"+m); rendered {
		t.Error("href javascript: is click-required, not a render verdict")
	}
}
