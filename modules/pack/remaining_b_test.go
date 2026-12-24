package pack

import "testing"

func TestRemainingBVersionDirection(t *testing.T) {
	tmpl, ver, _ := versionOfPath("/api/v2/deals")
	if tmpl != "/api/{v}/deals" || ver != 2 {
		t.Fatalf("version parse wrong: %s %d", tmpl, ver)
	}
	if _, ver, _ := versionOfPath("/api/v1beta/deals"); ver != -1 {
		t.Fatal("v1beta segment must not parse as v1")
	}
	if got := replaceVersionSegment("https://x.example/api/v2/deals?q=1", "v1"); got != "https://x.example/api/v1/deals?q=1" {
		t.Fatalf("replace wrong: %s", got)
	}
	if normalizeVersionBody(`{"ts":"2026-12-16T10:00:00Z","id":123456}`) != normalizeVersionBody(`{"ts":"2026-12-16T11:00:00Z","id":999999}`) {
		t.Fatal("volatile normalisation failed")
	}
}

func TestRemainingBNextAndSanitizer(t *testing.T) {
	strong, weak, _ := nextMarkers("<html>hello</html>", func(h string) string {
		if h == "X-Powered-By" {
			return "Next.js"
		}
		return ""
	})
	if len(strong) != 0 || len(weak) != 1 {
		t.Fatalf("lone weak marker grading wrong: %v %v", strong, weak)
	}
	if sanitizerReason("DOMPurify.sanitize(q)") == "" || sanitizerReason("encodeURI(q)") != "" {
		t.Fatal("sanitizer recognition wrong")
	}
	if wsPathTemplate("/ws/room/12345") != "/ws/room/{id}" {
		t.Fatal("ws template wrong")
	}
}
