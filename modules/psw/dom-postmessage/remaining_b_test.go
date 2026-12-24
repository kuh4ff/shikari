package postmessage

import "testing"

func TestRemainingBHandlerResolution(t *testing.T) {
	// originalPrice must not suppress a real unchecked listener.
	if got := detectPostMessage(`window.addEventListener("message", function(e){ var originalPrice = e.data.price; el.innerHTML = e.data; });`); len(got) != 1 {
		t.Fatalf("originalPrice suppressed unchecked listener: %v", got)
	}
	// Named checked handler must not flag.
	checked := `function onMsg(e){ if (e.origin !== "https://app.example") return; el.innerHTML = e.data; } window.addEventListener("message", onMsg);`
	if got := detectPostMessage(checked); len(got) != 0 {
		t.Fatalf("named checked handler flagged: %v", got)
	}
	// Weak check still flags with weak grade.
	hits := detectPostMessageHits(`window.addEventListener("message", function(e){ if (!e.origin.endsWith(".example")) return; eval(e.data); });`)
	if len(hits) != 1 || hits[0].grade == "none" {
		t.Fatalf("weak origin check not graded: %+v", hits)
	}
}
