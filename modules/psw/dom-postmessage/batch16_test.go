package postmessage

import "testing"

func TestBatch16PostMessageShapes(t *testing.T) {
	// WebSocket onmessage is not a window message handler.
	if got := detectPostMessage(`ws.onmessage = function(e){ el.innerHTML = e.data; };`); len(got) != 0 {
		t.Fatalf("ws.onmessage flagged: %v", got)
	}
	if got := detectPostMessage(`window.onmessage = function(e){ el.innerHTML = e.data; };`); len(got) != 1 {
		t.Fatalf("window.onmessage missed: %v", got)
	}
	// Allowlist reverse includes + helper are strict checks.
	if got := detectPostMessage(`window.addEventListener("message", function(e){ if(!ALLOWED.includes(e.origin)) return; el.innerHTML=e.data; });`); len(got) != 0 {
		t.Fatalf("allowlist handler flagged: %v", got)
	}
	if got := detectPostMessage(`window.addEventListener("message", function(e){ if(!isTrustedOrigin(e.origin)) return; eval(e.data); });`); len(got) != 0 {
		t.Fatalf("helper-checked handler flagged: %v", got)
	}
	// Arrow expression body.
	hits := detectPostMessageHits(`window.addEventListener("message", e => el.innerHTML = e.data); function other(){ if(e.origin!=="x") return; }`)
	if len(hits) != 1 || !hits[0].sinkFed {
		t.Fatalf("arrow expression handler wrong: %+v", hits)
	}
	// Brace in string must not truncate handler before origin check.
	if got := detectPostMessage(`window.addEventListener("message", function(e){ var s="}"; if(e.origin!=="https://a.example") return; el.innerHTML=e.data; });`); len(got) != 0 {
		t.Fatalf("string-brace truncated handler: %v", got)
	}
	// Sink not fed by data: hit but not sinkFed.
	hits = detectPostMessageHits(`window.addEventListener("message", function(e){ el.innerHTML = "static"; });`)
	if len(hits) != 1 || hits[0].sinkFed {
		t.Fatalf("static sink must not be sinkFed: %+v", hits)
	}
}
