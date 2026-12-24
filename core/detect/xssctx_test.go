package detect

import (
	"strings"
	"testing"
)

func TestClassifySinkPerKind(t *testing.T) {
	cases := []struct {
		name, body, marker string
		want               SinkKind
	}{
		{"html-text", `<html><body><p>hello MARKER world</p></body></html>`, "MARKER", SinkHTMLText},
		{"attribute", `<html><body><input value="MARKER"></body></html>`, "MARKER", SinkAttribute},
		{"url", `<html><body><a href="MARKER">x</a></body></html>`, "MARKER", SinkURL},
		{"js-string", `<html><script>var x = "MARKER";</script></html>`, "MARKER", SinkJSString},
		{"js-sink", `<html><script>document.write(MARKER);</script></html>`, "MARKER", SinkJSSink},
		{"comment", `<html><!-- MARKER --><body>ok</body></html>`, "MARKER", SinkUnknown},
		{"absent", `<html><body>nothing here</body></html>`, "MARKER", SinkUnknown},
	}
	for _, tc := range cases {
		off := strings.Index(tc.body, tc.marker)
		if off < 0 && tc.want != SinkUnknown {
			t.Fatalf("%s: marker not found in fixture", tc.name)
		}
		if got := ClassifySink(tc.body, off); got != tc.want {
			t.Errorf("%s: ClassifySink = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestPayloadForSinkPerKind(t *testing.T) {
	marker := "SHIKARI7X7"
	for _, kind := range []SinkKind{SinkHTMLText, SinkAttribute, SinkJSString, SinkJSSink, SinkURL} {
		payload, ok := PayloadForSink(kind, marker)
		if !ok {
			t.Fatalf("%s: PayloadForSink returned no payload", kind)
		}
		if !strings.Contains(payload, marker) {
			t.Fatalf("%s: payload %q does not carry the marker", kind, payload)
		}
	}
	if _, ok := PayloadForSink(SinkUnknown, marker); ok {
		t.Fatal("unknown sink must not get a payload")
	}
}

func TestStoredRendersOnSecondPageConfirmed(t *testing.T) {
	plant := StoredPlant{
		Param: "comment", Payload: `<svg onload=SHIKARI7X7>`, Canary: "SHIKARI7X7",
		Endpoint: "http://127.0.0.1/post",
	}
	// First revisit: not there yet (planted, not rendered).
	// Second page: the payload renders in an HTML-text sink.
	revisits := []string{
		`<html><body><p>no comments yet</p></body></html>`,
		`<html><body><div class="comment"><svg onload=SHIKARI7X7></div></body></html>`,
	}
	status, reason := EvaluateStored(plant, revisits)
	if status != "confirmed-on-render" {
		t.Fatalf("renders on second page: status %q, want confirmed-on-render (%s)", status, reason)
	}
}

func TestStoredReflectsButNeverRendersNeedsReview(t *testing.T) {
	plant := StoredPlant{
		Param: "comment", Payload: `<svg onload=SHIKARI7X7>`, Canary: "SHIKARI7X7",
		Endpoint: "http://127.0.0.1/post",
	}
	// The payload is reflected verbatim on revisit but only
	// inside an HTML comment / escaped — never executable.
	revisits := []string{
		`<html><body><!-- <svg onload=SHIKARI7X7> --></body></html>`,
		`<html><body><p>&lt;svg onload=SHIKARI7X7&gt;</p></body></html>`,
	}
	status, reason := EvaluateStored(plant, revisits)
	if status != "needs-review" {
		t.Fatalf("reflects but never renders: status %q, want needs-review (%s)", status, reason)
	}
}

func TestStoredNeverSeenPlantedUnrendered(t *testing.T) {
	plant := StoredPlant{
		Param: "comment", Payload: `<svg onload=SHIKARI7X7>`, Canary: "SHIKARI7X7",
		Endpoint: "http://127.0.0.1/post",
	}
	status, reason := EvaluateStored(plant, []string{
		`<html><body><p>no comments yet</p></body></html>`,
	})
	if status != "planted-unrendered" {
		t.Fatalf("never seen: status %q, want planted-unrendered (%s)", status, reason)
	}
}

func TestRendersOnRenderJSONNeverRenders(t *testing.T) {
	// A marker echoed inside a JSON body is not a render —
	// JSON is data, never parsed as HTML by the browser.
	rendered, _ := RendersOnRender(`{"comment":"<svg onload=SHIKARI7X7>"}`, `<svg onload=SHIKARI7X7>`)
	if rendered {
		t.Fatal("JSON echo must not count as a render")
	}
	// Escaped-only echo is not a render either.
	rendered, _ = RendersOnRender(`<p>&lt;svg onload=SHIKARI7X7&gt;</p>`, `<svg onload=SHIKARI7X7>`)
	if rendered {
		t.Fatal("escaped-only echo must not count as a render")
	}
	// Verbatim in an HTML-text sink is a render.
	rendered, sink := RendersOnRender(`<p><svg onload=SHIKARI7X7></p>`, `<svg onload=SHIKARI7X7>`)
	if !rendered {
		t.Fatal("verbatim payload in an HTML-text sink must count as a render")
	}
	if sink != SinkHTMLText {
		t.Fatalf("render sink %q, want html-text", sink)
	}
}
