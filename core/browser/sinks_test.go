package browser

import (
	"strings"
	"testing"
)

// TestSinkPairRecorded: a source→sink pair is recorded with the
// page URL — with the URL fragment DROPPED (a fragment is never
// stored: it is where OAuth-style tokens live, and it carries no
// sink evidence — the path identifies the page).
func TestSinkPairRecorded(t *testing.T) {
	tr := NewSinkTracker()
	ok := tr.Record(SinkEvent{
		Source:  "location.hash",
		Sink:    "innerHTML",
		PageURL: "https://example.test/page#x",
		Value:   "#x",
	})
	if !ok {
		t.Fatal("expected the pair to be recorded")
	}
	pairs := tr.Pairs()
	if len(pairs) != 1 {
		t.Fatalf("pairs = %d, want 1", len(pairs))
	}
	if pairs[0].Source != "location.hash" || pairs[0].Sink != "innerHTML" || pairs[0].PageURL != "https://example.test/page" {
		t.Fatalf("pair = %+v", pairs[0])
	}
	if pairs[0].Value != "#x" {
		t.Fatalf("value preview = %q, want %q (benign value kept)", pairs[0].Value, "#x")
	}
}

// TestSinkSourceWithoutSinkNotRecorded: a source with no sink is
// NOT recorded. The tracker only ever sees sink events (the
// instrumentation emits nothing for a bare source read), and a
// SinkEvent with an unknown/empty sink is dropped — so there is
// no code path that records a sourceless pair.
func TestSinkSourceWithoutSinkNotRecorded(t *testing.T) {
	tr := NewSinkTracker()
	// An event naming a source but no sink.
	if tr.Record(SinkEvent{Source: "location.hash", Sink: "", PageURL: "https://example.test/"}) {
		t.Fatal("a source with no sink must not be recorded")
	}
	// An event naming a sink but no source.
	if tr.Record(SinkEvent{Source: "", Sink: "innerHTML", PageURL: "https://example.test/"}) {
		t.Fatal("a sink with no source must not be recorded")
	}
	// An unknown source/sink name (not from the instrumentation
	// lists) is dropped, never recorded.
	if tr.Record(SinkEvent{Source: "clipboard", Sink: "innerHTML", PageURL: "https://example.test/"}) {
		t.Fatal("an unknown source must not be recorded")
	}
	if tr.Record(SinkEvent{Source: "location.hash", Sink: "alert", PageURL: "https://example.test/"}) {
		t.Fatal("an unknown sink must not be recorded")
	}
	if tr.Count() != 0 {
		t.Fatalf("count = %d, want 0", tr.Count())
	}
}

// TestSinkDedup: the same (source, sink, page URL) triple is
// recorded once — a page sinking the same value in a loop is
// one pair, not a thousand rows.
func TestSinkDedup(t *testing.T) {
	tr := NewSinkTracker()
	ev := SinkEvent{Source: "postMessage", Sink: "eval", PageURL: "https://example.test/chat", Value: "x"}
	if !tr.Record(ev) {
		t.Fatal("first record should succeed")
	}
	if tr.Record(ev) {
		t.Fatal("duplicate pair should not be recorded again")
	}
	if tr.Record(SinkEvent{Source: "postMessage", Sink: "eval", PageURL: "https://example.test/other", Value: "x"}) != true {
		t.Fatal("same pair on a different page is a different pair")
	}
	if tr.Count() != 2 {
		t.Fatalf("count = %d, want 2", tr.Count())
	}
	// Same page, different fragments: the fragment is dropped
	// before the dedup key, so this is the same pair, not a new
	// one — and the stored URL carries no fragment.
	if tr.Record(SinkEvent{Source: "postMessage", Sink: "eval", PageURL: "https://example.test/chat#tok=sekrit-token-value-fixr6d", Value: "x"}) {
		t.Fatal("same page under a different fragment must dedup to the recorded pair")
	}
	if tr.Count() != 2 {
		t.Fatalf("count = %d, want 2", tr.Count())
	}
}

// TestSinkValueRedacted: the stored preview is truncated and
// redacted — a sunk value carrying a live secret never lands in
// sinks.jsonl live. Every fixture below is a REAL live-secret
// shape (not the vacuous 200-A + already-truncated fixture this
// test carried before the fixround): each live value is asserted
// absent from BOTH value_preview and page_url. The test FAILS on
// the pre-fix redactSinkValue (truncate + core.Redact only),
// which redacts none of these four shapes.
// Live values are test fixtures (suffix fixr6*), never real
// credentials.
func TestSinkValueRedacted(t *testing.T) {
	const (
		bearerToken  = "sekrit-token-value-fixr6a"
		password     = "hunter2-fixr6b"
		sessionValue = "live-session-cookie-abc123-fixr6c"
		hashToken    = "sekrit-token-value-fixr6d"
	)
	cases := []struct {
		name    string
		ev      SinkEvent
		wantURL string // exact stored page_url ("" = ev.PageURL)
		wantVal string // exact stored preview ("" = contains-check only)
	}{
		{
			name: "bare bearer token (no 'Bearer ' prefix — the form core.Redact misses)",
			ev: SinkEvent{Source: "localStorage", Sink: "innerHTML",
				PageURL: "https://example.test/app", Value: bearerToken},
			wantVal: "[REDACTED:token]",
		},
		{
			name: "password key=value pair",
			ev: SinkEvent{Source: "location.search", Sink: "document.write",
				PageURL: "https://example.test/login", Value: "user=kuashal&password=" + password},
			wantVal: "user=kuashal&password=[REDACTED]",
		},
		{
			name: "session cookie string (document.cookie)",
			ev: SinkEvent{Source: "document.cookie", Sink: "innerHTML",
				PageURL: "https://example.test/home", Value: "session=" + sessionValue + "; theme=dark"},
			wantVal: "session=[REDACTED]; theme=[REDACTED:cookie]",
		},
		{
			name: "hash-fragment token (#tok=<live>)",
			ev: SinkEvent{Source: "location.hash", Sink: "innerHTML",
				PageURL: "https://example.test/page#tok=" + hashToken, Value: "#tok=" + hashToken},
			wantURL: "https://example.test/page",
			wantVal: "#tok=[REDACTED:token]",
		},
		{
			name: "Bearer-prefixed token (core.Redact path, regression)",
			ev: SinkEvent{Source: "location.search", Sink: "innerHTML",
				PageURL: "https://example.test/q", Value: "?q=Bearer " + bearerToken},
			wantVal: "?q=Bearer [TOKEN-REDACTED]",
		},
	}
	live := []string{bearerToken, password, sessionValue, hashToken}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := NewSinkTracker()
			if !tr.Record(tc.ev) {
				t.Fatal("expected the pair to be recorded")
			}
			pairs := tr.Pairs()
			if len(pairs) != 1 {
				t.Fatalf("pairs = %d, want 1", len(pairs))
			}
			p := pairs[0]
			for _, secret := range live {
				if strings.Contains(p.Value, secret) {
					t.Fatalf("value_preview contains the live secret %q: %q", secret, p.Value)
				}
				if strings.Contains(p.PageURL, secret) {
					t.Fatalf("page_url contains the live secret %q: %q", secret, p.PageURL)
				}
			}
			if strings.Contains(p.PageURL, "#") {
				t.Fatalf("page_url still carries a fragment: %q", p.PageURL)
			}
			if tc.wantURL != "" && p.PageURL != tc.wantURL {
				t.Fatalf("page_url = %q, want %q", p.PageURL, tc.wantURL)
			}
			if tc.wantVal != "" && p.Value != tc.wantVal {
				t.Fatalf("value_preview = %q, want %q", p.Value, tc.wantVal)
			}
			if !strings.Contains(p.Value, "[REDACTED") && !strings.Contains(p.Value, "[TOKEN-REDACTED]") {
				t.Fatalf("value_preview carries no redaction marker: %q", p.Value)
			}
		})
	}

	// Truncation (the only thing the pre-fix test proved): a long
	// value is cut, and a secret past the cut never appears.
	tr := NewSinkTracker()
	long := strings.Repeat("A", 200) + " password=hunter2"
	tr.Record(SinkEvent{Source: "location.hash", Sink: "document.write", PageURL: "https://example.test/", Value: long})
	pairs := tr.Pairs()
	if len(pairs) != 1 {
		t.Fatalf("pairs = %d, want 1", len(pairs))
	}
	if strings.Contains(pairs[0].Value, "hunter2") {
		t.Fatalf("preview contains the live secret: %q", pairs[0].Value)
	}
	if len(pairs[0].Value) > 140 {
		t.Fatalf("preview too long (%d chars) — truncation failed", len(pairs[0].Value))
	}
}

// TestParseSinkConsole: only well-formed "[SHIKARI-SINK] {json}"
// lines with a known source, known sink and page URL parse.
// Page console noise, malformed JSON and unknown names are all
// dropped.
func TestParseSinkConsole(t *testing.T) {
	good := `[SHIKARI-SINK] {"source":"localStorage","sink":"insertAdjacentHTML","page_url":"https://example.test/app","value":"<b>x</b>"}`
	ev, ok := ParseSinkConsole(good)
	if !ok {
		t.Fatal("well-formed sink report should parse")
	}
	if ev.Source != "localStorage" || ev.Sink != "insertAdjacentHTML" || ev.PageURL != "https://example.test/app" {
		t.Fatalf("parsed = %+v", ev)
	}
	bad := []string{
		`hello from the page`,
		`[SHIKARI-SINK] not json`,
		`[SHIKARI-SINK] {"source":"location.hash","sink":"innerHTML"}`,
		`[SHIKARI-SINK] {"source":"clipboard","sink":"innerHTML","page_url":"https://example.test/"}`,
		`[SHIKARI-SINK] {"source":"location.hash","sink":"alert","page_url":"https://example.test/"}`,
		`[SHIKARI-SINK] {"source":"location.hash","sink":"innerHTML","page_url":""}`,
	}
	for _, line := range bad {
		if _, ok := ParseSinkConsole(line); ok {
			t.Fatalf("line should not parse: %q", line)
		}
	}
}
