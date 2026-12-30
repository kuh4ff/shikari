// Tests for Batch 6 (tools lane, 2026-11-27): the interactsh
// OAST gate + session + parser, and the gowitness screenshot
// runner. Live tests skip when the binary is missing (the
// laptop has both installed; the VM has neither), so they are
// green either way — the skip is the honest signal, not a fake
// pass. No test was weakened to pass. The interactsh live test
// additionally skips until the user provides an interactsh
// OAST URL — the URL is still owed, never invented (a
// placeholder domain in a fixture is fine ONLY when it is
// clearly fake, e.g. oast.invalid, and the test asserts the
// gate skips it).
package external

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// Realistic interactsh-client -json output: one DNS
// interaction (no token in the raw request — it must never
// confirm), one HTTP interaction carrying the fresh token in
// the path (it must confirm), one SMTP interaction, plus a
// garbage line and a protocol-less line (both dropped).
// The shape mirrors the server's Interaction struct
// (pkg/server): protocol / unique-id / full-id / q-type /
// raw-request / remote-address / timestamp.
const interactshSample = `{"protocol":"dns","unique-id":"c23b2la0kl1krjcrdj10cndmnioyyyyyn","full-id":"c23b2la0kl1krjcrdj10cndmnioyyyyyn","q-type":"A","raw-request":"","remote-address":"203.0.113.7","timestamp":"2026-11-27T10:00:00Z"}
{"protocol":"http","unique-id":"c23b2la0kl1krjcrdj10cndmnioyyyyyn","full-id":"c23b2la0kl1krjcrdj10cndmnioyyyyyn","raw-request":"GET /oast/shikari-0123456789abcdef HTTP/1.1\r\nHost: c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.pro\r\nUser-Agent: test","remote-address":"203.0.113.7","timestamp":"2026-11-27T10:00:05Z"}
this is not json
{"unique-id":"c23b2la0kl1krjcrdj10cndmnioyyyyyn","full-id":"c23b2la0kl1krjcrdj10cndmnioyyyyyn"}
{"protocol":"smtp","unique-id":"c23b2la0kl1krjcrdj10cndmnioyyyyyn","full-id":"c23b2la0kl1krjcrdj10cndmnioyyyyyn","raw-request":"EHLO target.example","remote-address":"203.0.113.8","timestamp":"2026-11-27T10:00:09Z"}
`

func TestParseInteractshJSONL(t *testing.T) {
	its := ParseInteractshJSONL([]byte(interactshSample))
	if len(its) != 3 {
		t.Fatalf("want 3 interactions (dns + http + smtp), got %d: %+v", len(its), its)
	}
	if its[0].Protocol != "dns" || its[0].QType != "A" || its[0].RemoteAddress != "203.0.113.7" {
		t.Fatalf("dns interaction misparsed: %+v", its[0])
	}
	if its[1].Protocol != "http" || !strings.Contains(its[1].RawRequest, "shikari-0123456789abcdef") {
		t.Fatalf("http interaction misparsed: %+v", its[1])
	}
	if its[2].Protocol != "smtp" {
		t.Fatalf("smtp interaction misparsed: %+v", its[2])
	}
	// Empty input parses as nothing, never an error.
	if got := ParseInteractshJSONL(nil); len(got) != 0 {
		t.Fatalf("want 0 interactions from empty input, got %v", got)
	}
}

func TestInteractshMatchesToken(t *testing.T) {
	httpHit := InteractshInteraction{Protocol: "http",
		RawRequest: "GET /oast/shikari-0123456789abcdef HTTP/1.1"}
	if !interactionMatchesToken(httpHit, "shikari-0123456789abcdef") {
		t.Fatal("http interaction carrying the token must match")
	}
	dnsMiss := InteractshInteraction{Protocol: "dns", QType: "A",
		RawRequest: "c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.pro"}
	if interactionMatchesToken(dnsMiss, "shikari-0123456789abcdef") {
		t.Fatal("dns interaction (no token in the raw request) must never match")
	}
	// A token that merely shares a prefix with another token
	// must not match: the match is a substring of the full token.
	other := InteractshInteraction{Protocol: "http",
		RawRequest: "GET /oast/shikari-ffffffffffffffff HTTP/1.1"}
	if interactionMatchesToken(other, "shikari-0123456789abcdef") {
		t.Fatal("an interaction for a different token must not match")
	}
	// An empty token matches nothing — an empty substring
	// would match everything, so the guard matters.
	if interactionMatchesToken(httpHit, "") {
		t.Fatal("empty token must match nothing")
	}
	if interactionMatchesToken(InteractshInteraction{Protocol: "http"}, "shikari-0123456789abcdef") {
		t.Fatal("an interaction with no raw request must not match")
	}
}

func TestInteractshEvidence(t *testing.T) {
	it := InteractshInteraction{Protocol: "http", RemoteAddress: "203.0.113.7",
		Timestamp:  "2026-11-27T10:00:05Z",
		RawRequest: "GET /oast/shikari-0123456789abcdef HTTP/1.1\r\nHost: x.oast.pro"}
	ev := it.Evidence()
	for _, want := range []string{"http", "203.0.113.7", "2026-11-27T10:00:05Z", "GET /oast/shikari-0123456789abcdef HTTP/1.1"} {
		if !strings.Contains(ev, want) {
			t.Fatalf("evidence %q must contain %q", ev, want)
		}
	}
	// A very long first line is head-truncated, not dropped.
	it.RawRequest = strings.Repeat("A", 500)
	if ev := it.Evidence(); len(ev) > 400 {
		t.Fatalf("evidence must truncate a long raw request, got %d chars", len(ev))
	}
}

func TestClassifyOASTURL(t *testing.T) {
	cases := []struct {
		raw   string
		force bool
		want  OASTKind
	}{
		{"", false, OASTNone},
		{"   ", false, OASTNone},
		{"https://oast.pro", false, OASTInteractsh},
		{"https://oast.live/", false, OASTInteractsh},
		{"https://oast.site", false, OASTInteractsh},
		{"https://oast.online", false, OASTInteractsh},
		{"https://oast.fun", false, OASTInteractsh},
		{"https://oast.me", false, OASTInteractsh},
		{"http://interact.sh", false, OASTInteractsh},
		{"oast.pro", false, OASTInteractsh}, // bare host, no scheme
		// A bare payload subdomain is a payload, NOT a server
		// address — the client cannot register against it.
		{"https://c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.pro", false, OASTWebhook},
		// Webhook-style collaborators: never interactsh.
		{"https://abc123.webhook.site/xyz", false, OASTWebhook},
		{"https://c123456789abcdef.burpcollaborator.net", false, OASTWebhook},
		{"https://oast.example.com", false, OASTWebhook},
		{"https://requestbin.example.com/r/abc", false, OASTWebhook},
		// A clearly fake placeholder domain is a webhook-style
		// URL (configured, but not an interactsh server) — the
		// gate skips it, it never fires.
		{"https://oast.invalid", false, OASTWebhook},
		// Forced: a self-hosted interactsh server on a custom
		// domain cannot be recognised by hostname, so the env
		// override is the only signal.
		{"https://oast.example.com", true, OASTInteractsh},
		{"https://abc123.webhook.site/xyz", true, OASTInteractsh},
		{"", true, OASTNone}, // forcing an empty URL is still none
	}
	for _, tc := range cases {
		if got := ClassifyOASTURL(tc.raw, tc.force); got != tc.want {
			t.Fatalf("ClassifyOASTURL(%q, force=%v) = %v, want %v", tc.raw, tc.force, got, tc.want)
		}
	}
}

func TestServerHostFromOASTURL(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{"https://oast.pro", "oast.pro"},
		{"https://oast.pro:8443/some/path", "oast.pro"},
		{"oast.pro", "oast.pro"},
		{"http://interact.sh/", "interact.sh"},
	}
	for _, tc := range cases {
		got, err := serverHostFromOASTURL(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("serverHostFromOASTURL(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "https://", "://bad"} {
		if _, err := serverHostFromOASTURL(bad); err == nil {
			t.Fatalf("serverHostFromOASTURL(%q) must error", bad)
		}
	}
}

func TestReadPayloadFile(t *testing.T) {
	dir := t.TempDir()
	if _, ok := readPayloadFile(filepath.Join(dir, "missing.txt")); ok {
		t.Fatal("missing payload file must not read as a payload")
	}
	empty := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(empty, []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := readPayloadFile(empty); ok {
		t.Fatal("empty payload file must not read as a payload")
	}
	// Bare domain (the documented -psf shape).
	bare := filepath.Join(dir, "bare.txt")
	if err := os.WriteFile(bare, []byte("c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.pro\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, ok := readPayloadFile(bare); !ok || got != "c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.pro" {
		t.Fatalf("bare payload file: got %q, %v", got, ok)
	}
	// A URL-shaped line (a future client version) is stripped
	// to the domain; a dotless garbage line is skipped.
	urlish := filepath.Join(dir, "url.txt")
	if err := os.WriteFile(urlish, []byte("garbage\nhttps://c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.pro/extra\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, ok := readPayloadFile(urlish); !ok || got != "c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.pro" {
		t.Fatalf("url-shaped payload file: got %q, %v", got, ok)
	}
}

// newHandBuiltSession builds an InteractshSession with no
// process behind it (same-package test helper): the -o file
// holds canned interactions, so WaitForToken's poll loop is
// exercised without a binary or a server.
func newHandBuiltSession(t *testing.T, outContent string) *InteractshSession {
	t.Helper()
	dir := t.TempDir()
	outFile := filepath.Join(dir, "interactions.jsonl")
	if err := os.WriteFile(outFile, []byte(outContent), 0o644); err != nil {
		t.Fatal(err)
	}
	return &InteractshSession{
		tmpDir:  dir,
		outFile: outFile,
		server:  "oast.invalid",
		payload: "c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.invalid",
		argv:    []string{"interactsh-client", "-s", "oast.invalid"},
		started: time.Now(),
	}
}

func TestInteractshSessionMarkerURL(t *testing.T) {
	sess := newHandBuiltSession(t, "")
	defer sess.Close()
	if got := sess.MarkerURL("shikari-0123456789abcdef"); got != "https://c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.invalid/oast/shikari-0123456789abcdef" {
		t.Fatalf("MarkerURL = %q", got)
	}
	if sess.PayloadURL() != "https://c23b2la0kl1krjcrdj10cndmnioyyyyyn.oast.invalid" {
		t.Fatalf("PayloadURL = %q", sess.PayloadURL())
	}
	if sess.Server() != "oast.invalid" {
		t.Fatalf("Server = %q", sess.Server())
	}
}

func TestWaitForTokenMatches(t *testing.T) {
	sess := newHandBuiltSession(t, interactshSample)
	defer sess.Close()
	matches, seen, err := sess.WaitForToken("shikari-0123456789abcdef", 5*time.Second)
	if err != nil {
		t.Fatalf("WaitForToken must not error on a readable file: %v", err)
	}
	if len(matches) != 1 || matches[0].Protocol != "http" {
		t.Fatalf("want 1 http match, got %+v", matches)
	}
	if seen != 3 {
		t.Fatalf("want seen=3 (dns + http + smtp), got %d", seen)
	}
	// A token that never arrived matches nothing — and that is
	// a result, not an error.
	matches, seen, err = sess.WaitForToken("shikari-ffffffffffffffff", 5*time.Second)
	if err != nil {
		t.Fatalf("WaitForToken must not error on a timeout: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("want 0 matches for an absent token, got %+v", matches)
	}
	if seen != 3 {
		t.Fatalf("want seen=3 for the absent-token wait, got %d", seen)
	}
}

func TestWaitForTokenTimeout(t *testing.T) {
	sess := newHandBuiltSession(t, "")
	defer sess.Close()
	start := time.Now()
	matches, seen, err := sess.WaitForToken("shikari-0123456789abcdef", 3*time.Second)
	if err != nil {
		t.Fatalf("a timeout with no match is not an error: %v", err)
	}
	if len(matches) != 0 || seen != 0 {
		t.Fatalf("want no matches and seen=0 on an empty file, got %+v / %d", matches, seen)
	}
	if elapsed := time.Since(start); elapsed < 3*time.Second || elapsed > 10*time.Second {
		t.Fatalf("wait must last about the timeout (3s), took %s", elapsed)
	}
}

func TestWaitForTokenClientExited(t *testing.T) {
	sess := newHandBuiltSession(t, "")
	defer sess.Close()
	sess.mu.Lock()
	sess.exited = true
	sess.exitCode = 1
	sess.mu.Unlock()
	_, _, err := sess.WaitForToken("shikari-0123456789abcdef", 5*time.Second)
	if err == nil {
		t.Fatal("a dead client must error, not time out silently")
	}
}

func TestStartInteractshSessionMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	_, err := StartInteractshSession("https://oast.pro", InteractshStartTimeout)
	if err == nil {
		t.Fatal("StartInteractshSession must fail when the binary is missing")
	}
	if !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("missing-binary error must say so, got: %v", err)
	}
}

func TestStartInteractshSessionLive(t *testing.T) {
	// LIVE, laptop-only: needs the real binary AND a
	// configured interactsh OAST URL. The URL is still owed
	// by the user — until he provides one this skips, and it
	// must never invent one. A registration failure skips too
	// (the user's server being down is environment, not code);
	// a successful registration asserts the payload shape and
	// that a wait for an absent token returns no match
	// without error.
	raw, _ := core.ResolveOASTURL("")
	if ClassifyOASTURL(raw, false) != OASTInteractsh {
		t.Skip("no interactsh OAST URL configured (SHIKARI_OAST_URL / scope oast_url) — live interactsh test skipped")
	}
	if _, _, ok := tools.Resolve("interactsh-client"); !ok {
		t.Skip("interactsh-client not installed on this machine")
	}
	sess, err := StartInteractshSession(raw, InteractshStartTimeout)
	if err != nil {
		t.Skipf("interactsh registration failed (server/environment): %v", err)
	}
	defer sess.Close()
	if sess.PayloadURL() == "" || !strings.Contains(sess.PayloadURL(), ".") {
		t.Fatalf("live session must own a payload domain, got %q", sess.PayloadURL())
	}
	matches, _, err := sess.WaitForToken("shikari-0000000000000000", 5*time.Second)
	if err != nil {
		t.Fatalf("live wait for an absent token must not error: %v", err)
	}
	if len(matches) != 0 {
		t.Fatalf("live wait must find no match for a token never sent, got %+v", matches)
	}
}

func TestGowitnessTargets(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "sub.example.com"}}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/a", Method: "GET"},
		{URL: "https://example.com/b?x=1", Method: "GET"}, // same host, collapses
		{URL: "http://sub.example.com/", Method: "GET"},
		{URL: "https://evil.com/", Method: "GET"},        // out of scope, dropped
		{URL: "http://example.com/plain", Method: "GET"}, // https wins for this host
	}}
	targets, capped := gowitnessTargets(inv, s, maxGowitnessHosts)
	if capped {
		t.Fatal("2 hosts must not be capped")
	}
	if len(targets) != 2 {
		t.Fatalf("want 2 targets, got %v", targets)
	}
	if targets[0] != "https://example.com/" {
		t.Fatalf("https must come first and win for example.com, got %v", targets)
	}
	if targets[1] != "http://sub.example.com/" {
		t.Fatalf("want http sub host second, got %v", targets)
	}
}

func TestGowitnessTargetsCap(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	var eps []discovery.Endpoint
	for i := 0; i < 12; i++ {
		eps = append(eps, discovery.Endpoint{URL: fmt.Sprintf("https://h%d.example.com/", i), Method: "GET"})
	}
	// hN.example.com is a subdomain of example.com, not the
	// target itself — HostAllowed is exact-match, so widen the
	// scope the way a real run would list its hosts.
	s.InScope = []string{"example.com", "h0.example.com", "h1.example.com", "h2.example.com",
		"h3.example.com", "h4.example.com", "h5.example.com", "h6.example.com",
		"h7.example.com", "h8.example.com", "h9.example.com", "h10.example.com", "h11.example.com"}
	targets, capped := gowitnessTargets(discovery.Inventory{Endpoints: eps}, s, maxGowitnessHosts)
	if len(targets) != maxGowitnessHosts || !capped {
		t.Fatalf("want %d targets + capped=true, got %d / %v", maxGowitnessHosts, len(targets), capped)
	}
	// Exactly the cap is NOT a cap.
	eps = eps[:maxGowitnessHosts]
	targets, capped = gowitnessTargets(discovery.Inventory{Endpoints: eps}, s, maxGowitnessHosts)
	if len(targets) != maxGowitnessHosts || capped {
		t.Fatalf("exactly %d hosts must not be capped, got %d / %v", maxGowitnessHosts, len(targets), capped)
	}
}

func TestChromeLaunchFailure(t *testing.T) {
	cases := []struct {
		out  string
		want bool
	}{
		{"exec: \"google-chrome\": executable file not found in $PATH", true},
		{"chromedp: could not find chrome executable", true},
		{"Failed to launch browser: chrome not found", true},
		{"browser not found: no Chrome/Chromium binary", true},
		{"panic: chromium launch failed", true},
		{"gowitness: input file not found", false},
		{"connection refused", false},
		{"flag provided but not defined: -badflag", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := chromeLaunchFailure(tc.out); got != tc.want {
			t.Fatalf("chromeLaunchFailure(%q) = %v, want %v", tc.out, got, tc.want)
		}
	}
}

func TestResolveGowitnessFor(t *testing.T) {
	nativeHit := func(b string) (string, bool) {
		if b == "gowitness" {
			return `C:\tools\gowitness.exe`, true
		}
		return "", false
	}
	nativeMiss := func(b string) (string, bool) { return "", false }
	wslPresent := func(candidates ...string) (linuxTool, string) {
		return linuxTool{argv: []string{"wsl.exe", "-d", "kali", "gowitness"}, name: "gowitness", distro: "kali", viaWSL: true}, ""
	}
	wslAptHint := func(candidates ...string) (linuxTool, string) {
		return linuxTool{}, "gowitness not installed in WSL distro \"kali\" (install it there: wsl -d kali sudo apt install -y gowitness)"
	}
	wslNoWSL := func(candidates ...string) (linuxTool, string) {
		return linuxTool{}, "gowitness is a linux-only tool — install WSL or Linux to use it"
	}
	// Native hit wins on any OS — the WSL layer is never consulted.
	if lt, skip := resolveGowitnessFor("windows", nativeHit, wslPresent); skip != "" || lt.viaWSL {
		t.Fatalf("native hit must win without WSL, got %+v / %q", lt, skip)
	}
	// Native miss on Linux: plain not-installed, no WSL involved.
	if _, skip := resolveGowitnessFor("linux", nativeMiss, wslPresent); !strings.Contains(skip, "not installed") {
		t.Fatalf("linux native-miss must say not installed, got %q", skip)
	}
	// Native miss on Windows + WSL present: the WSL layer runs.
	if lt, skip := resolveGowitnessFor("windows", nativeMiss, wslPresent); skip != "" || !lt.viaWSL || lt.distro != "kali" {
		t.Fatalf("windows native-miss + WSL must resolve via WSL, got %+v / %q", lt, skip)
	}
	// Native miss on Windows + Batch 4 apt hint: rewritten to
	// the Go-install command (apt has no gowitness).
	if _, skip := resolveGowitnessFor("windows", nativeMiss, wslAptHint); !strings.Contains(skip, "go install github.com/sensepost/gowitness@latest") || strings.Contains(skip, "apt install") {
		t.Fatalf("apt hint must be rewritten to the Go install, got %q", skip)
	}
	// Native miss on Windows + "linux-only" warning: rewritten too.
	if _, skip := resolveGowitnessFor("windows", nativeMiss, wslNoWSL); !strings.Contains(skip, "go install github.com/sensepost/gowitness@latest") || strings.Contains(skip, "linux-only tool") {
		t.Fatalf("linux-only warning must be rewritten, got %q", skip)
	}
}

func TestRewriteWSLGowitnessSkip(t *testing.T) {
	if got := rewriteWSLGowitnessSkip("some other reason"); got != "some other reason" {
		t.Fatalf("an unrelated skip must pass through unchanged, got %q", got)
	}
}

func TestChromeInWSLWithRunner(t *testing.T) {
	present := func(ctx context.Context, distro, binary string, args ...string) ([]byte, error) {
		if binary != "sh" {
			t.Fatalf("chrome check must run via sh -c, got binary %q", binary)
		}
		return []byte("/usr/bin/google-chrome\n"), nil
	}
	ok, err := chromeInWSLWithRunner("kali", present)
	if err != nil || !ok {
		t.Fatalf("chrome present must report true, got %v / %v", ok, err)
	}
	absent := func(ctx context.Context, distro, binary string, args ...string) ([]byte, error) {
		return []byte(""), nil
	}
	ok, err = chromeInWSLWithRunner("kali", absent)
	if err != nil || ok {
		t.Fatalf("chrome absent must report false, got %v / %v", ok, err)
	}
	failed := func(ctx context.Context, distro, binary string, args ...string) ([]byte, error) {
		return nil, errors.New("wsl.exe: distro not found")
	}
	ok, err = chromeInWSLWithRunner("kali", failed)
	if err == nil || ok {
		t.Fatalf("a failed check must error (not report absent), got %v / %v", ok, err)
	}
}

func TestAttributeScreenshots(t *testing.T) {
	targets := []string{"https://example.com/", "http://sub.example.com/"}
	files := []string{"https-example-com-abc123.jpeg", "unrelated.png"}
	hosts := attributeScreenshots(targets, files)
	if len(hosts) != 2 {
		t.Fatalf("want 2 host results, got %+v", hosts)
	}
	if !hosts[0].Captured || hosts[0].Screenshot != "https-example-com-abc123.jpeg" {
		t.Fatalf("example.com must attribute the matching file, got %+v", hosts[0])
	}
	if hosts[1].Captured {
		t.Fatalf("sub.example.com must not capture a file for another host, got %+v", hosts[1])
	}
	// Longest match wins: a sub.example.com file contains the
	// parent's normalised name too, but must credit the sub.
	hosts = attributeScreenshots(targets, []string{"https-sub-example-com-x.jpeg"})
	if !hosts[1].Captured || hosts[1].Screenshot != "https-sub-example-com-x.jpeg" {
		t.Fatalf("sub.example.com must win its own file over the parent, got %+v", hosts[1])
	}
	if hosts[0].Captured {
		t.Fatalf("example.com must not steal the subdomain's file, got %+v", hosts[0])
	}
}

func TestBuildGowitnessSummary(t *testing.T) {
	sum := buildGowitnessSummary(
		[]string{"https://example.com/", "http://sub.example.com/"},
		[]string{"https-example-com-abc123.jpeg"}, "screenshots", false, false)
	if sum.Attempted != 2 || sum.Captured != 1 || len(sum.Files) != 1 {
		t.Fatalf("summary counts wrong: %+v", sum)
	}
	if !strings.Contains(sum.Note, "1/2") {
		t.Fatalf("note must carry the capture fraction, got %q", sum.Note)
	}
	// Files present but none attributable: the note must say
	// so instead of claiming 0 captures as a clean result.
	sum = buildGowitnessSummary(
		[]string{"https://example.com/"},
		[]string{"opaque-name-1.jpeg", "opaque-name-2.jpeg"}, "screenshots", false, false)
	if sum.Captured != 0 || !strings.Contains(sum.Note, "none could be attributed") {
		t.Fatalf("unattributed files must be flagged, got %+v", sum)
	}
}

func TestRunGowitnessMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	// next6: ample-disk seam -- this test is about the binary,
	// not the disk guard (own fixture: gowitness_disk_next6_test.go;
	// t.TempDir() tmpfs can be <1GiB free and would named-defer).
	oldDisk := gowitnessDiskPreflight
	gowitnessDiskPreflight = func(string) tools.HuntDiskDecision { return tools.HuntDiskPreflight(43 << 30) }
	defer func() { gowitnessDiskPreflight = oldDisk }()
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{URL: "https://example.com/", Method: "GET"}}}
	st := RunGowitness(s, inv, t.TempDir(), nil)
	if st.Found || st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing binary must skip as not installed, got %+v", st)
	}
}

func TestRunGowitnessNoTargets(t *testing.T) {
	neutraliseToolsEnv(t)
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	// Input first, binary second (Batch 3 most-specific-reason
	// rule): an empty inventory reports "no hosts", not "not
	// installed" — even with the binary neutralised away.
	st := RunGowitness(s, discovery.Inventory{}, t.TempDir(), nil)
	if st.Found || st.Ran || !strings.Contains(st.Note, "no in-scope hosts") {
		t.Fatalf("empty inventory must skip as no hosts, got %+v", st)
	}
}

func TestRunGowitnessLiveLocalhost(t *testing.T) {
	// next6: ample-disk seam -- this test is about the binary,
	// not the disk guard (own fixture: gowitness_disk_next6_test.go;
	// t.TempDir() tmpfs can be <1GiB free and would named-defer).
	oldDisk := gowitnessDiskPreflight
	gowitnessDiskPreflight = func(string) tools.HuntDiskDecision { return tools.HuntDiskPreflight(43 << 30) }
	defer func() { gowitnessDiskPreflight = oldDisk }()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><title>local</title></head><body>hi</body></html>"))
	}))
	defer srv.Close()
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{URL: srv.URL + "/", Method: "GET"}}}
	outDir := t.TempDir()
	st := RunGowitness(s, inv, outDir, nil)
	if !st.Found && strings.Contains(st.Note, "not installed") {
		t.Skip("gowitness not installed on this machine")
	}
	if !st.Ran && strings.Contains(st.Note, "headless Chrome not available") {
		t.Skip("gowitness installed but headless Chrome not available on this machine (NEXT147 named blocker)")
	}
	if !st.Ran {
		t.Fatalf("gowitness live run must run on the laptop, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "discovery", "gowitness.json"))
	if err != nil {
		t.Fatalf("gowitness.json must be written, got %v", err)
	}
	var sum GowitnessSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("gowitness.json must parse: %v", err)
	}
	if sum.Attempted != 1 {
		t.Fatalf("want 1 host attempted, got %+v", sum)
	}
	// At least one screenshot file must exist on disk — that
	// is what the run is for. Per-host attribution is
	// best-effort (the filename scheme is unverified), so the
	// test asserts files, not Captured.
	if len(sum.Files) < 1 {
		t.Fatalf("want >=1 screenshot file in the summary, got %+v", sum)
	}
	entries, err := os.ReadDir(filepath.Join(outDir, "screenshots"))
	if err != nil || len(entries) < 1 {
		t.Fatalf("screenshots dir must hold >=1 file, got %v / %v", entries, err)
	}
}
