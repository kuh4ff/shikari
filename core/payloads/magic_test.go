package payloads

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// TestGenerateGateDenied is the load-bearing approval test: without
// approved==true NOTHING is generated. The only caller that may
// pass true is the hunt path behind BOTH --payloads and
// --approve payloads.
func TestGenerateGateDenied(t *testing.T) {
	for _, class := range []string{"sqli", "xss-reflected", "cmdi-ident", "ssrf-safe"} {
		got, err := Generate(class, false)
		if err == nil {
			t.Fatalf("Generate(%s,false): want error, got %d payloads", class, len(got))
		}
		if len(got) != 0 {
			t.Fatalf("Generate(%s,false): want 0 payloads, got %d", class, len(got))
		}
		if _, err := Sample(class, false, 3); err == nil {
			t.Fatalf("Sample(%s,false): want error", class)
		}
	}
	if _, err := GenerateAll(false); err == nil {
		t.Fatal("GenerateAll(false): want error")
	}
}

func TestGenerateUnknownClass(t *testing.T) {
	if _, err := Generate("not-a-class", true); err == nil {
		t.Fatal("Generate(unknown,true): want error")
	}
}

// TestEveryClassYields100Plus enforces the plan/59 contract: every
// magic class yields 100+ payloads. Counts only are logged — never
// payload contents.
func TestEveryClassYields100Plus(t *testing.T) {
	all, err := GenerateAll(true)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 32 {
		t.Fatalf("want 32 magic classes, got %d", len(all))
	}
	total := 0
	for _, info := range MagicClasses() {
		got := all[info.ID]
		if len(got) < 100 {
			t.Errorf("class %s: want 100+ payloads, got %d", info.ID, len(got))
		}
		total += len(got)
		t.Logf("class %-22s %4d payloads  mode=%s detection=%s", info.ID, len(got), info.Mode, info.Detection)
	}
	t.Logf("total magic payloads: %d across %d classes", total, len(all))
}

// TestEveryPayloadPassesSafety: every generated payload must pass
// BOTH denylists, be non-empty, within MaxLineLen, unique within
// its class, and carry the magic seed + a detection label.
func TestEveryPayloadPassesSafety(t *testing.T) {
	all, err := GenerateAll(true)
	if err != nil {
		t.Fatal(err)
	}
	for class, got := range all {
		seen := map[string]bool{}
		for _, p := range got {
			if p.Text == "" {
				t.Errorf("class %s: empty payload", class)
			}
			if len(p.Text) > MaxLineLen {
				t.Errorf("class %s: payload over MaxLineLen: %q", class, p.Text[:40])
			}
			if seen[p.Text] {
				t.Errorf("class %s: duplicate payload %q", class, p.Text)
			}
			seen[p.Text] = true
			if !lineAllowed(p.Text) {
				t.Errorf("class %s: payload fails plan/24 denylist: %q", class, p.Text)
			}
			if !magicSafe(p.Text) {
				t.Errorf("class %s: payload fails magic denylist: %q", class, p.Text)
			}
			if p.Seed != "magic" || p.Detection == "" || p.Class != class {
				t.Errorf("class %s: bad metadata: %+v", class, p)
			}
			if strings.Contains(p.Text, "\x00") || strings.Contains(p.Text, "%00") {
				t.Errorf("class %s: null-byte form: %q", class, p.Text)
			}
		}
	}
}

// TestCmdInjectionIdentHasNoCommandNames: the plan/24 ban is
// enforced structurally — the cmdi-ident set must contain no
// command name after any separator, in any encoding.
func TestCmdInjectionIdentHasNoCommandNames(t *testing.T) {
	got, err := Generate("cmdi-ident", true)
	if err != nil {
		t.Fatal(err)
	}
	cmdRe := regexp.MustCompile(`(?i)(id|whoami|ls|cat|pwd|uname|ping|sleep|nc|bash|sh|curl|wget)\b`)
	for _, p := range got {
		// Decode URL forms before checking, so an encoded command
		// name cannot hide.
		plain := decodeAll(p.Text)
		if cmdRe.MatchString(plain) {
			t.Errorf("cmdi-ident payload names a command: %q", p.Text)
		}
		if strings.Contains(plain, "$(") || strings.Contains(plain, "`") {
			t.Errorf("cmdi-ident payload uses substitution: %q", p.Text)
		}
	}
}

// TestSSRFSafeHostsOnly: every ssrf-safe payload may name only
// example.com / example.org and must name no internal host.
func TestSSRFSafeHostsOnly(t *testing.T) {
	got, err := Generate("ssrf-safe", true)
	if err != nil {
		t.Fatal(err)
	}
	internal := []string{"localhost", "127.", "10.", "192.168.", "172.16.", "169.254.", "metadata.google", "::1"}
	for _, p := range got {
		plain := strings.ToLower(decodeAll(p.Text))
		for _, bad := range internal {
			if strings.Contains(plain, bad) {
				t.Errorf("ssrf-safe payload names internal host %q: %q", bad, p.Text)
			}
		}
		if !strings.Contains(plain, "example.com") && !strings.Contains(plain, "example.org") {
			t.Errorf("ssrf-safe payload names no public test host: %q", p.Text)
		}
	}
}

// decodeAll undoes the encodings the generators apply (URL up to
// triple, plus \uXXXX unicode escapes) so a safety check reads the
// decoded form, not the encoded one.
var unicodeEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

func decodeAll(s string) string {
	for i := 0; i < 3; i++ {
		if u, err := url.QueryUnescape(s); err == nil {
			s = u
		}
	}
	return unicodeEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		var r rune
		fmt.Sscanf(m[2:], "%04x", &r)
		return string(r)
	})
}

// TestTraversalAndXXESafety: traversal / file-inclusion name only
// the marker file (no system file); XXE has no SYSTEM entity.
func TestTraversalAndXXESafety(t *testing.T) {
	for _, class := range []string{"traversal", "file-inclusion"} {
		got, err := Generate(class, true)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range got {
			plain := strings.ToLower(decodeAll(p.Text))
			if !strings.Contains(plain, "shikari-marker") {
				t.Errorf("class %s: payload names no marker file: %q", class, p.Text)
			}
			for _, bad := range []string{"/etc/", "passwd", "win.ini", "windows", "php://", "file://"} {
				if strings.Contains(plain, bad) {
					t.Errorf("class %s: payload names forbidden target %q: %q", class, bad, p.Text)
				}
			}
		}
	}
	got, err := Generate("xxe", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range got {
		if strings.Contains(strings.ToUpper(p.Text), "SYSTEM") {
			t.Errorf("xxe payload uses SYSTEM entity: %q", p.Text)
		}
	}
}

// TestUploadHasNoExecutableExtension: upload shapes use safe
// extensions only.
func TestUploadHasNoExecutableExtension(t *testing.T) {
	got, err := Generate("upload", true)
	if err != nil {
		t.Fatal(err)
	}
	badExt := regexp.MustCompile(`(?i)\.(php|jsp|jspx|asp|aspx|exe|sh|bat|cmd|py|pl|cgi|war|jar)\b`)
	for _, p := range got {
		if badExt.MatchString(p.Text) {
			t.Errorf("upload payload uses executable extension: %q", p.Text)
		}
	}
}

// TestEncodingsPresent: every class must show at least two
// distinct encoding labels across its set (the mutation engine
// is doing work, not returning one static list), and every class
// in the plan table must list encodings it actually uses.
func TestEncodingsPresent(t *testing.T) {
	all, err := GenerateAll(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range MagicClasses() {
		seen := map[string]bool{}
		for _, p := range all[info.ID] {
			for _, e := range p.Encodings {
				seen[e] = true
			}
		}
		if len(seen) < 2 {
			t.Errorf("class %s: want 2+ distinct encodings, got %v", info.ID, seen)
		}
		if len(info.Encodings) == 0 {
			t.Errorf("class %s: plan table lists no encodings", info.ID)
		}
	}
}

// TestSampleDeterministic: the prober's sample is stable across calls.
func TestSampleDeterministic(t *testing.T) {
	a, err := Sample("sqli", true, 3)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sample("sqli", true, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 3 || len(b) != 3 {
		t.Fatalf("want 3+3 sampled, got %d+%d", len(a), len(b))
	}
	for i := range a {
		if a[i].Text != b[i].Text {
			t.Fatalf("sample not deterministic at %d", i)
		}
	}
}

// TestCleanTwinZeroCandidates: on a clean route (static page that
// echoes nothing, like twin's /static/clean.js control) every
// generated payload yields 0 candidates. A positive control proves
// the detector is not vacuous: a body containing a payload counts it.
func TestCleanTwinZeroCandidates(t *testing.T) {
	// Clean twin route: static content, no reflection, no marker.
	clean := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><head><title>clean</title></head><body>clean page</body></html>")
	}))
	defer clean.Close()

	all, err := GenerateAll(true)
	if err != nil {
		t.Fatal(err)
	}
	for class, got := range all {
		// First 20 payloads per class are actually sent to the
		// clean route; the rest are checked against the same
		// clean body offline (same assertion, no network).
		sample := got
		if len(sample) > 20 {
			sample = sample[:20]
		}
		for _, p := range sample {
			resp, err := http.Get(clean.URL + "/?q=" + url.QueryEscape(p.Text))
			if err != nil {
				t.Fatalf("class %s: clean-route GET failed: %v", class, err)
			}
			buf := make([]byte, 4096)
			n, _ := resp.Body.Read(buf)
			resp.Body.Close()
			body := string(buf[:n])
			if ContainsMarker(body) {
				t.Errorf("class %s: clean route reflected the marker", class)
			}
			if ReflectionCount([]MagicPayload{p}, body) != 0 {
				t.Errorf("class %s: clean route counted a candidate", class)
			}
		}
		// Offline check over the full set against the clean body.
		cleanBody := "<html><head><title>clean</title></head><body>clean page</body></html>"
		if n := ReflectionCount(got, cleanBody); n != 0 {
			t.Errorf("class %s: %d candidates on clean body, want 0", class, n)
		}
	}
	// Positive control: a reflecting body must count.
	got, _ := Generate("xss-reflected", true)
	reflecting := "<html><body>" + got[0].Text + "</body></html>"
	if ReflectionCount(got, reflecting) == 0 {
		t.Fatal("positive control failed: reflecting body counted 0")
	}
	if !ContainsMarker(reflecting) {
		t.Fatal("positive control failed: marker not found in reflecting body")
	}
}

// TestMagicClassesTableMatchesGenerators: the plan table and the
// generator registry agree, so the plan cannot drift from code.
func TestMagicClassesTableMatchesGenerators(t *testing.T) {
	infos := MagicClasses()
	if len(infos) != len(magicGenerators) {
		t.Fatalf("table has %d classes, registry has %d generators", len(infos), len(magicGenerators))
	}
	for _, info := range infos {
		if _, ok := magicGenerators[info.ID]; !ok {
			t.Fatalf("table class %s has no generator", info.ID)
		}
		if _, err := Generate(info.ID, true); err != nil {
			t.Fatalf("Generate(%s,true): %v", info.ID, err)
		}
	}
}

// TestSampleStratified (plan/85): Sample spreads across the full
// generated list instead of returning the first n, so the deep
// variants (mutations/encodings/bypasses, emitted later) are reached.
func TestSampleStratified(t *testing.T) {
	all, err := Generate("sqli", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) < 100 {
		t.Fatalf("Generate(sqli): want 100+ payloads, got %d", len(all))
	}
	got, err := Sample("sqli", true, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("Sample(sqli,5): want 5, got %d", len(got))
	}
	// Every sampled payload must exist in the full list; the deepest
	// one must come from the last third (deep variants reached).
	idx := map[string]int{}
	for i, mp := range all {
		idx[mp.Text] = i
	}
	deepest := -1
	for _, mp := range got {
		i, ok := idx[mp.Text]
		if !ok {
			t.Fatalf("sampled payload %q not in generated list", mp.Text)
		}
		if i > deepest {
			deepest = i
		}
	}
	if deepest < 2*len(all)/3 {
		t.Fatalf("Sample(sqli,5): deepest sampled index %d, want >= %d (last third)", deepest, 2*len(all)/3)
	}
}
