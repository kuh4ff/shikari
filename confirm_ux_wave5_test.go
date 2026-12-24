package main

import (
	"bufio"
	"bytes"
	"strings"
	"testing"
)

// Wave5 UX defect: `shikari ca install` prompt "type INSTALL to
// proceed:" hard-errored on lowercase "install". Confirmation
// input is case-insensitive (verb/yes/y, trimmed) with one
// re-prompt carrying the exact expected input.
func TestWave5ConfirmTypedWord(t *testing.T) {
	cases := []struct {
		verb, in string
		want     bool
	}{
		{"install", "install\n", true},
		{"install", "INSTALL\n", true},
		{"install", "  Install  \n", true},
		{"install", "yes\n", true},
		{"install", "Y\n", true},
		{"remove", "remove\n", true},
		{"remove", "REMOVE\n", true},
		{"install", "no\nno\n", false},
		{"install", "\n\n", false},
		{"install", "bogus\ninstall\n", true}, // one re-prompt
		{"install", "bogus\nbogus\n", false},
	}
	for _, c := range cases {
		var out bytes.Buffer
		got := confirmTypedWord(bufio.NewReader(strings.NewReader(c.in)), &out, c.verb)
		if got != c.want {
			t.Errorf("verb=%s in=%q got %v want %v (out=%q)", c.verb, c.in, got, c.want, out.String())
		}
		if !strings.Contains(out.String(), "type "+strings.ToUpper(c.verb)+" to proceed") {
			t.Errorf("verb=%s prompt missing exact expected input: %q", c.verb, out.String())
		}
	}
	// Re-prompt hint appears exactly once on a bad first answer.
	var out bytes.Buffer
	if !confirmTypedWord(bufio.NewReader(strings.NewReader("bogus\nyes\n")), &out, "install") {
		t.Fatal("re-prompt then yes should confirm")
	}
	if strings.Count(out.String(), "not recognised") != 1 {
		t.Errorf("expected one re-prompt hint, got %q", out.String())
	}
}

func TestWave5BundleScanFalsePositives(t *testing.T) {
	pass := []string{
		"password=<redacted>",
		"password=<REDACTED>",
		"api_key= assignments; see notes",
		"token: [REDACTED]",
	}
	for _, s := range pass {
		if err := scanBundleBytes("logs.pdf", []byte(s)); err != nil {
			t.Errorf("scan should pass %q: %v", s, err)
		}
	}
	fail := []string{
		"password=CANARYSECRET123456",
		"api_key=AbC123xYz987",
		"Authorization: Bearer abcdefghijklmnop1234",
	}
	for _, s := range fail {
		if err := scanBundleBytes("logs.pdf", []byte(s)); err == nil {
			t.Errorf("scan should fail %q", s)
		}
	}
}

func TestWave5RedactBundleTextAssignments(t *testing.T) {
	in := "GET http://example.test/?password=AbC123xYz987&x=1 api_key=Zz9Yy8Xx7"
	out := redactBundleText(in)
	if strings.Contains(out, "AbC123xYz987") || strings.Contains(out, "Zz9Yy8Xx7") {
		t.Errorf("secret-shaped values survived redaction: %q", out)
	}
	if err := scanBundleBytes("logs.pdf", []byte(out)); err != nil {
		t.Errorf("redacted text should pass scan: %v (%q)", err, out)
	}
}
