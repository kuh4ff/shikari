package targets

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		in       string
		host     string
		port     int
		wantFail bool
	}{
		{"kuashal.tech", "kuashal.tech", 0, false},
		{"https://kuashal.tech/", "kuashal.tech", 0, false},
		{"http://www.kuashal.tech/path?q=1", "www.kuashal.tech", 0, false},
		{"KUASHAL.TECH", "kuashal.tech", 0, false},
		{"kuashal.tech.", "kuashal.tech", 0, false},
		{"kuashal.tech:443", "kuashal.tech", 0, false},
		{"kuashal.tech:8443", "kuashal.tech", 8443, false},
		{"127.0.0.1:12777", "127.0.0.1", 12777, false},
		{"localhost", "localhost", 0, false},
		{"localhost:3000", "localhost", 3000, false},
		{"", "", 0, true},
		{"not_a_host!!", "", 0, true},
		{"foo bar", "", 0, true},
		{"ftp://kuashal.tech", "", 0, true},
		{"user@kuashal.tech", "", 0, true},
		{"kuashal.tech:99999", "", 0, true},
		{"kuashal.tech:", "", 0, true},
		{"kuashal.tech:abc", "", 0, true},
		{"[::1]:8080", "", 0, true},
		{"-bad.tech", "", 0, true},
		{"bad..tech", "", 0, true},
		{"singlelabel", "", 0, true},
		{"256.1.1.1", "", 0, true},
	}
	for _, c := range cases {
		host, port, err := Normalize(c.in)
		if c.wantFail {
			if err == nil {
				t.Errorf("Normalize(%q): expected error, got host=%q port=%d", c.in, host, port)
			}
			continue
		}
		if err != nil {
			t.Errorf("Normalize(%q): unexpected error: %v", c.in, err)
			continue
		}
		if host != c.host || port != c.port {
			t.Errorf("Normalize(%q): got %q:%d, want %q:%d", c.in, host, port, c.host, c.port)
		}
	}
}

func TestParseText(t *testing.T) {
	data := `# my targets
kuashal.tech
https://www.kuashal.tech/  # main site

127.0.0.1:12777
kuashal.tech
not_a_host!!
ftp://example.com
`
	r := ParseText([]byte(data))
	if len(r.Entries) != 3 {
		t.Fatalf("want 3 entries, got %d: %+v", len(r.Entries), r.Entries)
	}
	if r.Entries[0].Host != "kuashal.tech" || r.Entries[0].Port != 0 {
		t.Errorf("entry 0: %+v", r.Entries[0])
	}
	if r.Entries[1].Host != "www.kuashal.tech" {
		t.Errorf("entry 1: %+v", r.Entries[1])
	}
	if r.Entries[2].Host != "127.0.0.1" || r.Entries[2].Port != 12777 {
		t.Errorf("entry 2: %+v", r.Entries[2])
	}
	if r.Duplicates != 1 {
		t.Errorf("want 1 duplicate, got %d", r.Duplicates)
	}
	if len(r.Errors) != 2 {
		t.Fatalf("want 2 errors, got %d: %+v", len(r.Errors), r.Errors)
	}
	if r.Errors[0].Line != 7 {
		t.Errorf("first error line: got %d, want 7", r.Errors[0].Line)
	}
}

func TestParseJSON(t *testing.T) {
	// Array of strings.
	r, err := ParseJSON([]byte(`["kuashal.tech", "https://www.kuashal.tech/", "127.0.0.1:12777"]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Entries) != 3 || len(r.Errors) != 0 {
		t.Fatalf("strings: entries=%d errors=%+v", len(r.Entries), r.Errors)
	}
	// Array of objects, one bad module, one missing target.
	r, err = ParseJSON([]byte(`[
		{"target": "kuashal.tech", "modules": ["a01", "a05"], "notes": "main", "out_of_scope": ["payments.kuashal.tech"]},
		{"target": "example.com", "modules": ["nope"]},
		{"notes": "no target here"},
		"bad_host!!"
	]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Entries) != 1 {
		t.Fatalf("objects: want 1 entry, got %d: %+v", len(r.Entries), r.Entries)
	}
	e := r.Entries[0]
	if e.Host != "kuashal.tech" || len(e.Modules) != 2 || e.Notes != "main" ||
		len(e.OutOfScope) != 1 || e.OutOfScope[0] != "payments.kuashal.tech" {
		t.Errorf("object entry: %+v", e)
	}
	if len(r.Errors) != 3 {
		t.Fatalf("objects: want 3 errors, got %d: %+v", len(r.Errors), r.Errors)
	}
	// {"targets": [...]} wrapper.
	r, err = ParseJSON([]byte(`{"targets": ["kuashal.tech"]}`))
	if err != nil || len(r.Entries) != 1 {
		t.Fatalf("wrapper: err=%v entries=%d", err, len(r.Entries))
	}
	// Malformed JSON fails the whole file.
	if _, err := ParseJSON([]byte(`{not json`)); err == nil {
		t.Error("malformed JSON: expected error")
	}
	if _, err := ParseJSON([]byte(`{"targets": "nope"}`)); err == nil {
		t.Error("non-array targets: expected error")
	}
}

func TestParseMarkdown(t *testing.T) {
	data := `# Targets

These are my sites:

- kuashal.tech — main site
* https://www.kuashal.tech/
1. 127.0.0.1:12777
2) example.com

kuashal.tech

` + "```" + `
kuashal.tech
not_a_host!!
` + "```" + `

- bad_host!!
Some prose with https://kuashal.tech inside is not a target line.
`
	r := ParseMarkdown([]byte(data))
	if len(r.Entries) != 4 {
		t.Fatalf("want 4 entries, got %d: %+v", len(r.Entries), r.Entries)
	}
	if r.Entries[0].Notes != "main site" {
		t.Errorf("entry 0 notes: %q", r.Entries[0].Notes)
	}
	if r.Entries[2].Host != "127.0.0.1" || r.Entries[2].Port != 12777 {
		t.Errorf("entry 2: %+v", r.Entries[2])
	}
	if r.Duplicates != 1 { // bare kuashal.tech repeats the list item
		t.Errorf("want 1 duplicate, got %d", r.Duplicates)
	}
	if len(r.Errors) != 1 {
		t.Fatalf("want 1 error (bad list item), got %d: %+v", len(r.Errors), r.Errors)
	}
	if !strings.Contains(r.Errors[0].Message, "bad_host") {
		t.Errorf("error message: %q", r.Errors[0].Message)
	}
}

func TestSlugAndTwin(t *testing.T) {
	e := Entry{Host: "kuashal.tech"}
	if e.Slug() != "kuashal.tech" || e.IsTwin() {
		t.Errorf("plain: slug=%q twin=%v", e.Slug(), e.IsTwin())
	}
	e = Entry{Host: "127.0.0.1", Port: 12777}
	if e.Slug() != "127.0.0.1-12777" || !e.IsTwin() || e.TwinPort() != 12777 {
		t.Errorf("twin: slug=%q twin=%v port=%d", e.Slug(), e.IsTwin(), e.TwinPort())
	}
	e = Entry{Host: "localhost"}
	if !e.IsTwin() || e.TwinPort() != 12777 {
		t.Errorf("localhost: twin=%v port=%d", e.IsTwin(), e.TwinPort())
	}
	if bad := ValidateModules([]string{"a01", "nope"}); bad != "nope" {
		t.Errorf("ValidateModules: got %q, want nope", bad)
	}
	if bad := ValidateModules(DefaultModules); bad != "" {
		t.Errorf("ValidateModules(defaults): got %q", bad)
	}
}

func TestParseBytesUnknownExt(t *testing.T) {
	if _, err := ParseBytes("targets.csv", []byte("a,b")); err == nil {
		t.Error("unknown extension: expected error")
	}
	if _, err := ParseFile("/nonexistent/targets.txt"); err == nil {
		t.Error("missing file: expected error")
	}
}
