package main

import (
	"os"
	"path/filepath"
	"testing"

	"shikari/core"
)

// NEXT126: whatweb fingerprinted WordPress/Joomla in discover
// (discovery/whatweb.json) but tech:wordpress/tech:joomla never
// minted in hunt -- the summary shape had no signal producer,
// so CMS multiflow flows stayed signal-absent with the surface
// live. Clean base (wordpress:false, no CMS tech) mints 0.
func TestNext126WhatWebTechSignals(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	summary := `{"tool":"whatweb","ran":true,"results":[` +
		`{"base":"http://localhost:8080","tech":["Script"],"wordpress":false},` +
		`{"base":"http://localhost:18081","tech":["WordPress[6.4.2]","JQuery[3.7.1]"],"wordpress":true},` +
		`{"base":"http://localhost:18082","tech":["Joomla","MetaGenerator[Joomla!]"],"wordpress":false},` +
		`{"base":"http://evil.example.test","tech":["WordPress[6.0]"],"wordpress":true}]}`
	if err := os.WriteFile(filepath.Join(dir, "discovery", "whatweb.json"), []byte(summary), 0o644); err != nil {
		t.Fatal(err)
	}
	scope := &core.Scope{Target: "localhost", InScope: []string{"localhost"}}
	kinds := map[string]int{}
	for _, sig := range multiflowWhatWebSignals(dir, scope) {
		kinds[sig.Kind]++
		if sig.Target == "evil.example.test" {
			t.Fatalf("out-of-scope whatweb base minted %+v", sig)
		}
	}
	if kinds["tech:wordpress"] != 1 || kinds["tech:joomla"] != 1 {
		t.Fatalf("kinds %v want tech:wordpress=1 tech:joomla=1", kinds)
	}
	// Absent file mints nothing, never an error-shaped signal.
	if got := multiflowWhatWebSignals(t.TempDir(), scope); len(got) != 0 {
		t.Fatalf("absent whatweb.json minted %v", got)
	}
}
