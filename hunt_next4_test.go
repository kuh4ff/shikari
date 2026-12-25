package main

import (
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
)

// Hunt-next4: fabricated https://host base_url scope base
// (scheme+port asal) se override; asal endpoint URL nahi badalta.
func TestHuntNext4SupplyBaseOrigin(t *testing.T) {
	scope := &core.Scope{
		Target:  "127.0.0.1",
		InScope: []string{"127.0.0.1"},
		Bases:   []string{"http://127.0.0.1:12787"},
	}
	job := multiflow.Job{
		FlowID: "whatweb.f1-passive-flow", Tool: "whatweb",
		Target: "127.0.0.1",
		Attrs: map[string]string{
			"host": "127.0.0.1", "base_url": "https://127.0.0.1",
			"url": "https://127.0.0.1",
		},
	}
	got := multiflowBridgeSupplyInputs(t.TempDir(), scope, job, false)
	if got.Attrs["base_url"] != "http://127.0.0.1:12787" {
		t.Fatalf("base_url=%q, want http://127.0.0.1:12787", got.Attrs["base_url"])
	}
	if got.Attrs["url"] != "http://127.0.0.1:12787/" {
		t.Fatalf("url=%q", got.Attrs["url"])
	}
	if got.Attrs["ports"] != "12787" || got.Attrs["scheme"] != "http" {
		t.Fatalf("ports/scheme=%q/%q", got.Attrs["ports"], got.Attrs["scheme"])
	}
	// Asal endpoint URL (path ke saath) kabhi rewrite nahi.
	job2 := multiflow.Job{
		FlowID: "katana.f1-crawl", Tool: "katana", Target: "127.0.0.1",
		Attrs: map[string]string{
			"host": "127.0.0.1", "base_url": "https://127.0.0.1",
			"url": "http://127.0.0.1:12787/api/search?q=1",
		},
	}
	got2 := multiflowBridgeSupplyInputs(t.TempDir(), scope, job2, false)
	if got2.Attrs["url"] != "http://127.0.0.1:12787/api/search?q=1" {
		t.Fatalf("endpoint url badla: %q", got2.Attrs["url"])
	}
	if got2.Attrs["base_url"] != "http://127.0.0.1:12787" {
		t.Fatalf("base_url2=%q", got2.Attrs["base_url"])
	}
	// Stdin urls fallback supplied base_url use karta hai.
	if s := multiflowStdinPayload("urls", got); s != "http://127.0.0.1:12787/\n" {
		t.Fatalf("stdin urls=%q", s)
	}
}
