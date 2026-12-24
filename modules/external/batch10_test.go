package external

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/events"
	"shikari/discovery"
)

// Batch10: scope-before-cap, jaeles banner rejection, nuclei
// scope targets, event argv redaction, mapcidr total budget.
func TestBatch10ScopeParamURLsFilterBeforeCap(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://evil.example/s?q=1", Params: []string{"q"}},
		{URL: "http://good.example/s?q=1", Params: []string{"q"}},
	}}
	s := &core.Scope{Target: "good.example"}
	urls := scopeParamURLs(inv, s, 1)
	if len(urls) != 1 || !strings.Contains(urls[0], "good.example") {
		t.Fatalf("urls=%v", urls)
	}
}
func TestBatch10NucleiTargetsScoped(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://good.example/admin"},
		{URL: "http://evil.example/admin"},
	}}
	s := &core.Scope{Target: "good.example"}
	for _, u := range NucleiTargetsScoped(inv, s) {
		if strings.Contains(u, "evil.example") {
			t.Fatalf("OOS target %s", u)
		}
	}
}
func TestBatch10EventArgvRedaction(t *testing.T) {
	ev := events.ToolStart([]string{"nuclei", "-H", "Authorization: Bearer SECRET", "-p", "<script src=http://cb/x></script>"})
	joined := strings.Join(ev.Argv, " ")
	if strings.Contains(joined, "SECRET") || strings.Contains(joined, "cb/x") {
		t.Fatalf("argv leaked: %s", joined)
	}
}
