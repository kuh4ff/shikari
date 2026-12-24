package discovery

import (
	"testing"

	"shikari/core"
)

func TestRemainingAGraveyardFaviCDN(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	r := ParseGraveyardSummary("favirecon", []byte(`{"results":[{"base":"https://www.example.com","favicon_hash":"123","tech":"nginx"},{"base":"https://evil.example.net","favicon_hash":"9","tech":"x"}]}`), s)
	if r.Funnel.Routed != 1 || len(r.Keys) != 2 {
		t.Fatalf("favirecon graveyard=%+v", r)
	}
	r = ParseGraveyardSummary("cdncheck", []byte(`{"hosts":[{"host":"www.example.com","cdn":"cloudflare","waf":"cf"}]}`), s)
	if r.Funnel.Routed != 1 || len(r.Keys) != 2 {
		t.Fatalf("cdncheck graveyard=%+v", r)
	}
}

func TestRemainingAPageFetchAPI(t *testing.T) {
	urls := parsePageFetchAPIURLs([]byte("GET https://www.example.com/api/x 200 application/json\nGET https://www.example.com/a.js 200 text/javascript\n"))
	if len(urls) != 2 {
		t.Fatalf("api urls=%v", urls)
	}
}
