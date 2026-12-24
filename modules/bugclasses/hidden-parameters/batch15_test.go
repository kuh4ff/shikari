package hiddenparams

import (
	"testing"

	"shikari/discovery"
)

func TestBatch15HiddenParamShapes(t *testing.T) {
	if got := extractChunkParams(`cache.get("debug"); map.get("admin"); localStorage.get("token");`); len(got) != 0 {
		t.Fatalf("non-param receivers must not fire: %v", got)
	}
	got := extractChunkParams(`searchParams.get("redirect-uri");`)
	if len(got) != 1 || got[0] != "redirect-uri" {
		t.Fatalf("hyphenated param missed: %v", got)
	}
	known := knownParams(discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Path: "/x", URL: "https://x.example/x?Debug=1", JSONFields: []string{"admin"}},
	}})
	if got := findHiddenParams(`searchParams.get("debug"); searchParams.get("admin");`, known); len(got) != 0 {
		t.Fatalf("inventoried params re-reported: %v", got)
	}
}
