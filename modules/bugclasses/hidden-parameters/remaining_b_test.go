package hiddenparams

import "testing"

func TestRemainingBURLSearchParamsShapes(t *testing.T) {
	got := extractChunkParams(`var x = new URLSearchParams(location.search).get("debug"); var q = new URLSearchParams(location.search); q.get("next"); cache.get("admin");`)
	seen := map[string]bool{}
	for _, p := range got {
		seen[p] = true
	}
	if !seen["debug"] || !seen["next"] || seen["admin"] {
		t.Fatalf("want debug+next, no admin, got %v", got)
	}
}
