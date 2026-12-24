package hunters

import "testing"

// Lane B: param-class routing replaces keyword spray in the
// feedback queue. Search surface must queue reflective +
// injectable hunters (the old "search" class matched no
// contract); substring lookalikes must queue no specific class.
func TestLaneBParamClassRouting(t *testing.T) {
	cases := map[string]string{
		"a.example.com/fetch?url=https://x": "url-like",
		"a.example.com/orders?orderId=9":    "object-id",
		"a.example.com/search?q=shoes":      "search",
		"a.example.com/list?page=2":         "enum",
		"a.example.com/list?valid=1":        "any-param",
		"a.example.com/list?curl=1":         "any-param",
		"a.example.com/login":               "auth",
		"a.example.com/graphql":             "graphql",
	}
	for key, want := range cases {
		if got := ClassifyParamClass(key); got != want {
			t.Errorf("ClassifyParamClass(%q)=%q want %q", key, got, want)
		}
	}
	classes := ClassifyParamClasses("a.example.com/search?q=shoes")
	found := map[string]bool{}
	for _, c := range classes {
		found[c] = true
	}
	if !found["reflective"] || !found["injectable"] {
		t.Fatalf("search classes=%v want reflective+injectable", classes)
	}
	if got := ClassifyParamClasses("a.example.com/login?password=x"); len(got) != 0 {
		t.Fatalf("secret param classes=%v want none (no spray)", got)
	}

	// Feedback: a search param queues injection hunters whose
	// contract is reflective/injectable, not only any-param.
	queued, distinct, _ := FeedbackQueue("new-param-class",
		[]string{"a.example.com/search?q=shoes"}, map[string]bool{}, 1, 256)
	if distinct != 1 || len(queued) == 0 {
		t.Fatalf("queued=%v distinct=%d", queued, distinct)
	}
	contracts, _ := HunterContracts()
	byID := map[string]HunterContract{}
	for _, c := range contracts {
		byID[c.ID] = c
	}
	reflectiveQueued := false
	for _, id := range queued {
		for _, pc := range byID[id].ParamClasses {
			if pc == "reflective" {
				reflectiveQueued = true
			}
		}
	}
	if !reflectiveQueued {
		t.Fatalf("no reflective hunter queued for search param: %v", queued)
	}
}
