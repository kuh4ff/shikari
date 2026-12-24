package pack

import (
	"testing"

	"shikari/discovery"
)

// Plan/88 CRLF deep runner tests (pure functions).

func TestCollectCRLFDeepPoints(t *testing.T) {
	inv := discovery.Inventory{
		Endpoints: []discovery.Endpoint{
			{
				URL:    "http://127.0.0.1:18080/page?q=x",
				Params: []string{"q"},
			},
			{
				URL: "http://127.0.0.1:18080/form",
				Forms: []discovery.Form{
					{Action: "/form", Method: "POST", Inputs: []string{"name"}},
				},
			},
			{
				URL:        "http://127.0.0.1:18080/api/data",
				JSONFields: []string{"filter"},
			},
		},
	}
	points := CollectCRLFDeepPoints(inv)
	if len(points) != 3 {
		t.Fatalf("expected 3 points, got %d: %+v", len(points), points)
	}
	kinds := map[string]string{}
	for _, p := range points {
		kinds[p.param] = p.kind
	}
	if kinds["q"] != "query" || kinds["name"] != "post-form" || kinds["filter"] != "post-json" {
		t.Errorf("kinds = %v, want q=query name=post-form filter=post-json", kinds)
	}
}
