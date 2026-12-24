package pack

import (
	"testing"

	"shikari/discovery"
)

// Plan/88 SSI deep runner tests (pure functions).

func TestCollectSSIDeepPoints(t *testing.T) {
	inv := discovery.Inventory{
		Endpoints: []discovery.Endpoint{
			{
				URL:    "http://127.0.0.1:18080/search?q=x",
				Params: []string{"q"},
			},
			{
				URL: "http://127.0.0.1:18080/login",
				Forms: []discovery.Form{
					{Action: "/login", Method: "POST", Inputs: []string{"user"}},
				},
			},
			{
				URL:        "http://127.0.0.1:18080/api/users",
				JSONFields: []string{"filter"},
			},
		},
	}
	points := CollectSSIDeepPoints(inv)
	if len(points) != 3 {
		t.Fatalf("expected 3 points, got %d: %+v", len(points), points)
	}
	kinds := map[string]string{}
	for _, p := range points {
		kinds[p.param] = p.kind
	}
	if kinds["q"] != "query" || kinds["user"] != "post-form" || kinds["filter"] != "post-json" {
		t.Errorf("kinds = %v, want q=query user=post-form filter=post-json", kinds)
	}
}
