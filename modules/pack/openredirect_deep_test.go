package pack

import (
	"testing"

	"shikari/discovery"
)

// Plan/88 open-redirect deep runner tests (pure functions).

func TestCollectOpenRedirectDeepPoints(t *testing.T) {
	inv := discovery.Inventory{
		Endpoints: []discovery.Endpoint{
			{
				URL:    "http://127.0.0.1:18080/page?q=1&next=/home",
				Params: []string{"q", "next"},
			},
			{
				URL: "http://127.0.0.1:18080/login",
				Forms: []discovery.Form{
					{Action: "/login", Method: "POST", Inputs: []string{"redirect", "username"}},
				},
			},
			{
				URL:        "http://127.0.0.1:18080/api/share",
				JSONFields: []string{"return", "title"},
			},
		},
	}
	points := CollectOpenRedirectDeepPoints(inv)
	if len(points) != 6 {
		t.Fatalf("expected 6 points, got %d: %+v", len(points), points)
	}
	// Redirect-named params come first, in hunt-surface order
	// within the group. NEXT127 profile score: login form
	// (redirect + auth param + login verb combo, score 63)
	// api/share (46) aur page (40) se upar hai -- login ke
	// baad wala open-redirect sabse keemti hai, purana
	// profile-blind order use aakhir me rakhta tha.
	// Rest bhi wahi surface order: username, title, q.
	if points[0].param != "redirect" || points[1].param != "return" || points[2].param != "next" {
		t.Errorf("redirect-named points not first: got %q %q %q, want redirect return next",
			points[0].param, points[1].param, points[2].param)
	}
	if points[3].param != "username" || points[4].param != "title" || points[5].param != "q" {
		t.Errorf("non-redirect points not in surface order: got %q %q %q, want username title q",
			points[3].param, points[4].param, points[5].param)
	}
	kinds := map[string]string{}
	for _, p := range points {
		kinds[p.param] = p.kind
	}
	if kinds["next"] != "query" {
		t.Errorf("next kind = %q, want query", kinds["next"])
	}
	if kinds["redirect"] != "post-form" {
		t.Errorf("redirect kind = %q, want post-form", kinds["redirect"])
	}
	if kinds["return"] != "post-json" {
		t.Errorf("return kind = %q, want post-json", kinds["return"])
	}
}

func TestOpenRedirectURLValue(t *testing.T) {
	cases := []struct{ in, want string }{
		{"next=//example.com/shikari7x7", "//example.com/shikari7x7"},
		{"url=https://example.com/shikari7x7", "https://example.com/shikari7x7"},
		{"https://example.com/shikari7x7", "https://example.com/shikari7x7"},
		{"//example.com/shikari7x7", "//example.com/shikari7x7"},
		{"next=//example.com/a=b", "//example.com/a=b"},
	}
	for _, tc := range cases {
		if got := openRedirectURLValue(tc.in); got != tc.want {
			t.Errorf("openRedirectURLValue(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
