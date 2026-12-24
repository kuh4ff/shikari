package pack

import (
	"testing"

	"shikari/discovery"
)

// Plan/88 SSTI deep runner tests (pure functions).

func TestCollectSSTIDeepPoints(t *testing.T) {
	inv := discovery.Inventory{
		Endpoints: []discovery.Endpoint{
			{
				URL:    "http://127.0.0.1:18080/page?name=x",
				Params: []string{"name"},
			},
			{
				URL: "http://127.0.0.1:18080/render",
				Forms: []discovery.Form{
					{Action: "/render", Method: "POST", Inputs: []string{"tpl"}},
				},
			},
			{
				URL:        "http://127.0.0.1:18080/api/tpl",
				JSONFields: []string{"template"},
			},
		},
	}
	points := CollectSSTIDeepPoints(inv)
	if len(points) != 3 {
		t.Fatalf("expected 3 points, got %d: %+v", len(points), points)
	}
	kinds := map[string]string{}
	for _, p := range points {
		kinds[p.param] = p.kind
	}
	if kinds["name"] != "query" || kinds["tpl"] != "post-form" || kinds["template"] != "post-json" {
		t.Errorf("kinds = %v, want name=query tpl=post-form template=post-json", kinds)
	}
}

func TestSSTIDeepProbes(t *testing.T) {
	probes := sstiDeepProbes()
	if len(probes) != 8 {
		t.Fatalf("expected 8 probes (4 engines x 2), got %d", len(probes))
	}
	engines := map[string]int{}
	for _, p := range probes {
		engines[p.engine]++
		if p.expected != "7006652" && p.expected != "7007886" {
			t.Errorf("unexpected expected %q for %q", p.expected, p.template)
		}
	}
	for _, e := range []string{"jinja2/twig", "el/freemarker", "erb/ejs", "thymeleaf"} {
		if engines[e] != 2 {
			t.Errorf("engine %s: %d probes, want 2", e, engines[e])
		}
	}
}
