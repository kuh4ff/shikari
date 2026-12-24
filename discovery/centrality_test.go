package discovery

import "testing"

func TestCentralityAndPaths(t *testing.T) {
	g := Graph{
		Nodes: []GraphNode{
			{ID: "sub:kuashal.tech", Kind: "subdomain", Label: "kuashal.tech"},
			{ID: "ep:GET /api/deals", Kind: "endpoint", Label: "GET /api/deals"},
			{ID: "ep:GET /api/user", Kind: "endpoint", Label: "GET /api/user"},
			{ID: "param:dealId", Kind: "param", Label: "dealId"},
			{ID: "param:q", Kind: "param", Label: "q"},
		},
		Edges: []GraphEdge{
			{From: "sub:kuashal.tech", To: "ep:GET /api/deals", Kind: "serves"},
			{From: "sub:kuashal.tech", To: "ep:GET /api/user", Kind: "serves"},
			{From: "ep:GET /api/deals", To: "param:dealId", Kind: "has_param"},
			{From: "ep:GET /api/user", To: "param:q", Kind: "has_param"},
		},
	}
	scores := DegreeCentrality(g)
	if len(scores) == 0 || scores[0].Degree < 2 {
		t.Fatalf("want a hub node with degree >= 2, got %+v", scores)
	}
	paths := ShortestPaths(g)
	if len(paths) != 1 {
		t.Fatalf("want exactly 1 attack path (to dealId), got %v", paths)
	}
	if len(paths[0]) != 3 {
		t.Fatalf("want 3-node path, got %v", paths[0])
	}
}
