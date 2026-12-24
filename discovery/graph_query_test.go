package discovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func fixtureGraph() Graph {
	return Graph{
		Nodes: []GraphNode{
			{ID: "sub:example.com", Kind: "subdomain", Label: "example.com"},
			{ID: "sub:api.example.com", Kind: "subdomain", Label: "api.example.com"},
			{ID: "ep:GET /deals", Kind: "endpoint", Label: "GET /deals"},
			{ID: "ep:GET /deals/123", Kind: "endpoint", Label: "GET /deals/123"},
			{ID: "ep:GET /login", Kind: "endpoint", Label: "GET /login"},
			{ID: "param:dealId", Kind: "param", Label: "dealId"},
			{ID: "param:q", Kind: "param", Label: "q"},
		},
		Edges: []GraphEdge{
			{From: "sub:example.com", To: "ep:GET /deals", Kind: "serves"},
			{From: "sub:example.com", To: "ep:GET /login", Kind: "serves"},
			{From: "sub:api.example.com", To: "ep:GET /deals/123", Kind: "serves"},
			{From: "ep:GET /deals", To: "param:dealId", Kind: "has_param"},
			{From: "ep:GET /deals", To: "param:q", Kind: "has_param"},
			{From: "ep:GET /deals/123", To: "param:dealId", Kind: "has_param"},
		},
	}
}

func TestStoreFind(t *testing.T) {
	s := NewStore(fixtureGraph())
	// Exact ID wins over substring matches.
	if got := s.Find("ep:GET /deals"); len(got) != 1 || got[0].ID != "ep:GET /deals" {
		t.Fatalf("exact Find = %v", got)
	}
	// Substring, case-insensitive, on label and ID.
	if got := s.Find("DEALS"); len(got) != 2 {
		t.Fatalf("substring Find('DEALS') = %d nodes, want 2", len(got))
	}
	if got := s.Find("dealId"); len(got) != 1 || got[0].Kind != "param" {
		t.Fatalf("Find('dealId') = %v", got)
	}
	if got := s.Find("no-such-node"); len(got) != 0 {
		t.Fatalf("Find('no-such-node') = %v", got)
	}
}

func TestStoreNeighbors(t *testing.T) {
	s := NewStore(fixtureGraph())
	out, in := s.Neighbors("ep:GET /deals")
	if len(out) != 2 || len(in) != 1 {
		t.Fatalf("neighbors of /deals: out=%v in=%v", out, in)
	}
	if in[0] != "sub:example.com" {
		t.Fatalf("in-neighbour = %v, want sub:example.com", in)
	}
}

func TestStoreShortestPath(t *testing.T) {
	s := NewStore(fixtureGraph())
	p, ok := s.ShortestPath("sub:example.com", "param:dealId")
	if !ok || len(p) != 3 || p[0] != "sub:example.com" || p[2] != "param:dealId" {
		t.Fatalf("ShortestPath = %v, %v", p, ok)
	}
	// Directed: no path backwards from a param to a subdomain.
	if _, ok := s.ShortestPath("param:dealId", "sub:example.com"); ok {
		t.Fatal("directed path must not exist param -> subdomain")
	}
	// Same node: trivial path.
	if p, ok := s.ShortestPath("ep:GET /login", "ep:GET /login"); !ok || len(p) != 1 {
		t.Fatalf("self path = %v, %v", p, ok)
	}
}

func TestStorePathsTo(t *testing.T) {
	s := NewStore(fixtureGraph())
	paths := s.PathsTo("param:dealId")
	if len(paths) != 2 {
		t.Fatalf("PathsTo(dealId) = %d paths, want 2: %v", len(paths), paths)
	}
	for _, p := range paths {
		if p[len(p)-1] != "param:dealId" {
			t.Fatalf("path does not end at target: %v", p)
		}
		if len(p) != 3 {
			t.Fatalf("want length-3 attack paths, got %v", p)
		}
	}
	if got := s.PathsTo("param:q"); len(got) != 1 {
		t.Fatalf("PathsTo(q) = %v, want 1", got)
	}
}

func TestStoreTopCentrality(t *testing.T) {
	s := NewStore(fixtureGraph())
	top := s.TopCentrality(2)
	if len(top) != 2 {
		t.Fatalf("TopCentrality(2) = %d", len(top))
	}
	// /deals has degree 3 (1 in + 2 out) — the most connected node.
	if top[0].Node != "ep:GET /deals" || top[0].Degree != 3 {
		t.Fatalf("top[0] = %+v, want ep:GET /deals degree 3", top[0])
	}
	if n := s.NodeCount(); n != 7 {
		t.Fatalf("NodeCount = %d, want 7", n)
	}
	if n := s.EdgeCount(); n != 6 {
		t.Fatalf("EdgeCount = %d, want 6", n)
	}
}

func TestLoadGraph(t *testing.T) {
	dir := t.TempDir()
	g := fixtureGraph()
	data, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "graph.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadGraph(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Nodes) != 7 || len(loaded.Edges) != 6 {
		t.Fatalf("loaded graph = %d nodes %d edges", len(loaded.Nodes), len(loaded.Edges))
	}
	if _, err := LoadGraph(t.TempDir()); err == nil {
		t.Fatal("want error when graph.json is missing")
	}
}
