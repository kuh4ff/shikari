package discovery

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Store is a queryable in-memory index over a Graph (plan/31).
// Edges are directed (subdomain -> endpoint -> param); the store
// keeps both directions, so "what does X reach" and "who can reach
// X" (attack paths) are both answerable without re-scanning JSON.
// It replaces nothing: graph.json stays the on-disk model, the
// store is the query layer over it (the embedded-graph-DB step in
// v9, minus the database).
type Store struct {
	nodes []GraphNode
	kind  map[string]string
	out   map[string][]string
	in    map[string][]string
}

// NewStore builds the index. Neighbour lists are sorted so query
// output is deterministic.
func NewStore(g Graph) *Store {
	s := &Store{kind: map[string]string{}, out: map[string][]string{}, in: map[string][]string{}}
	s.nodes = append(s.nodes, g.Nodes...)
	for _, n := range g.Nodes {
		s.kind[n.ID] = n.Kind
	}
	for _, e := range g.Edges {
		s.out[e.From] = append(s.out[e.From], e.To)
		s.in[e.To] = append(s.in[e.To], e.From)
	}
	for _, m := range []map[string][]string{s.out, s.in} {
		for k := range m {
			sort.Strings(m[k])
		}
	}
	return s
}

// LoadGraph reads graph.json from dir (written by `shikari discover`).
func LoadGraph(dir string) (Graph, error) {
	data, err := os.ReadFile(filepath.Join(dir, "graph.json"))
	if err != nil {
		return Graph{}, err
	}
	var g Graph
	if err := json.Unmarshal(data, &g); err != nil {
		return Graph{}, fmt.Errorf("parse graph.json: %w", err)
	}
	return g, nil
}

// Find returns nodes whose ID matches q exactly; if none, nodes
// whose ID or label contains q (case-insensitive). Exact matches
// win so an unambiguous ID never drowns in substring hits.
func (s *Store) Find(q string) []GraphNode {
	for _, n := range s.nodes {
		if n.ID == q {
			return []GraphNode{n}
		}
	}
	lq := strings.ToLower(q)
	var out []GraphNode
	for _, n := range s.nodes {
		if strings.Contains(strings.ToLower(n.ID), lq) ||
			strings.Contains(strings.ToLower(n.Label), lq) {
			out = append(out, n)
		}
	}
	return out
}

// Neighbors returns the out- and in-neighbours of a node ID.
func (s *Store) Neighbors(id string) (out, in []string) {
	return append([]string{}, s.out[id]...), append([]string{}, s.in[id]...)
}

// Kind returns a node's kind, or "" when unknown.
func (s *Store) Kind(id string) string { return s.kind[id] }

// NodeCount returns the number of nodes; EdgeCount the number of edges.
func (s *Store) NodeCount() int { return len(s.nodes) }
func (s *Store) EdgeCount() int {
	n := 0
	for _, v := range s.out {
		n += len(v)
	}
	return n
}

// ShortestPath returns the BFS shortest directed path from -> to,
// as node IDs. The second return is false when no directed path
// exists (the graph is directed: subdomains serve endpoints, so
// paths flow one way).
func (s *Store) ShortestPath(from, to string) ([]string, bool) {
	if from == to {
		return []string{from}, true
	}
	type item struct {
		node string
		path []string
	}
	seen := map[string]bool{from: true}
	queue := []item{{from, []string{from}}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nb := range s.out[cur.node] {
			if seen[nb] {
				continue
			}
			np := append(append([]string{}, cur.path...), nb)
			if nb == to {
				return np, true
			}
			seen[nb] = true
			queue = append(queue, item{nb, np})
		}
	}
	return nil, false
}

// PathsTo returns BFS shortest paths from any subdomain node to
// target, shortest first, capped at 5 — the attack paths to a
// node (guest entry -> ... -> target). Empty when the target is
// unreachable from every subdomain.
func (s *Store) PathsTo(target string) [][]string {
	var paths [][]string
	for _, n := range s.nodes {
		if n.Kind != "subdomain" {
			continue
		}
		if p, ok := s.ShortestPath(n.ID, target); ok {
			paths = append(paths, p)
		}
	}
	sort.Slice(paths, func(i, j int) bool { return len(paths[i]) < len(paths[j]) })
	if len(paths) > 5 {
		paths = paths[:5]
	}
	if paths == nil {
		paths = [][]string{}
	}
	return paths
}

// TopCentrality returns the top n nodes by degree (in + out),
// highest first — the nodes an attack path most likely crosses.
func (s *Store) TopCentrality(n int) []NodeScore {
	all := DegreeCentrality(Graph{Nodes: s.nodes, Edges: s.edges()})
	if n <= 0 || n > len(all) {
		n = len(all)
	}
	return all[:n]
}

func (s *Store) edges() []GraphEdge {
	var out []GraphEdge
	for from, tos := range s.out {
		for _, to := range tos {
			out = append(out, GraphEdge{From: from, To: to})
		}
	}
	return out
}
