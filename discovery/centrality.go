package discovery

import (
	"regexp"
	"sort"
)

// NodeScore is one node's degree centrality.
type NodeScore struct {
	Node   string `json:"node"`
	Kind   string `json:"kind"`
	Degree int    `json:"degree"`
}

var idParamNameRe = regexp.MustCompile(`(?i)^(id|userid|user_id|journeyid|orderid|dealid|accountid)$`)

// DegreeCentrality ranks nodes by degree (in + out), highest first.
func DegreeCentrality(g Graph) []NodeScore {
	deg := map[string]int{}
	kind := map[string]string{}
	for _, n := range g.Nodes {
		kind[n.ID] = n.Kind
	}
	for _, e := range g.Edges {
		deg[e.From]++
		deg[e.To]++
	}
	var out []NodeScore
	for id, d := range deg {
		out = append(out, NodeScore{Node: id, Kind: kind[id], Degree: d})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Degree > out[j].Degree })
	if out == nil {
		out = []NodeScore{}
	}
	return out
}

// ShortestPaths returns BFS shortest paths (as node-ID lists) from any
// subdomain node to id-param nodes, shortest first, capped at 5.
// These are the top attack paths: guest → … → object id.
func ShortestPaths(g Graph) [][]string {
	adj := map[string][]string{}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	var starts, targets []string
	for _, n := range g.Nodes {
		switch n.Kind {
		case "subdomain":
			starts = append(starts, n.ID)
		case "param":
			label := n.Label
			if idParamNameRe.MatchString(label) {
				targets = append(targets, n.ID)
			}
		}
	}
	isTarget := map[string]bool{}
	for _, t := range targets {
		isTarget[t] = true
	}
	var paths [][]string
	for _, s := range starts {
		// BFS with path tracking.
		type item struct {
			node string
			path []string
		}
		seen := map[string]bool{s: true}
		queue := []item{{s, []string{s}}}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if isTarget[cur.node] && len(cur.path) > 1 {
				paths = append(paths, cur.path)
				continue
			}
			for _, nb := range adj[cur.node] {
				if seen[nb] {
					continue
				}
				seen[nb] = true
				np := append(append([]string{}, cur.path...), nb)
				queue = append(queue, item{nb, np})
			}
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
