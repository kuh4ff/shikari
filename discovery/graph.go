package discovery

// Graph is the Wave 1 asset graph, derived ONLY from inventory.json.
// Nodes: subdomains, endpoints, object-id parameters.
// Edges: subdomain → endpoint, endpoint → parameter.
// Graph DB arrives in Wave 4; this JSON graph is the same model.
type Graph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

// GraphNode is one graph node.
type GraphNode struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"` // subdomain | endpoint | param
	Label string `json:"label"`
}

// GraphEdge is one directed edge.
type GraphEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	Kind string `json:"kind"` // serves | has_param
}

// BuildGraph derives the graph from an inventory.
func BuildGraph(inv Inventory) Graph {
	g := Graph{}
	seenNode := map[string]bool{}
	addNode := func(id, kind, label string) {
		if seenNode[id] {
			return
		}
		seenNode[id] = true
		g.Nodes = append(g.Nodes, GraphNode{ID: id, Kind: kind, Label: label})
	}
	for _, ep := range inv.Endpoints {
		subID := "sub:" + ep.Subdomain
		addNode(subID, "subdomain", ep.Subdomain)
		epID := "ep:" + ep.Method + " " + ep.Path
		addNode(epID, "endpoint", ep.Method+" "+ep.Path)
		g.Edges = append(g.Edges, GraphEdge{From: subID, To: epID, Kind: "serves"})
		for _, p := range ep.Params {
			paramID := "param:" + p
			addNode(paramID, "param", p)
			g.Edges = append(g.Edges, GraphEdge{From: epID, To: paramID, Kind: "has_param"})
		}
	}
	if g.Nodes == nil {
		g.Nodes = []GraphNode{}
	}
	if g.Edges == nil {
		g.Edges = []GraphEdge{}
	}
	return g
}
