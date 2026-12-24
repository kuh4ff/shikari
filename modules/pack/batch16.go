package pack

import (
	"net/url"
	"strings"

	"shikari/discovery"
)

// Batch16 pack helpers (P194 H04, P195 H11, P196 H27, P197 H28,
// P199 H42). H27/H28 were substring presence checks inside the
// inventory loop: /mcp-guide and /a2a-guide fired, every duplicate
// row minted an Info, out-of-scope rows were noted, and inventory
// query values were stored in candidate URLs. H42 only diffed one
// direction with no normalisation and no cap. H04 only looked at
// the base response, so a Next app under a subpath (or behind an
// auth wall) was starved even when the inventory was full of
// _next rows.

// wasmSurface: a .wasm asset path (extension, not substring -
// /files/x.wasm.bak and /blog/wasm-guide are not modules).
func wasmSurface(ep discovery.Endpoint) bool {
	return strings.HasSuffix(strings.ToLower(ep.Path), ".wasm")
}

// a2aClass classifies agent-trust surfaces by segment: A2A
// discovery documents (/.well-known/agent-card.json, agent.json),
// /a2a segment, /mcp segment. /a2a-guide and /mcpx do not fire.
func a2aClass(ep discovery.Endpoint) string {
	p := strings.ToLower(ep.Path)
	if strings.Contains(p, "/.well-known/agent-card.json") || strings.Contains(p, "/.well-known/agent.json") {
		return "a2a-discovery"
	}
	seg := pathSegmentsPack(ep.Path)
	if seg["a2a"] {
		return "a2a"
	}
	if seg["mcp"] {
		return "mcp"
	}
	return ""
}

// nextInventorySurface counts Next.js inventory rows (_next/static,
// _next/data segments) - strong evidence independent of the base
// response.
func nextInventorySurface(inv discovery.Inventory) (rows int, sample string) {
	for _, ep := range inv.Endpoints {
		p := strings.ToLower(ep.Path)
		if strings.Contains(p, "/_next/static/") || strings.Contains(p, "/_next/data/") ||
			strings.HasPrefix(p, "/_next/static/") || strings.HasPrefix(p, "/_next/data/") {
			rows++
			if sample == "" {
				sample = ep.Path
			}
		}
	}
	return rows, sample
}

// wsClass classifies a realtime endpoint: websocket protocol,
// ws/wss URL scheme (protocol field empty on some imports), or
// SSE shape (/events, /stream segment with event-stream source).
// "" = not realtime.
func wsClass(ep discovery.Endpoint) string {
	if strings.EqualFold(ep.Protocol, "websocket") {
		return "websocket"
	}
	if u, err := url.Parse(ep.URL); err == nil {
		if u.Scheme == "ws" || u.Scheme == "wss" {
			return "websocket"
		}
	}
	if strings.EqualFold(ep.Protocol, "sse") || strings.Contains(strings.ToLower(ep.Source), "event-stream") {
		return "sse"
	}
	return ""
}

// normalizeSpecPath normalises a spec/inventory path for drift
// comparison: leading slash, no trailing slash (except root), no
// query/fragment, template segments ({id}, :id, [id]) collapsed.
func normalizeSpecPath(p string) string {
	p = strings.TrimSpace(p)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if (strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}")) ||
			strings.HasPrefix(s, ":") ||
			(strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")) {
			segs[i] = "{param}"
		}
	}
	p = strings.Join(segs, "/")
	if len(p) > 1 {
		p = strings.TrimSuffix(p, "/")
	}
	return p
}

// parseSpecLine extracts a path from one spec.yaml line: plain
// path, YAML list item (- /path), or mapping value (path: /x).
// Returns "" for comments/keys with no path.
func parseSpecLine(line string) string {
	p := strings.TrimSpace(line)
	if p == "" || strings.HasPrefix(p, "#") {
		return ""
	}
	p = strings.TrimPrefix(p, "- ")
	p = strings.TrimSpace(p)
	if i := strings.Index(p, ": "); i >= 0 && !strings.HasPrefix(p, "/") {
		p = strings.TrimSpace(p[i+2:])
	}
	p = strings.Trim(p, `"'`)
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	return normalizeSpecPath(p)
}
