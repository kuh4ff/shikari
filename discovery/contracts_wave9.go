package discovery

// Wave9 Phase 2: contract-driven ingest. Any catalog tool's raw
// output (windows lane or WSL lane — same contract, same parser)
// is parsed into typed records and routed into the shared asset
// store with scope-at-ingest and funnel counts. Manual-only tools
// route nothing and say so; out-of-scope records are counted
// drops, never silent vanishes and never hunt surface.

import (
	"net/url"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/tools"
)

// CandidateAsset is a candidate record in the asset store: a
// tool-reported signal that still needs validate. Candidate is
// never a finding.
type CandidateAsset struct {
	Class   string   `json:"class"`
	Value   string   `json:"value"`
	Host    string   `json:"host,omitempty"`
	Sources []string `json:"sources,omitempty"`
	InScope bool     `json:"in_scope"`
}

// IngestToolOutput parses raw output for tool name under its
// Phase 2 contract and routes records into st. Returns the funnel
// (in -> parsed -> deduped -> in-scope -> routed; orphaned =
// parsed but not routed and not scope-dropped).
func IngestToolOutput(st *AssetStore, s *core.Scope, toolName, raw string) (Funnel, error) {
	c, ok, err := tools.ContractByName(toolName)
	if err != nil {
		return Funnel{}, err
	}
	var f Funnel
	lines := 0
	for _, l := range strings.Split(raw, "\n") {
		if strings.TrimSpace(l) != "" {
			lines++
		}
	}
	f.In = lines
	if !ok || !c.FeedsHunt {
		// Manual-only / unknown: parsed 0 routed 0, label carries
		// the justification. Counted, never green.
		f.Orphaned = lines
		if st != nil {
			if st.Funnels == nil {
				st.Funnels = map[string]Funnel{}
			}
			st.AddFunnel(toolName, f)
		}
		return f, nil
	}
	recs := tools.ParseToolOutput(c, raw)
	f.Parsed = len(recs)
	f.Deduped = len(recs) // parser dedups by kind+value
	for _, r := range recs {
		host := strings.ToLower(r.Host)
		inScope := host == "" || (s != nil && s.HostAllowed(host))
		if !inScope {
			continue // counted scope drop: parsed - in-scope
		}
		f.InScope++
		routed := false
		switch r.Kind {
		case tools.KindHost:
			st.AddHost(HostAsset{Name: r.Value, Sources: []string{c.Name}, InScope: true})
			routed = true
		case tools.KindService:
			port, _ := strconv.Atoi(r.Fields["port"])
			if port > 0 && host != "" {
				st.AddService(ServiceAsset{Host: host, Port: port,
					Sources: []string{c.Name}, InScope: true})
				routed = true
			}
		case tools.KindEndpoint, tools.KindParam:
			val := r.Value
			if strings.HasPrefix(val, "/") && s != nil && s.Target != "" {
				// Relative endpoint (ffuf/gobuster/getJS live
				// shapes): join the scope target host; scheme
				// http for IP/localhost lab, https otherwise.
				scheme := "https"
				if s.Target == "localhost" || ipLike(s.Target) {
					scheme = "http"
				}
				val = scheme + "://" + s.Target + val
			}
			if ep, ok := endpointFromURL(val, c.Name); ok {
				st.AddEndpoint(ep)
				routed = true
			}
		case tools.KindTech:
			tech := r.Fields["tech"]
			if host != "" && tech != "" {
				st.AddHost(HostAsset{Name: host, Tech: splitTech(tech),
					Sources: []string{c.Name}, InScope: true})
				routed = true
			}
		case tools.KindCandidate, tools.KindSecret:
			st.AddCandidate(CandidateAsset{
				Class: firstStr(r.Fields["class"], c.Category),
				Value: r.Value, Host: host,
				Sources: []string{c.Name}, InScope: true,
			})
			routed = true
		case tools.KindWordlist, tools.KindContext:
			// Routed to content-discovery input / context store:
			// recorded as candidate-class context so the funnel
			// shows it fed a named next stage.
			st.AddCandidate(CandidateAsset{
				Class: strings.ToLower(r.Kind),
				Value: r.Value, Host: host,
				Sources: []string{c.Name}, InScope: true,
			})
			routed = true
		}
		if routed {
			f.Routed++
		}
	}
	f.Orphaned = f.InScope - f.Routed
	if f.Orphaned < 0 {
		f.Orphaned = 0
	}
	if st.Funnels == nil {
		st.Funnels = map[string]Funnel{}
	}
	st.AddFunnel(c.Name, f)
	return f, nil
}

func ipLike(h string) bool {
	parts := strings.Split(h, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}

func endpointFromURL(rawurl, source string) (Endpoint, bool) {
	u, err := url.Parse(rawurl)
	if err != nil || u.Hostname() == "" {
		return Endpoint{}, false
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	var params []string
	for k := range u.Query() {
		params = append(params, k)
	}
	return Endpoint{
		URL: rawurl, Method: "GET", Path: path,
		Subdomain: strings.ToLower(u.Hostname()),
		Params:    params, Source: source, Sources: []string{source},
	}, true
}

func splitTech(tech string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(tech, func(r rune) bool {
		return r == ',' || r == ';'
	}) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 && tech != "" {
		out = []string{tech}
	}
	return out
}

func firstStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// AddCandidate merges a candidate asset by class+value+host.
func (st *AssetStore) AddCandidate(c CandidateAsset) {
	for i := range st.Candidates {
		e := &st.Candidates[i]
		if e.Class == c.Class && e.Value == c.Value && e.Host == c.Host {
			e.InScope = e.InScope || c.InScope
			e.Sources = mergeStrs(e.Sources, c.Sources...)
			return
		}
	}
	c.Sources = mergeStrs(nil, c.Sources...)
	st.Candidates = append(st.Candidates, c)
}
