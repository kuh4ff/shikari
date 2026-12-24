package pack

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/discovery"
)

// Batch13 P156 H24 Continuity. The old main.go diff keyed only
// method+path (a new subdomain serving the same path was invisible,
// a param change was invisible), counted static-asset churn,
// diffed across targets when an out dir was reused, printed
// "all vanished" when the current discover simply failed/emptied,
// silently overwrote inventory-prev.json with a corrupt previous
// inventory, and emitted no persisted candidate list despite the
// brains step "each new endpoint is a regression candidate" - only
// a stdout count. DiffContinuity is the pure, tested core; main.go
// persists it to continuity.json for the next hunt.

type ContinuityDiff struct {
	New     []string `json:"new_endpoints"`
	Gone    []string `json:"vanished_endpoints"`
	Skipped string   `json:"skipped,omitempty"`
}

func continuityKey(ep discovery.Endpoint) (string, bool) {
	kind := ep.Kind
	if kind == "" {
		kind = discovery.EndpointKind(ep.Path, ep.Protocol)
	}
	if kind == "static" {
		return "", false
	}
	host := strings.ToLower(ep.Subdomain)
	if u, err := url.Parse(ep.URL); err == nil && u.Host != "" {
		host = strings.ToLower(u.Host)
	}
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	if method == "" {
		method = "GET"
	}
	params := append([]string(nil), ep.Params...)
	sort.Strings(params)
	return host + " " + method + " " + ep.Path + " ?" + strings.Join(params, ","), true
}

func DiffContinuity(prev, cur discovery.Inventory) ContinuityDiff {
	if len(prev.Endpoints) == 0 {
		return ContinuityDiff{Skipped: "config-missing: no previous inventory - first run has nothing to diff against"}
	}
	if prev.Target != "" && cur.Target != "" && !strings.EqualFold(prev.Target, cur.Target) {
		return ContinuityDiff{Skipped: fmt.Sprintf("target-mismatch: previous inventory is %s, current is %s - refusing cross-target diff", prev.Target, cur.Target)}
	}
	if len(cur.Endpoints) == 0 {
		return ContinuityDiff{Skipped: "current-empty: discover produced no endpoints - treating as a failed/empty run, not mass vanish"}
	}
	prevSet := map[string]bool{}
	for _, e := range prev.Endpoints {
		if k, ok := continuityKey(e); ok {
			prevSet[k] = true
		}
	}
	curSet := map[string]bool{}
	for _, e := range cur.Endpoints {
		if k, ok := continuityKey(e); ok {
			curSet[k] = true
		}
	}
	d := ContinuityDiff{New: []string{}, Gone: []string{}}
	for k := range curSet {
		if !prevSet[k] {
			d.New = append(d.New, k)
		}
	}
	for k := range prevSet {
		if !curSet[k] {
			d.Gone = append(d.Gone, k)
		}
	}
	sort.Strings(d.New)
	sort.Strings(d.Gone)
	return d
}

// ContinuityLine is the one-line operator summary. Vanished is
// caveated: a tool failure, scope change, or rate limit looks
// identical to a removed endpoint.
func ContinuityLine(d ContinuityDiff) string {
	if d.Skipped != "" {
		return "H24 continuity skipped: " + d.Skipped
	}
	line := fmt.Sprintf("H24 continuity: %d new endpoint(s), %d vanished vs previous run (vanished may be tool/scope/rate-limit, not removal; full list in continuity.json)", len(d.New), len(d.Gone))
	if len(d.New) > 0 {
		show := d.New
		if len(show) > 5 {
			show = show[:5]
		}
		line += "; new: " + strings.Join(show, "; ")
		if len(d.New) > 5 {
			line += fmt.Sprintf(" (+%d more)", len(d.New)-5)
		}
	}
	return line
}
