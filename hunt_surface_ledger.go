package main

// hunt_surface_ledger.go — surface-cell coverage ledger
// (root-cause lane C, 2026-12-18).
//
// Coverage used to be claimed from module counts ("374 tools",
// scorecard rows) while the surface actually tested was a
// homepage and its params. This ledger records the denominator
// honestly: distinct surface cells (endpoint kind x auth state),
// distinct endpoints per param class, what each deep runner
// selected/deferred/skipped-why (pack.SurfaceSelections), and
// candidates grouped by root cause (module|host|path) next to
// the raw candidate count, so 17 params of one page with one
// root cause can never again read as 17 bugs.
//
// Written to surface-coverage.json in the run dir at hunt end.
// Lane A (report) interface: render this file's cells and
// root-cause groups; every number here is a distinct count with
// its dedup stated in the field name or the note.

import (
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/paramroute"
	"shikari/discovery"
	"shikari/modules/pack"
)

// surfaceCell is one kind x auth-state cell of the surface matrix.
type surfaceCell struct {
	Kind       string `json:"kind"`       // api | route | static
	AuthState  string `json:"auth_state"` // auth-required | auth-roles-seen | guest
	Endpoints  int    `json:"endpoints_distinct"`
	WithParams int    `json:"endpoints_with_params"`
	Params     int    `json:"params_distinct"`
}

type surfaceLedger struct {
	Generated           string                  `json:"generated"`
	Target              string                  `json:"target"`
	Note                string                  `json:"note"`
	Cells               []surfaceCell           `json:"cells"`
	ParamClassEndpoints map[string]int          `json:"param_class_endpoints_distinct"`
	Selections          []pack.SurfaceSelection `json:"runner_selections"`
	Candidates          int                     `json:"candidates_distinct_rows"`
	RootCauseGroups     int                     `json:"candidate_root_cause_groups_distinct"`
	RootCauseTop        []string                `json:"root_cause_groups_top,omitempty"`
}

// rootCauseKey collapses candidates that share module, host and
// path (param variants of one root cause on one page).
func rootCauseKey(cd core.Candidate) string {
	host, path := "", cd.URL
	if u, err := url.Parse(cd.URL); err == nil && u.Host != "" {
		host, path = u.Host, u.Path
	}
	return cd.Module + "|" + host + "|" + path
}

func buildSurfaceLedger(target string, inv discovery.Inventory, cands []core.Candidate) surfaceLedger {
	led := surfaceLedger{
		Generated: time.Now().Format(time.RFC3339),
		Target:    target,
		Note: "distinct counts only: endpoints deduped by method+URL, params by endpoint+name, " +
			"candidates grouped by root cause module|host|path (param variants collapse); " +
			"runner selections state offered/selected/deferred/skipped-why per deep runner",
		ParamClassEndpoints: map[string]int{},
		Selections:          pack.SurfaceSelections(),
		Candidates:          len(cands),
	}
	type cellKey struct{ kind, auth string }
	cells := map[cellKey]*surfaceCell{}
	seenEP := map[string]bool{}
	seenParam := map[string]bool{}
	classEP := map[string]map[string]bool{}
	for _, ep := range inv.Endpoints {
		epKey := strings.ToUpper(ep.Method) + "|" + ep.URL
		if seenEP[epKey] {
			continue
		}
		seenEP[epKey] = true
		kind := ep.Kind
		if kind == "" {
			kind = discovery.EndpointKind(ep.Path, ep.Protocol)
		}
		auth := "guest"
		if len(ep.AuthRoles) > 0 {
			auth = "auth-roles-seen"
		} else if ep.Auth {
			auth = "auth-required"
		}
		ck := cellKey{kind, auth}
		cell, ok := cells[ck]
		if !ok {
			cell = &surfaceCell{Kind: kind, AuthState: auth}
			cells[ck] = cell
		}
		cell.Endpoints++
		names := append(append([]string{}, ep.Params...), ep.JSONFields...)
		for _, f := range ep.Forms {
			names = append(names, f.Inputs...)
		}
		if len(names) > 0 {
			cell.WithParams++
		}
		for _, name := range names {
			pk := epKey + "|" + strings.ToLower(name)
			if seenParam[pk] {
				continue
			}
			seenParam[pk] = true
			cell.Params++
			class := string(paramroute.Classify(paramroute.Input{Name: name, Path: ep.Path}).Class)
			if classEP[class] == nil {
				classEP[class] = map[string]bool{}
			}
			classEP[class][epKey] = true
		}
	}
	for class, eps := range classEP {
		led.ParamClassEndpoints[class] = len(eps)
	}
	// Candidate root-cause groups, attributed to cells by path kind.
	groups := map[string]int{}
	for _, cd := range cands {
		groups[rootCauseKey(cd)]++
	}
	led.RootCauseGroups = len(groups)
	type gc struct {
		key string
		n   int
	}
	var top []gc
	for k, n := range groups {
		if n > 1 {
			top = append(top, gc{k, n})
		}
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].n != top[j].n {
			return top[i].n > top[j].n
		}
		return top[i].key < top[j].key
	})
	for i, g := range top {
		if i >= 10 {
			break
		}
		led.RootCauseTop = append(led.RootCauseTop, fmt.Sprintf("%s x%d", g.key, g.n))
	}
	keys := make([]cellKey, 0, len(cells))
	for k := range cells {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].kind != keys[j].kind {
			return keys[i].kind < keys[j].kind
		}
		return keys[i].auth < keys[j].auth
	})
	for _, k := range keys {
		led.Cells = append(led.Cells, *cells[k])
	}
	if led.Cells == nil {
		led.Cells = []surfaceCell{}
	}
	if led.Selections == nil {
		led.Selections = []pack.SurfaceSelection{}
	}
	return led
}

// writeSurfaceLedgerBestEffort persists surface-coverage.json
// and prints the one honest coverage line. Best-effort: a ledger
// failure never fails a hunt that already persisted candidates.
func writeSurfaceLedgerBestEffort(runDir, target string, inv discovery.Inventory, cands []core.Candidate) {
	led := buildSurfaceLedger(target, inv, cands)
	if err := writeJSON(filepath.Join(runDir, "surface-coverage.json"), led); err != nil {
		fmt.Println("surface ledger unavailable:", core.Redact(err.Error()))
		return
	}
	apiAuth, routeGuest := 0, 0
	for _, c := range led.Cells {
		if c.Kind == "api" && c.AuthState != "guest" {
			apiAuth += c.Endpoints
		}
		if c.Kind == "route" && c.AuthState == "guest" {
			routeGuest += c.Endpoints
		}
	}
	fmt.Printf("surface coverage: %d distinct candidate row(s) in %d root-cause group(s); "+
		"api+auth endpoints %d, guest route endpoints %d; %d runner selection record(s) -> surface-coverage.json\n",
		led.Candidates, led.RootCauseGroups, apiAuth, routeGuest, len(led.Selections))
}
