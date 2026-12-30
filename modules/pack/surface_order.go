package pack

// surface_order.go — hunt surface ordering (root-cause lane C,
// 2026-12-18).
//
// The old thinking: every deep runner collected points in raw
// inventory order — every param of every endpoint, duplicates
// included, static rows included, secret params included — and
// spent its fixed probe cap from the top. Inventory order puts
// the homepage first and param mining decorates it with the most
// params, so the 0.126 muse.ai bundle spent its budget on 17
// homepage params (38 of 66 candidates on "/") while the
// authenticated/API surface was never reached. Coverage was then
// claimed from module counts, not from surface tested.
//
// The new thinking: hunt is a hypothesis loop over a typed
// surface. Before any runner spends budget, the surface is
// ordered by value — authenticated/API/object surface first,
// homepage last — params are ordered by param-class budget
// (core/paramroute: object-id/url-like/search first, secret
// query/JSON params never sprayed, form fields kept whole as
// form context), duplicate inventory rows collapse,
// static assets are not injection points, and one path's param
// tail is deferred behind other paths so a single param-heavy
// page cannot monopolise a runner's cap. Every selection is
// recorded (SurfaceSelections) so the hunt ledger can state
// distinct surface cells offered/selected/deferred/skipped-why
// instead of module counts.

import (
	"sort"
	"strings"
	"sync"

	"shikari/core/paramroute"
	"shikari/discovery"
)

// maxPrimaryParamsPerPath caps how many params of one endpoint
// sit in the primary (budget-first) band. The rest are deferred
// to a tail copy of the endpoint: still probed if budget
// remains, never silently dropped, but other paths go first.
const maxPrimaryParamsPerPath = 6

// SurfaceSelection is one runner's surface-selection record:
// distinct counts, never event totals.
type SurfaceSelection struct {
	Runner              string `json:"runner"`
	EndpointsOffered    int    `json:"endpoints_offered"`
	EndpointsSelected   int    `json:"endpoints_selected"`
	StaticSkipped       int    `json:"static_skipped"`
	DuplicateRows       int    `json:"duplicate_rows"`
	ParamsOffered       int    `json:"params_offered"`
	ParamsSelected      int    `json:"params_selected"`
	SecretParamsSkipped int    `json:"secret_params_skipped"`
	ParamsDeferred      int    `json:"params_deferred"`
	// NEXT127: kitne selected endpoint profile score se
	// rank hue + sabse uncha profile score (distinct hisaab).
	ProfileScoredEndpoints int `json:"profile_scored_endpoints"`
	TopProfileScore        int `json:"top_profile_score"`
}

var (
	surfaceMu         sync.Mutex
	surfaceSelections = map[string]SurfaceSelection{}
)

// ResetSurfaceSelections clears the selection registry. cmdHunt
// calls it once at hunt start so the ledger describes this run.
func ResetSurfaceSelections() {
	surfaceMu.Lock()
	defer surfaceMu.Unlock()
	surfaceSelections = map[string]SurfaceSelection{}
}

// SurfaceSelections returns the recorded selections, runner-sorted.
func SurfaceSelections() []SurfaceSelection {
	surfaceMu.Lock()
	defer surfaceMu.Unlock()
	out := make([]SurfaceSelection, 0, len(surfaceSelections))
	for _, s := range surfaceSelections {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Runner < out[j].Runner })
	return out
}

func recordSurfaceSelection(s SurfaceSelection) {
	surfaceMu.Lock()
	defer surfaceMu.Unlock()
	surfaceSelections[s.Runner] = s
}

// huntEndpointScore ranks one endpoint's hunt value. Authenticated
// and API surface is where payable bugs live (IDOR/BOLA/authz);
// the homepage is the least valuable injection surface and goes
// last among routes however many params param-mining hung on it.
// NEXT127: profile score iske upar judta hai
// (huntEndpointScoreProfile) -- object-id+financial+auth-pair
// route param-heavy plain API page se pehle budget khayegi.
// Auth/api dono me ginna jaan-bujh kar hai: payable surface
// par gehrai pehle, wajah profile reasons me named hai.
func huntEndpointScore(ep discovery.Endpoint) int {
	kind := ep.Kind
	if kind == "" {
		kind = discovery.EndpointKind(ep.Path, ep.Protocol)
	}
	score := 40 // route
	if kind == "api" {
		score = 80
	}
	if ep.Auth {
		score += 20
	}
	if len(ep.AuthRoles) > 0 {
		score += 20 // seen by an authenticated crawl: real auth surface
	}
	if len(ep.JSONFields) > 0 {
		score += 10
	}
	if ep.Path == "/" || ep.Path == "" {
		score -= 30 // homepage last among its kind
	}
	n := len(ep.Params)
	if n > 5 {
		n = 5
	}
	score += n * 2
	return score
}

// huntEndpointScoreProfile base score + offline profile score.
// Profile na mile (static named-skip) to base hi -- jhootha
// profile score kabhi nahi judta.
func huntEndpointScoreProfile(ep discovery.Endpoint, prof *discovery.EndpointProfile) (int, int) {
	base := huntEndpointScore(ep)
	if prof == nil {
		return base, 0
	}
	ps, _ := discovery.ProfileScore(*prof)
	return base + ps, ps
}

// orderedHuntParams orders param names by param-class budget
// (object-id/url-like/search-text first) and drops secret-class
// params (token/password/api-key: spraying them is noise and can
// lock the operator's own test account). Returns kept names and
// the secret-skipped count.
func orderedHuntParams(names []string, location, path string) ([]string, int) {
	type scored struct {
		name   string
		budget int
		idx    int
	}
	var kept []scored
	secret := 0
	seen := map[string]bool{}
	for i, name := range names {
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		r := paramroute.Classify(paramroute.Input{Name: name, Location: location, Path: path})
		if r.Class == paramroute.ClassSecret {
			secret++
			continue
		}
		kept = append(kept, scored{name, r.Budget, i})
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].budget != kept[j].budget {
			return kept[i].budget > kept[j].budget
		}
		return kept[i].idx < kept[j].idx
	})
	out := make([]string, 0, len(kept))
	for _, k := range kept {
		out = append(out, k.name)
	}
	return out, secret
}

// huntSurfaceEndpoints returns the inventory's endpoints in hunt
// order for one runner and records the selection. The returned
// rows are copies: Params/JSONFields/form Inputs are param-class
// ordered with secret params removed, and an endpoint with more
// than maxPrimaryParamsPerPath params appears twice — primary
// band in score position, deferred tail at the end.
func huntSurfaceEndpoints(inv discovery.Inventory, runner string) []discovery.Endpoint {
	return huntSurfaceEndpointsMode(inv, runner, true)
}

// huntSurfaceEndpointsMode is huntSurfaceEndpoints with the
// param-tail deferral switchable: cookie/header point collectors
// iterate endpoints (not params) and must not see an endpoint
// twice.
func huntSurfaceEndpointsMode(inv discovery.Inventory, runner string, deferTail bool) []discovery.Endpoint {
	sel := SurfaceSelection{Runner: runner, EndpointsOffered: len(inv.Endpoints)}
	profiles := discovery.ProfileIndex(inv)
	type row struct {
		ep    discovery.Endpoint
		score int
		idx   int
	}
	var rows []row
	seen := map[string]bool{}
	for i, ep := range inv.Endpoints {
		kind := ep.Kind
		if kind == "" {
			kind = discovery.EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "static" {
			sel.StaticSkipped++
			continue
		}
		key := strings.ToUpper(ep.Method) + "|" + ep.URL
		if seen[key] {
			sel.DuplicateRows++
			continue
		}
		seen[key] = true
		var prof *discovery.EndpointProfile
		if pr, ok := profiles[discovery.ProfileKeyForEndpoint(ep)]; ok {
			prof = &pr
			sel.ProfileScoredEndpoints++
		}
		total, ps := huntEndpointScoreProfile(ep, prof)
		if ps > sel.TopProfileScore {
			sel.TopProfileScore = ps
		}
		rows = append(rows, row{ep, total, i})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].score != rows[j].score {
			return rows[i].score > rows[j].score
		}
		return rows[i].idx < rows[j].idx
	})
	var primary, deferred []discovery.Endpoint
	for _, r := range rows {
		ep := r.ep
		sel.ParamsOffered += len(ep.Params) + len(ep.JSONFields)
		for _, f := range ep.Forms {
			sel.ParamsOffered += len(f.Inputs)
		}
		var secret int
		ep.Params, secret = orderedHuntParams(ep.Params, "query", ep.Path)
		sel.SecretParamsSkipped += secret
		ep.JSONFields, secret = orderedHuntParams(ep.JSONFields, "body", ep.Path)
		sel.SecretParamsSkipped += secret
		forms := make([]discovery.Form, 0, len(ep.Forms))
		for _, f := range ep.Forms {
			// Form inputs are ordered but never dropped: the
			// full field list is the form context login-bypass
			// and stored-XSS runners submit, and a password
			// field is itself injection surface under the
			// payload approve gate. Secret-class QUERY/JSON
			// params (token/api-key) are the spray/noise class
			// paramroute excludes.
			f.Inputs = orderedFormInputs(f.Inputs, ep.Path)
			forms = append(forms, f)
		}
		ep.Forms = forms
		sel.EndpointsSelected++
		if deferTail && len(ep.Params) > maxPrimaryParamsPerPath {
			tail := ep
			tail.Params = ep.Params[maxPrimaryParamsPerPath:]
			tail.JSONFields = nil
			tail.Forms = nil
			sel.ParamsDeferred += len(tail.Params)
			ep.Params = ep.Params[:maxPrimaryParamsPerPath]
			deferred = append(deferred, tail)
		}
		sel.ParamsSelected += len(ep.Params) + len(ep.JSONFields)
		for _, f := range ep.Forms {
			sel.ParamsSelected += len(f.Inputs)
		}
		primary = append(primary, ep)
	}
	sel.ParamsSelected += sel.ParamsDeferred
	recordSurfaceSelection(sel)
	return append(primary, deferred...)
}

// orderedFormInputs orders form field names by param-class
// budget with secret-class fields last, keeping every field.
func orderedFormInputs(names []string, path string) []string {
	type scored struct {
		name   string
		budget int
		idx    int
	}
	var kept []scored
	seen := map[string]bool{}
	for i, name := range names {
		key := strings.ToLower(name)
		if seen[key] {
			continue
		}
		seen[key] = true
		r := paramroute.Classify(paramroute.Input{Name: name, Location: "form", Path: path})
		budget := r.Budget
		if r.Class == paramroute.ClassSecret {
			budget = -1
		}
		kept = append(kept, scored{name, budget, i})
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].budget != kept[j].budget {
			return kept[i].budget > kept[j].budget
		}
		return kept[i].idx < kept[j].idx
	})
	out := make([]string, 0, len(kept))
	for _, k := range kept {
		out = append(out, k.name)
	}
	return out
}
