package discovery

// Profile score (NEXT127, design 2 priority 2): profile khana
// ban gaya tha (NEXT126) par koi use padhta nahi tha --
// hypothesis wajah sirf paramroute class thi, surface order
// profile-blind tha. Ab har profile ka ek deterministic score
// + named wajah banta hai, sirf offline signal se (charan A):
// auth-state, auth-pair, state-verb, per-param class/
// sensitivity/object hint, aur combo bonus jahan do signal
// milkar khatra banta hai (object-id+financial,
// object-id+auth-pair, amount+pay-verb+auth). Reflection /
// server-fetch / error-oracle live signal hai (charan B named
// baki) -- score unka daava kabhi nahi karta; search/url
// wajah me unknown named rehta hai. Secret param score me
// +0, wajah me named: spray surface upar kabhi nahi jayegi.
// Score andaza hai, finding nahi; wajah har number ke saath
// chalti hai taaki rank audit ho sake.

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/core/paramroute"
)

// ProfileKeyForEndpoint wahi pehchan deta hai jo BuildProfiles
// profile row par lagata hai (method/host/path-template), taaki
// hypothesis + surface order inventory row ko uske profile se
// jod sakein. Unknown method GET (NEXT126 sanitize waisa hi).
func ProfileKeyForEndpoint(ep Endpoint) string {
	method := strings.ToUpper(strings.TrimSpace(ep.Method))
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		method = "GET"
	}
	path := ep.Path
	host := ep.Subdomain
	if u, err := url.Parse(ep.URL); err == nil && u.Host != "" {
		host = u.Host
		if path == "" {
			path = u.Path
		}
	}
	if path == "" {
		path = "/"
	}
	return method + " " + host + " " + pathTemplate(path)
}

// ProfileIndex inventory ke distinct profile endpoint-key se
// bandhe hue deta hai (BuildProfiles fold waisa hi).
func ProfileIndex(inv Inventory) map[string]EndpointProfile {
	profiles, _ := BuildProfiles(inv)
	idx := make(map[string]EndpointProfile, len(profiles))
	for _, p := range profiles {
		idx[p.EndpointKey] = p
	}
	return idx
}

var financialVerbs = map[string]bool{"pay": true, "transfer": true, "checkout": true, "refund": true}

// ProfileScore ek profile ka offline hunt-value score + named
// wajah deta hai. Deterministic: same profile, same score,
// same wajah kram. Param yogdaan top-3 tak bandha hai taaki
// param-heavy page gin-ti se budget na khaye (surface order
// ka purana sabak).
func ProfileScore(p EndpointProfile) (int, []string) {
	score := 0
	var reasons []string
	add := func(points int, why string) {
		score += points
		reasons = append(reasons, fmt.Sprintf("%s%+d", why, points))
	}
	if p.Kind == "api" {
		add(15, "kind-api")
	}
	switch p.Protocol {
	case "graphql":
		add(12, "protocol-graphql")
	case "websocket", "grpc":
		add(10, "protocol-"+p.Protocol)
	}
	if p.AuthState == "auth-required" {
		add(25, "auth-required")
	} else {
		add(0, "auth-unknown-offline")
	}
	switch {
	case len(p.AuthRoles) >= 2:
		add(20, "auth-pair-seen")
	case len(p.AuthRoles) == 1:
		add(10, "auth-role-seen")
	}
	// Secret-only endpoint par state-changing hint bhi
	// spray surface nahi banega: token param ka hint
	// paramroute deta hai, score use nahi uthayega.
	nonSecret := 0
	for _, pp := range p.Params {
		if pp.Route.Class != paramroute.ClassSecret {
			nonSecret++
		}
	}
	if len(p.Params) > 0 && nonSecret == 0 {
		add(0, "state-changing-secret-only-ignored")
	} else {
		switch p.StateChanging {
		case "yes":
			add(15, "state-changing")
		case "unknown":
			add(5, "state-changing-unknown")
		}
	}
	if p.StateVerb != "" {
		switch {
		case financialVerbs[p.StateVerb]:
			add(18, "financial-verb-"+p.StateVerb)
		case p.StateVerb == "delete" || p.StateVerb == "approve":
			add(14, "state-verb-"+p.StateVerb)
		default:
			add(8, "state-verb-"+p.StateVerb)
		}
	}
	// Per-param yogdaan, top-3.
	type contrib struct {
		name   string
		points int
		why    string
	}
	var contribs []contrib
	var hasObjectID, hasFinancial, hasAmount, hasSearch, hasURL, hasUpload, hasAuthParam bool
	secret := 0
	for _, pp := range p.Params {
		pts, why := paramProfilePoints(pp)
		if pp.Route.Class == paramroute.ClassSecret {
			secret++
			continue
		}
		contribs = append(contribs, contrib{pp.Name, pts, why})
		switch pp.Route.Class {
		case paramroute.ClassObjectID:
			hasObjectID = true
		case paramroute.ClassAmount:
			hasAmount, hasFinancial = true, true
		case paramroute.ClassSearchText:
			hasSearch = true
		case paramroute.ClassURLLike, paramroute.ClassRedirect:
			hasURL = true
		case paramroute.ClassUpload:
			hasUpload = true
		case paramroute.ClassAuth:
			hasAuthParam = true
		}
		if pp.SensitivityHint == "financial" {
			hasFinancial = true
		}
	}
	sort.Slice(contribs, func(i, j int) bool {
		if contribs[i].points != contribs[j].points {
			return contribs[i].points > contribs[j].points
		}
		return contribs[i].name < contribs[j].name
	})
	for i, c := range contribs {
		if i >= 3 {
			add(0, fmt.Sprintf("param-tail-deferred-%d", len(contribs)-3))
			break
		}
		add(c.points, "param-"+c.name+":"+c.why)
	}
	if secret > 0 {
		add(0, fmt.Sprintf("secret-noted-spray-0-x%d", secret))
	}
	// Combo bonus: do signal milein tabhi gehrai kharch.
	auth := p.AuthState == "auth-required"
	switch {
	case hasObjectID && hasFinancial:
		add(20, "combo:object-id+financial")
	}
	if hasObjectID && auth && len(p.AuthRoles) >= 2 {
		add(20, "combo:object-id+auth-pair")
	}
	if hasAmount && financialVerbs[p.StateVerb] && auth {
		add(20, "combo:amount+pay-verb+auth")
	}
	if hasURL && auth {
		add(10, "combo:url-like+auth")
	}
	if hasUpload && auth {
		add(10, "combo:upload+auth")
	}
	if hasAuthParam && (p.StateVerb == "login" || p.StateVerb == "reset" || p.StateVerb == "verify") {
		add(12, "combo:auth-param+auth-verb")
	}
	// Live signal ka daava nahi: unknown named, +0.
	if hasSearch {
		add(0, "search:reflection-unknown-offline")
	}
	if hasURL {
		add(0, "url:fetch-vs-redirect-unknown-offline")
	}
	if p.PathTemplate == "/" {
		add(-10, "homepage")
	}
	if score < 0 {
		score = 0
	}
	return score, reasons
}

// paramProfilePoints ek param ka offline yogdaan: class base +
// budget + sensitivity/object/location hint. Secret +0 hamesha.
func paramProfilePoints(pp ParamProfile) (int, string) {
	base := map[paramroute.Class]int{
		paramroute.ClassObjectID:   22,
		paramroute.ClassAmount:     18,
		paramroute.ClassURLLike:    16,
		paramroute.ClassUpload:     16,
		paramroute.ClassGraphQL:    16,
		paramroute.ClassRedirect:   14,
		paramroute.ClassSearchText: 14,
		paramroute.ClassFilePath:   14,
		paramroute.ClassAuth:       14,
		paramroute.ClassEmail:      8,
		paramroute.ClassEnum:       6,
		paramroute.ClassAny:        6,
		paramroute.ClassDate:       4,
		paramroute.ClassSecret:     0,
	}
	pts := base[pp.Route.Class]
	why := string(pp.Route.Class)
	if pp.Route.Budget > 1 {
		pts += (pp.Route.Budget - 1) * 2
		why += fmt.Sprintf("/budget%d", pp.Route.Budget)
	}
	switch pp.SensitivityHint {
	case "financial":
		pts += 10
		why += "/financial"
	case "identity":
		pts += 6
		why += "/identity"
	}
	if pp.Route.Class == paramroute.ClassObjectID && pp.ObjectTypeHint != "" {
		pts += 5
		why += "/object-" + pp.ObjectTypeHint
	}
	switch pp.Location {
	case "path":
		pts += 4
		why += "/path"
	case "body-json":
		pts += 3
		why += "/body-json"
	}
	return pts, why
}

// ProfileParamContext ek param ki hypothesis wajah ke liye
// profile ka saar deta hai: score, wajah, aur woh field jo
// claim me named hone chahiye (object/sensitivity/verb/auth).
// Profile na mile to khaali -- wajah bina profile ke waisi hi
// rahegi jaisi NEXT124 me thi, jhootha profile nahi judega.
func ProfileParamContext(p EndpointProfile, param string) (int, []string, string) {
	score, reasons := ProfileScore(p)
	var bits []string
	for _, pp := range p.Params {
		if pp.Name != param {
			continue
		}
		if pp.ObjectTypeHint != "" {
			bits = append(bits, "object-type="+pp.ObjectTypeHint)
		}
		if pp.SensitivityHint != "" && pp.SensitivityHint != "none" {
			bits = append(bits, "sensitivity="+pp.SensitivityHint)
		}
		break
	}
	bits = append(bits, "auth-state="+p.AuthState)
	if len(p.AuthRoles) > 0 {
		bits = append(bits, "auth-roles="+strings.Join(p.AuthRoles, "+"))
	}
	if p.StateVerb != "" {
		bits = append(bits, "state-verb="+p.StateVerb)
	}
	bits = append(bits, "state-changing="+p.StateChanging,
		"confidence="+p.Confidence, "stage="+p.Stage)
	return score, reasons, strings.Join(bits, ", ")
}
