package main

// Scan signal producers (multiflow batch-1 lane B): payload
// facts for the ffuf/arjun/nuclei/dalfox variant table
// (core/multiflow/scan.go), derived only from data the hunt
// already holds -- inventory endpoints (params, JSON fields,
// forms, auth flags/roles, sources), asset-store hosts (tech
// fingerprint) and candidates (xss / nuclei classes), and the
// OAST readiness verdict. Nothing is asserted from absence:
// no param, no endpoint.param:any; no stored form, no
// endpoint.stored-surface; no candidate, no candidate:*.
//
// Kinds produced: endpoint.param:any, endpoint.selected,
// surface.api, endpoint.stored-surface, candidate:xss,
// candidate:template-match, plus enriched host.live (tech /
// extensions / vhost / oast / session attrs the scan variants
// Match on) and enriched endpoint.reflecting (only when a
// session or WAF fact is known, so the plain reflecting signal
// from multiflowSignals is not duplicated without new payload).
//
// Integration note for the wiring lane (this file does not
// touch multiflow_wire.go): enriched host.live carries a
// different fingerprint from multiflowSignals' host.live, so
// seeding both producers as-is would also re-trigger pilot
// nmap/naabu jobs under a second fingerprint. The wire lane
// should merge scan attrs into the one host.live signal per
// host (or accept the extra observed records by name).
//
// Caps are named constants, not silent truncation: selection
// is ranked (params/JSON/forms/api/auth evidence first) and
// deterministic, so the same inventory selects the same set
// at every checkpoint and dedup holds across checkpoints.

import (
	"net/url"
	"sort"
	"strings"

	"shikari/core/multiflow"
	"shikari/discovery"
)

// multiflowScanProducerMissing names scan-variant inputs this
// layer cannot produce from hunt facts. The variants stay in
// the table with Match attrs nothing stamps yet, so they
// account as never-triggered with a named reason instead of
// running on invented input. Wordlist/template/output paths
// are execution-lane attrs (BuildScanArgv gaps by name), not
// signal producers, so they are not listed here.
var multiflowScanProducerMissing = []string{
	// Chain lane 2: teeno conditional producer ban gaye --
	// import_file staged-manifest kind arjun-import se
	// (multiflowStagedSignals, hash-verified, execution par
	// scope guard), stable multi-source + host-200 +
	// no-429-candidate verdict se (neeche), session header
	// value live own-session set se execution par
	// (multiflow_provision_lane.go, ledger redacted). Bina
	// un facts ke named hi rehte hain, fake kabhi nahi.
	"signal-producer-missing:arjun.f3-import-mode:import_file (staged-manifest kind arjun-import chahiye)",
	"signal-producer-missing:arjun.f5-stable:stable (2+ distinct source + host status 200 + 429 candidate nahi, tabhi stamp)",
	"signal-producer-missing:session-header-value (live own session is host ko material bheje tabhi execution par stamp; signals me kabhi nahi)",
}

const (
	multiflowScanMaxSelected = 50
	multiflowScanMaxParam    = 50
	multiflowScanMaxAPI      = 50
	multiflowScanMaxStored   = 20
)

// Server-side extensions worth an ffuf extension pass when
// observed in inventory paths. Static asset extensions (.js,
// .css, images) are not stack evidence for content fuzzing.
var multiflowScanServerExts = map[string]bool{
	".php": true, ".asp": true, ".aspx": true, ".jsp": true,
	".jspx": true, ".do": true, ".action": true, ".cfm": true,
	".pl": true, ".py": true, ".rb": true, ".html": true,
	".htm": true, ".xml": true, ".json": true,
}

var multiflowScanWAFTech = []string{
	"cloudflare", "akamai", "imperva", "sucuri", "incapsula", "waf",
}

var multiflowScanStoredPathHints = []string{
	"comment", "profile", "review", "feedback", "message", "guestbook",
}

func multiflowScanEndpointURL(ep discovery.Endpoint, target string) (string, string) {
	host := strings.ToLower(strings.TrimSpace(ep.Subdomain))
	if host == "" {
		host = target
	}
	if raw := strings.TrimSpace(ep.URL); raw != "" {
		if u, err := url.Parse(raw); err == nil &&
			(u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			return raw, strings.ToLower(u.Hostname())
		}
	}
	if host == "" {
		return "", ""
	}
	path := ep.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return "https://" + host + path, host
}

func multiflowScanMethod(ep discovery.Endpoint) string {
	m := strings.ToUpper(strings.TrimSpace(ep.Method))
	if m == "" {
		return "GET"
	}
	return m
}

func multiflowScanKind(ep discovery.Endpoint) string {
	if ep.Kind != "" {
		return ep.Kind
	}
	return discovery.EndpointKind(ep.Path, ep.Protocol)
}

func multiflowScanScore(ep discovery.Endpoint) int {
	score := 2*len(ep.Params) + 2*len(ep.JSONFields) + len(ep.Forms)
	if multiflowScanKind(ep) == "api" {
		score += 3
	}
	if ep.Auth || len(ep.AuthRoles) > 0 {
		score += 2
	}
	switch multiflowScanMethod(ep) {
	case "POST", "PUT", "PATCH":
		score++
	}
	return score
}

func multiflowScanPassive(ep discovery.Endpoint) bool {
	srcs := append([]string{ep.Source}, ep.Sources...)
	for _, s := range srcs {
		ls := strings.ToLower(s)
		for _, hint := range []string{"wayback", "gau", "commoncrawl", "archive", "passive"} {
			if strings.Contains(ls, hint) {
				return true
			}
		}
	}
	return false
}

func multiflowScanRecursive(ep discovery.Endpoint) bool {
	srcs := append([]string{ep.Source}, ep.Sources...)
	for _, s := range srcs {
		ls := strings.ToLower(s)
		if strings.Contains(ls, "ffuf") || strings.Contains(ls, "content") {
			return true // a content-discovery hit is a real directory
		}
	}
	// Directory-shaped path below the root.
	return strings.HasSuffix(ep.Path, "/") && len(strings.Trim(ep.Path, "/")) > 0
}

// multiflowScanSignals derives the scan payload signals.
// In-scope candidate/host rows only; inventory rows are the
// hunt's own scope-filtered surface (same trust shape as
// multiflowSignals).
func multiflowScanSignals(f multiflowFacts) []multiflow.Signal {
	var sigs []multiflow.Signal
	target := strings.ToLower(strings.TrimSpace(f.Inv.Target))

	endpoints := f.Inv.Endpoints
	if len(endpoints) == 0 && f.Store != nil {
		endpoints = f.Store.Endpoints
	}

	type epRow struct {
		ep    discovery.Endpoint
		url   string
		host  string
		score int
	}
	var rows []epRow
	authPaths := map[string]bool{} // host+path observed behind own auth
	extByHost := map[string]map[string]bool{}
	hostsSeen := map[string]bool{}
	for _, ep := range endpoints {
		if multiflowScanKind(ep) == "static" {
			continue
		}
		u, host := multiflowScanEndpointURL(ep, target)
		if u == "" {
			continue
		}
		rows = append(rows, epRow{ep, u, host, multiflowScanScore(ep)})
		hostsSeen[host] = true
		if ep.Auth || len(ep.AuthRoles) > 0 {
			authPaths[host+ep.Path] = true
		}
		if i := strings.LastIndex(ep.Path, "."); i >= 0 {
			ext := strings.ToLower(ep.Path[i:])
			if multiflowScanServerExts[ext] {
				if extByHost[host] == nil {
					extByHost[host] = map[string]bool{}
				}
				extByHost[host][ext] = true
			}
		}
	}
	// Ranked, deterministic selection.
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].score != rows[j].score {
			return rows[i].score > rows[j].score
		}
		return rows[i].url < rows[j].url
	})

	baseAttrs := func(r epRow) map[string]string {
		attrs := map[string]string{
			"url": r.url, "host": r.host,
			"method": multiflowScanMethod(r.ep),
			"kind":   multiflowScanKind(r.ep),
		}
		if len(r.ep.Params) > 0 {
			attrs["params"] = strings.Join(r.ep.Params, ",")
			attrs["param"] = r.ep.Params[0]
		}
		if r.ep.Auth || len(r.ep.AuthRoles) > 0 {
			attrs["auth"] = "true"
		}
		if len(r.ep.AuthRoles) > 0 {
			attrs["auth_roles"] = strings.Join(r.ep.AuthRoles, ",")
		}
		return attrs
	}

	// arjun.f5-stable verdict inputs (chain lane 2): host
	// answered 200 in the store and no rate-limit (429)
	// candidate stands against it. Combined below with
	// 2+ distinct endpoint sources, that is the baseline-
	// stability evidence -- stamped with its evidence attr,
	// never as a bare claim.
	hostStatus := map[string]int{}
	rateLimitedHost := map[string]bool{}
	if f.Store != nil {
		for _, h := range f.Store.Hosts {
			if h.InScope {
				hostStatus[strings.ToLower(strings.TrimSpace(h.Name))] = h.Status
			}
		}
		for _, cd := range f.Store.Candidates {
			if !cd.InScope {
				continue
			}
			hay := strings.ToLower(cd.Class + " " + cd.Value)
			if strings.Contains(hay, "429") || strings.Contains(hay, "rate-limit") ||
				strings.Contains(hay, "rate_limit") || strings.Contains(hay, "ratelimit") {
				host := strings.ToLower(strings.TrimSpace(cd.Host))
				if host == "" {
					host = target
				}
				rateLimitedHost[host] = true
			}
		}
	}

	// endpoint.selected: the ranked selection arjun/ffuf
	// variants consume, with the Match payload stamped from
	// observed facts only.
	for i, r := range rows {
		if i >= multiflowScanMaxSelected {
			break
		}
		attrs := baseAttrs(r)
		if r.score >= 3 {
			attrs["ranked"] = "true"
		}
		if multiflowScanPassive(r.ep) {
			attrs["passive"] = "true"
		}
		if len(r.ep.Params) >= 8 {
			attrs["chunk"] = "large"
		}
		if multiflowScanRecursive(r.ep) {
			attrs["recursive"] = "true"
		}
		// stable=true only on the full verdict: endpoint seen
		// by 2+ distinct sources, host status 200, and no
		// 429/rate-limit candidate for the host.
		srcSet := map[string]bool{}
		for _, src := range append([]string{r.ep.Source}, r.ep.Sources...) {
			if src = strings.ToLower(strings.TrimSpace(src)); src != "" {
				srcSet[src] = true
			}
		}
		if len(srcSet) >= 2 && hostStatus[r.host] == 200 && !rateLimitedHost[r.host] {
			attrs["stable"] = "true"
			attrs["stable_evidence"] = "sources>=2,host-status=200,no-429-candidate"
		}
		sigs = append(sigs, multiflow.Signal{
			Kind: "endpoint.selected", Target: r.url,
			Fingerprint: multiflow.Fingerprint(r.url, r.ep.Method,
				strings.Join(r.ep.Params, ","), strings.Join(r.ep.JSONFields, ",")),
			Attrs: attrs,
		})
	}

	// endpoint.param:any + surface.api + endpoint.stored-surface.
	paramCount, apiCount, storedCount := 0, 0, 0
	for _, r := range rows {
		if (len(r.ep.Params) > 0 || len(r.ep.JSONFields) > 0) &&
			paramCount < multiflowScanMaxParam {
			paramCount++
			attrs := baseAttrs(r)
			if len(r.ep.JSONFields) > 0 {
				attrs["json_fields"] = strings.Join(r.ep.JSONFields, ",")
				if attrs["param"] == "" {
					attrs["param"] = r.ep.JSONFields[0]
				}
			}
			sigs = append(sigs, multiflow.Signal{
				Kind: "endpoint.param:any", Target: r.url,
				Fingerprint: multiflow.Fingerprint(r.url, "param",
					strings.Join(r.ep.Params, ","), strings.Join(r.ep.JSONFields, ",")),
				Attrs: attrs,
			})
		}
		if multiflowScanKind(r.ep) == "api" && apiCount < multiflowScanMaxAPI {
			apiCount++
			attrs := baseAttrs(r)
			if len(r.ep.JSONFields) > 0 {
				attrs["json"] = "true"
				attrs["json_fields"] = strings.Join(r.ep.JSONFields, ",")
			}
			attrs["method_class"] = "read"
			switch multiflowScanMethod(r.ep) {
			case "POST", "PUT", "PATCH", "DELETE":
				attrs["method_class"] = "write"
			}
			if r.ep.Protocol != "" {
				attrs["protocol"] = r.ep.Protocol
			}
			sigs = append(sigs, multiflow.Signal{
				Kind: "surface.api", Target: r.url,
				Fingerprint: multiflow.Fingerprint(r.url, "api",
					r.ep.Method, strings.Join(r.ep.JSONFields, ",")),
				Attrs: attrs,
			})
		}
		if storedCount < multiflowScanMaxStored {
			if attrs, ok := multiflowScanStoredAttrs(r.ep, r.url, r.host); ok {
				storedCount++
				if f.OASTReady {
					attrs["oast"] = "ready"
				}
				sigs = append(sigs, multiflow.Signal{
					Kind: "endpoint.stored-surface", Target: attrs["url"],
					Fingerprint: multiflow.Fingerprint(attrs["url"], "stored", attrs["inputs"]),
					Attrs:       attrs,
				})
			}
		}
	}

	// Enriched host.live: tech/extensions/vhost/oast/session
	// payload for the host-scoped scan variants. Only hosts
	// with at least one enrichment fact are emitted here; the
	// plain live fact is multiflowSignals' job.
	type hostInfo struct {
		tech []string
		live bool
	}
	hosts := map[string]*hostInfo{}
	if f.Store != nil {
		for _, h := range f.Store.Hosts {
			if !h.InScope {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(h.Name))
			if name == "" {
				continue
			}
			hosts[name] = &hostInfo{tech: h.Tech, live: h.Live}
			hostsSeen[name] = true
		}
	}
	if target != "" && len(rows) > 0 {
		if _, ok := hosts[target]; !ok {
			hosts[target] = &hostInfo{live: true}
		} else {
			hosts[target].live = true
		}
	}
	vhostCandidate := len(hostsSeen) > 1
	var hostNames []string
	for name := range hosts {
		hostNames = append(hostNames, name)
	}
	sort.Strings(hostNames)
	wafByHost := map[string]bool{}
	for _, name := range hostNames {
		hi := hosts[name]
		if !hi.live {
			continue
		}
		// Hunt-next4: base inventory endpoint origin se
		// (http://127.0.0.1:12787 jaisa asal), fabricated
		// https://host sirf jab koi endpoint URL na ho.
		base := "https://" + name
		for _, ep := range f.Inv.Endpoints {
			if eu, err := url.Parse(strings.TrimSpace(ep.URL)); err == nil &&
				strings.EqualFold(eu.Hostname(), name) &&
				(eu.Scheme == "http" || eu.Scheme == "https") {
				base = eu.Scheme + "://" + eu.Host
				break
			}
		}
		attrs := map[string]string{
			"live": "true", "host": name,
			"url": base, "base_url": base,
		}
		enriched := false
		if len(hi.tech) > 0 {
			tech := strings.ToLower(strings.Join(hi.tech, ","))
			attrs["tech"] = tech
			enriched = true
			for _, w := range multiflowScanWAFTech {
				if strings.Contains(tech, w) {
					wafByHost[name] = true
				}
			}
		}
		if exts := extByHost[name]; len(exts) > 0 {
			var list []string
			for e := range exts {
				list = append(list, e)
			}
			sort.Strings(list)
			attrs["extensions"] = strings.Join(list, ",")
			enriched = true
		}
		if vhostCandidate {
			attrs["vhost"] = "candidate"
			enriched = true
		}
		if f.OASTReady {
			attrs["oast"] = "ready"
			enriched = true
		}
		if f.LiveSessions > 0 {
			attrs["session"] = "own"
			enriched = true
		}
		if !enriched {
			continue
		}
		sigs = append(sigs, multiflow.Signal{
			Kind: "host.live", Target: name,
			Fingerprint: multiflow.Fingerprint(name, "scan-live",
				attrs["tech"], attrs["extensions"], attrs["vhost"],
				attrs["oast"], attrs["session"]),
			Attrs: attrs,
		})
	}

	// Candidate signals + enriched reflecting.
	if f.Store != nil {
		for _, cd := range f.Store.Candidates {
			if !cd.InScope {
				continue
			}
			class := strings.ToLower(strings.TrimSpace(cd.Class))
			host := strings.ToLower(strings.TrimSpace(cd.Host))
			if host == "" {
				host = target
			}
			if host == "" {
				continue
			}
			src := strings.ToLower(strings.Join(cd.Sources, ","))
			candURL := ""
			if u, err := url.Parse(strings.TrimSpace(cd.Value)); err == nil &&
				(u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
				candURL = cd.Value
				host = strings.ToLower(u.Hostname())
			}
			attrs := map[string]string{
				"class": class, "value": cd.Value, "host": host,
			}
			if candURL != "" {
				attrs["url"] = candURL
				if u, err := url.Parse(candURL); err == nil {
					if authPaths[host+u.Path] {
						attrs["session"] = "own"
					}
					if q := u.Query(); len(q) > 0 {
						var names []string
						for k := range q {
							names = append(names, k)
						}
						sort.Strings(names)
						attrs["param"] = names[0]
						attrs["params"] = strings.Join(names, ",")
					}
				}
			}
			target2 := host
			if candURL != "" {
				target2 = candURL
			}
			switch {
			case strings.Contains(class, "xss") || strings.Contains(src, "dalfox"):
				sigs = append(sigs, multiflow.Signal{
					Kind: "candidate:xss", Target: target2,
					Fingerprint: multiflow.Fingerprint(host, "candidate:xss", cd.Value),
					Attrs:       attrs,
				})
			case strings.Contains(class, "nuclei") || strings.Contains(class, "template") ||
				strings.Contains(class, "cve") || strings.Contains(src, "nuclei"):
				if strings.HasSuffix(strings.ToLower(cd.Value), ".yaml") ||
					strings.HasSuffix(strings.ToLower(cd.Value), ".yml") {
					attrs["template"] = cd.Value
				}
				sigs = append(sigs, multiflow.Signal{
					Kind: "candidate:template-match", Target: target2,
					Fingerprint: multiflow.Fingerprint(host, "candidate:template-match", cd.Value),
					Attrs:       attrs,
				})
			}
			// Enriched reflecting only with a new fact
			// (own session or WAF) the plain producer lacks.
			if strings.Contains(class, "xss") || strings.Contains(class, "reflect") {
				rattrs := map[string]string{
					"class": class, "value": cd.Value, "host": host,
				}
				if candURL != "" {
					rattrs["url"] = candURL
					if attrs["param"] != "" {
						rattrs["param"] = attrs["param"]
					}
				}
				enriched := false
				if attrs["session"] == "own" {
					rattrs["session"] = "own"
					enriched = true
				}
				if wafByHost[host] {
					rattrs["waf"] = "true"
					enriched = true
				}
				if enriched && candURL != "" {
					sigs = append(sigs, multiflow.Signal{
						Kind: "endpoint.reflecting", Target: candURL,
						Fingerprint: multiflow.Fingerprint(host, "reflecting-enriched",
							cd.Value, rattrs["session"], rattrs["waf"]),
						Attrs: rattrs,
					})
				}
			}
		}
	}

	sort.Slice(sigs, func(i, j int) bool {
		if sigs[i].Kind != sigs[j].Kind {
			return sigs[i].Kind < sigs[j].Kind
		}
		if sigs[i].Target != sigs[j].Target {
			return sigs[i].Target < sigs[j].Target
		}
		return sigs[i].Fingerprint < sigs[j].Fingerprint
	})
	return sigs
}

// multiflowScanStoredAttrs reports whether an endpoint is a
// stored surface (POST form with inputs, or a write endpoint
// on a stored-content path) and builds its payload attrs. The
// data body uses the observed field name with a benign marker
// value; the stored-flow argv still needs approve:exploit.
func multiflowScanStoredAttrs(ep discovery.Endpoint, epURL, host string) (map[string]string, bool) {
	for _, form := range ep.Forms {
		if !strings.EqualFold(form.Method, "POST") || len(form.Inputs) == 0 {
			continue
		}
		action := strings.TrimSpace(form.Action)
		formURL := epURL
		if action != "" {
			if u, err := url.Parse(action); err == nil && u.Host != "" &&
				(u.Scheme == "http" || u.Scheme == "https") {
				formURL = action
			} else if strings.HasPrefix(action, "/") {
				formURL = "https://" + host + action
			}
		}
		return map[string]string{
			"url": formURL, "host": host, "method": "POST",
			"inputs": strings.Join(form.Inputs, ","),
			"data":   form.Inputs[0] + "=shikari",
		}, true
	}
	if multiflowScanMethod(ep) == "POST" {
		lower := strings.ToLower(ep.Path)
		for _, hint := range multiflowScanStoredPathHints {
			if strings.Contains(lower, hint) {
				inputs := ep.JSONFields
				if len(inputs) == 0 {
					inputs = ep.Params
				}
				if len(inputs) == 0 {
					return nil, false
				}
				return map[string]string{
					"url": epURL, "host": host, "method": "POST",
					"inputs": strings.Join(inputs, ","),
					"data":   inputs[0] + "=shikari",
				}, true
			}
		}
	}
	return nil, false
}
