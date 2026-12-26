package pack

import (
	"bufio"
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// RunInventory executes the inventory-only detectors (no new requests
// beyond what the caller already fetched). Advisory hunters return
// candidates only when evidence exists; otherwise they return nothing
// and log a skip note.
func RunInventory(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0

	// phase374 H07: ONE sink list shared with the deep runner
	// (was 6 here vs 12 there - probed sinks had no correlation row).
	sinkParams := ssrfSinkParams
	seenSink := map[string]bool{}
	// Batch14 H07: correlation notes are capped and counted; the
	// old loop minted one Info per sink row with no cap, no
	// no-surface skip, and only query params - form/JSON sinks
	// the deep runner probes had no correlation row at all.
	h07Sinks, h07Notes, h07OOS := 0, 0, 0
	emitH07 := func(ep discovery.Endpoint, param, kind string) {
		key := strings.ToLower(ep.URL + "|" + param + "|" + kind)
		if seenSink[key] {
			return
		}
		seenSink[key] = true
		if scope != nil {
			if u, err := url.Parse(ep.URL); err == nil && u.Hostname() != "" && !scope.HostAllowed(u.Hostname()) {
				h07OOS++
				return
			}
		}
		h07Sinks++
		if h07Notes >= 20 {
			return
		}
		h07Notes++
		n++
		oastNote := "No collaborator configured - correlation only unless payloads are approved; then example.com markers. A callback needs oast_url in scope.yaml or $SHIKARI_OAST_URL."
		if scope != nil && strings.TrimSpace(scope.OASTURL) != "" {
			oastNote = "Collaborator is configured (URL redacted) - with payloads approved the probe loop tests this sink with a per-probe token, and a callback confirms it."
		}
		candURL := ep.URL
		if u, err := url.Parse(ep.URL); err == nil {
			u.RawQuery = ""
			u.Fragment = ""
			candURL = u.String()
		}
		out = append(out, cand(mkID("H07", n), "h07_ssrf",
			fmt.Sprintf("URL-sink param %q (%s) on %s (candidate, needs OAST)", param, kind, ep.Path),
			candURL, "Info", "Low", "OWASP:2025 A10", "CWE-918",
			"The endpoint accepts a URL-like parameter. SSRF is NOT proven. "+oastNote+" Never target internal metadata."))
	}
	piiParams := map[string]bool{"email": true, "phone": true, "aadhaar": true, "pan": true, "dob": true, "password": true}

	hosts := map[string]bool{}
	wsSeen := map[string]bool{}
	wsTotal, wsNotes, wsOOS := 0, 0, 0
	for _, ep := range inv.Endpoints {
		hosts[ep.Subdomain] = true
		// H07 SSRF Correlator - sink param present, needs OAST.
		for _, p := range ep.Params {
			if sinkParams[strings.ToLower(p)] {
				emitH07(ep, p, "query")
			}
		}
		for _, f := range ep.Forms {
			if !strings.EqualFold(strings.TrimSpace(f.Method), "POST") {
				continue
			}
			for _, in := range f.Inputs {
				if sinkParams[strings.ToLower(in)] {
					emitH07(ep, in, "post-form")
				}
			}
		}
		for _, jf := range ep.JSONFields {
			if sinkParams[strings.ToLower(jf)] {
				emitH07(ep, jf, "post-json")
			}
		}
		// H21 Privacy — PII param present in the inventory.
		for _, p := range ep.Params {
			if piiParams[strings.ToLower(p)] {
				n++
				out = append(out, cand(mkID("H21", n), "h21_privacy",
					fmt.Sprintf("PII param %q on %s (data-flow note)", p, ep.Path),
					ep.URL, "Info", "Low", "OWASP:2025 A01", "CWE-359",
					"The endpoint takes a PII parameter. Data-flow note for DPDP: check where the value is stored and logged."))
			}
		}
		// H11 WebSocket - Remaining-B: dedup by host+path-template,
		// query stripped (a token in the WS URL must never reach
		// evidence), auth model classified from param names, cap
		// with denominator after the loop. Presence note only;
		// handshake auth differential is the gated ws_probe lane.
		if class := wsClass(ep); class != "" {
			// Batch16: ws/wss scheme + SSE shapes too (protocol
			// field alone starved imported rows); OOS counted.
			if ep.URL != "" && !inScopePack(scope, ep.URL) {
				wsOOS++
			} else {
				wsTotal++
				host := ep.Subdomain
				if host == "" {
					if u, err := url.Parse(ep.URL); err == nil {
						host = u.Hostname()
					}
				}
				key := strings.ToLower(host) + "|" + wsPathTemplate(ep.Path)
				if !wsSeen[key] {
					wsSeen[key] = true
					if wsNotes < 10 {
						wsNotes++
						n++
						out = append(out, cand(mkID("H11", n), "h11_websocket",
							"Realtime ("+class+") endpoint present (cross-channel note)",
							stripQueryFragPack(ep.URL), "Info", "Low", "OWASP:2025 A01", "CWE-862",
							"Realtime endpoint exists ("+class+"); auth model: "+wsAuthModel(ep.Params)+". Check whether handshake auth matches REST auth (garbage-token/origin differential is approve-gated, own session only) before reporting anything."))
					}
				}
			}
		}
		// H15 OAuth/OIDC: dedicated block after the loop (Batch15).
		// H27/H28 dedicated blocks below (Batch16). H31 Tenant, H33 Passkey, H34 Attestation,
		// H35 CI, H20 IaC — presence-based surface notes.
		type presence struct {
			substr, hunter, title, cwe string
		}
		for _, pr := range []presence{
			{"/attestation", "h34_mobile", "Attestation endpoint present (bypass-surface note)", "CWE-693"},
			{".github/workflows", "h35_ci", "CI workflow reference present (runner-secret note)", "CWE-798"},
			{".tfstate", "h20_iac", "IaC state reference present (misconfig note)", "CWE-200"},
			{"terraform", "h20_iac", "Terraform reference present (misconfig note)", "CWE-200"},
		} {
			if strings.Contains(strings.ToLower(ep.Path), pr.substr) {
				n++
				out = append(out, cand(mkID(strings.ToUpper(pr.hunter[:3]), n), pr.hunter,
					pr.title, ep.URL, "Info", "Low", "OWASP:2025 A05", pr.cwe,
					"Presence-based surface note from the inventory. No live test was run against this surface."))
			}
		}
	}

	if wsTotal == 0 && wsOOS == 0 {
		skips = append(skips, "h11: no websocket/SSE endpoint in inventory (no-surface)")
	} else if wsTotal > wsNotes {
		skips = append(skips, fmt.Sprintf("h11: %d realtime rows, %d distinct host+template notes (deduped/capped)", wsTotal, wsNotes))
	}
	if wsOOS > 0 {
		skips = append(skips, fmt.Sprintf("h11: %d realtime row(s) on out-of-scope hosts not noted", wsOOS))
	}

	// H15 OAuth/OIDC (Batch15): classified surfaces, deduped per
	// host+class, capped, out-of-scope counted not noted, query
	// stripped (code/client_secret never stored), param-name
	// evidence only. Presence only: no flow is driven, no code
	// exchanged; PKCE/redirect/code-reuse is a manual own-account
	// check (PSW15 covers the redirect arm when approved).
	{
		seenOAuth := map[string]bool{}
		surfaces, notes, oos := 0, 0, 0
		for _, ep := range inv.Endpoints {
			class := oauthClass(ep)
			if class == "" || ep.URL == "" {
				continue
			}
			host := ep.Subdomain
			if host == "" {
				if u, err := url.Parse(ep.URL); err == nil {
					host = u.Hostname()
				}
			}
			key := strings.ToLower(host) + "|" + class
			if seenOAuth[key] {
				continue
			}
			seenOAuth[key] = true
			if !inScopePack(scope, ep.URL) {
				oos++
				continue
			}
			surfaces++
			if notes >= 5 {
				continue
			}
			notes++
			n++
			u := stripQueryFragPack(ep.URL)
			proof := "OAuth/OIDC " + class + " endpoint exists. PKCE, redirect allowlist and code reuse need a live flow check with the user's own account; no code was exchanged."
			if ev := oauthParamEvidence(ep); len(ev) > 0 {
				proof += " Param names in inventory: " + strings.Join(ev, ", ") + " (values not stored)."
			}
			out = append(out, cand(mkID("H15", n), "h15_oauth",
				"OAuth/OIDC "+class+" endpoint present (note)", u,
				"Info", "Low", "OWASP:2025 A07", "CWE-384", proof))
		}
		if surfaces == 0 && oos == 0 {
			skips = append(skips, "h15: no OAuth/OIDC flow endpoint in inventory (no-surface)")
		} else if surfaces > notes {
			skips = append(skips, fmt.Sprintf("h15: %d OAuth surfaces, notes capped at %d (deduped per host+class)", surfaces, notes))
		}
		if oos > 0 {
			skips = append(skips, fmt.Sprintf("h15: %d OAuth surface(s) on out-of-scope hosts not noted", oos))
		}
	}

	// H33 Passkey/WebAuthn (Batch15): segment match, deduped per
	// host, capped, query stripped, no-surface named. Presence
	// only: no ceremony is driven; origin/RP-ID/fallback checks
	// are manual with the user's own account and authenticator.
	{
		seenPK := map[string]bool{}
		surfaces, notes, oos := 0, 0, 0
		for _, ep := range inv.Endpoints {
			if !passkeySurface(ep) || ep.URL == "" {
				continue
			}
			host := ep.Subdomain
			if host == "" {
				if u, err := url.Parse(ep.URL); err == nil {
					host = u.Hostname()
				}
			}
			key := strings.ToLower(host) + "|" + strings.ToLower(stripQueryFragPack(ep.URL))
			if seenPK[key] {
				continue
			}
			seenPK[key] = true
			if !inScopePack(scope, ep.URL) {
				oos++
				continue
			}
			surfaces++
			if notes >= 5 {
				continue
			}
			notes++
			n++
			out = append(out, cand(mkID("H33", n), "h33_passkey",
				"WebAuthn/passkey endpoint present (ceremony note)", stripQueryFragPack(ep.URL),
				"Info", "Low", "OWASP:2025 A07", "CWE-384",
				"WebAuthn ceremony surface exists. Origin/RP-ID binding, user-verification and fallback-to-password need a manual check with the user's own account; no ceremony was driven."))
		}
		if surfaces == 0 && oos == 0 {
			skips = append(skips, "h33: no WebAuthn/passkey endpoint in inventory (no-surface)")
		} else if surfaces > notes {
			skips = append(skips, fmt.Sprintf("h33: %d passkey surfaces, notes capped at %d", surfaces, notes))
		}
		if oos > 0 {
			skips = append(skips, fmt.Sprintf("h33: %d passkey surface(s) on out-of-scope hosts not noted", oos))
		}
	}

	if h07Sinks == 0 && h07OOS == 0 {
		skips = append(skips, "h07: no URL-sink param in inventory (no-surface)")
	} else if h07Sinks > h07Notes {
		skips = append(skips, fmt.Sprintf("h07: %d URL sinks, correlation notes capped at %d", h07Sinks, h07Notes))
	}
	if h07OOS > 0 {
		skips = append(skips, fmt.Sprintf("h07: %d URL sinks on out-of-scope hosts not noted or probed", h07OOS))
	}

	// H27 WASM + H28 A2A/MCP (Batch16): segment/extension match,
	// deduped per host+class, capped, OOS counted, query stripped,
	// no-surface named. Presence only: module never executed, no
	// agent message sent.
	{
		type surf struct{ hunter, module, title, cwe, proof string }
		seenSurf := map[string]bool{}
		counts := map[string]int{}
		notes := map[string]int{}
		oosSurf := map[string]int{}
		emitSurf := func(ep discovery.Endpoint, class string, sf surf) {
			host := ep.Subdomain
			if host == "" {
				if u, err := url.Parse(ep.URL); err == nil {
					host = u.Hostname()
				}
			}
			key := sf.hunter + "|" + strings.ToLower(host) + "|" + class
			if seenSurf[key] {
				return
			}
			seenSurf[key] = true
			if ep.URL != "" && !inScopePack(scope, ep.URL) {
				oosSurf[sf.hunter]++
				return
			}
			counts[sf.hunter]++
			if notes[sf.hunter] >= 5 {
				return
			}
			notes[sf.hunter]++
			n++
			out = append(out, cand(mkID(sf.hunter, n), sf.module,
				sf.title+" ("+class+", note)", stripQueryFragPack(ep.URL),
				"Info", "Low", "OWASP:2025 A05", sf.cwe, sf.proof))
		}
		for _, ep := range inv.Endpoints {
			if ep.URL == "" {
				continue
			}
			if wasmSurface(ep) {
				emitSurf(ep, "wasm-module", surf{"H27", "h27_wasm", "WASM module present (sandbox-escape surface)", "CWE-200",
					"WASM module asset in inventory; never executed. Check what host APIs/imports it can reach and whether it handles auth/crypto client-side."})
			}
			if class := a2aClass(ep); class != "" {
				emitSurf(ep, class, surf{"H28", "h28_a2a", "Agent-to-agent/MCP endpoint present (trust surface)", "CWE-862",
					"Agent trust surface in inventory; no agent message sent. Check agent-card claims, tool/task authorisation and cross-agent identity before reporting."})
			}
		}
		// NEXT15: har hunter ki apni surface named -- pehle dono
		// ek hi "no surface in inventory" lete the, reader ko
		// pata hi nahi chalta tha WASM gayab hai ya A2A/MCP.
		surfName := map[string]string{
			"H27": "no WASM module (.wasm) in inventory (no-surface)",
			"H28": "no A2A/MCP agent endpoint (agent-card/a2a/mcp segment) in inventory (no-surface)",
		}
		for _, h := range []string{"H27", "H28"} {
			if counts[h] == 0 && oosSurf[h] == 0 {
				skips = append(skips, strings.ToLower(h)+": "+surfName[h])
			} else if counts[h] > notes[h] {
				skips = append(skips, fmt.Sprintf("%s: %d surfaces, notes capped at %d (deduped per host+class)", strings.ToLower(h), counts[h], notes[h]))
			}
			if oosSurf[h] > 0 {
				skips = append(skips, fmt.Sprintf("%s: %d surface(s) on out-of-scope hosts not noted", strings.ToLower(h), oosSurf[h]))
			}
		}
	}

	// H31 Tenant Isolation (Batch12): segment/param match, deduped
	// per host+surface, capped. The old "/tenant" substring minted
	// one Info per /tenant/* row (and for /tenants-guide blog
	// pages) while ignoring the tenant-id params brains.json
	// promises. Presence only: isolation is tested manually on
	// the user's OWN test tenants (H01), never here.
	{
		tenantParams := map[string]bool{"tenant_id": true, "tenantid": true, "tenant": true, "org_id": true, "organization_id": true, "workspace_id": true}
		seenTenant := map[string]bool{}
		tenantSurfaces, tenantNotes := 0, 0
		for _, ep := range inv.Endpoints {
			surface := ""
			// Slash-segment only: /tenants-guide is a blog page,
			// /tenant/... is a tenant surface.
			for _, seg := range strings.Split(strings.ToLower(ep.Path), "/") {
				if seg == "tenant" || seg == "tenants" {
					surface = "path:/" + seg
				}
			}
			if surface == "" {
				for _, prm := range ep.Params {
					if tenantParams[strings.ToLower(prm)] {
						surface = "param:" + strings.ToLower(prm)
						break
					}
				}
			}
			if surface == "" {
				continue
			}
			host := ep.Subdomain
			if host == "" {
				if u, err := url.Parse(ep.URL); err == nil {
					host = u.Hostname()
				}
			}
			key := strings.ToLower(host) + "|" + surface
			if seenTenant[key] {
				continue
			}
			seenTenant[key] = true
			tenantSurfaces++
			if tenantNotes >= 5 {
				continue
			}
			tenantNotes++
			n++
			out = append(out, cand(mkID("H31", n), "h31_tenant",
				"Tenant-scoped surface present ("+surface+", isolation note, own test tenants only)",
				ep.URL, "Info", "Low", "OWASP:2025 A01", "CWE-639",
				"Presence-based surface note from the inventory ("+surface+" on "+host+"). Tenant isolation was NOT tested; test only on your own two test tenants (H01 swap), never on real tenants."))
		}
		if tenantSurfaces == 0 {
			skips = append(skips, "h31: no tenant-scoped path or tenant-id param in inventory (no-surface)")
		} else if tenantSurfaces > tenantNotes {
			skips = append(skips, fmt.Sprintf("h31: %d tenant surfaces, notes capped at %d (deduped per host+surface)", tenantSurfaces, tenantNotes))
		}
	}

	// H32 DNS Takeover — CNAME check over inventory subdomains.
	// CheckDNS already enforces the shape (real alias, provider
	// suffix, target unresolvable for resource-host suffixes);
	// what survives here is a candidate, never a proven takeover.
	var subs []string
	for h := range hosts {
		subs = append(subs, h)
	}
	for _, d := range CheckDNS(subs) {
		n++
		out = append(out, cand(mkID("H32", n), "h32_dns",
			"Subdomain CNAME points at a dangling-provider suffix (candidate)",
			"https://"+d.Sub, "Low", "Low", "OWASP:2025 A05", "CWE-451",
			fmt.Sprintf("CNAME: %s -> %s. Target does not resolve (DNS lookup failed) — takeover is NOT proven; proving it needs a claim attempt on the provider, which is out of scope for this run.", d.Sub, d.CNAME)))
	}

	// H42 Spec Drift (Batch16): both directions (spec-missing-live
	// AND live-undocumented, per brains.json - only the first was
	// implemented), normalised paths (trailing slash, templates,
	// YAML list/mapping lines), deduped, capped with denominators,
	// empty inventory = inconclusive not "everything drifted",
	// agreement named instead of silent.
	if f, err := os.Open("config/spec.yaml"); err == nil {
		seenSpec := map[string]bool{}
		var expected []string
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			if p := parseSpecLine(sc.Text()); p != "" && !seenSpec[p] {
				seenSpec[p] = true
				expected = append(expected, p)
			}
		}
		f.Close()
		have := map[string]bool{}
		for _, ep := range inv.Endpoints {
			if p := normalizeSpecPath(ep.Path); p != "" {
				have[p] = true
			}
		}
		if len(inv.Endpoints) == 0 {
			skips = append(skips, "h42: inventory empty - drift inconclusive (starved inventory, not drift)")
		} else if len(expected) == 0 {
			skips = append(skips, "h42: config/spec.yaml has no parseable paths - drift check skipped")
		} else {
			missing, missingNotes := 0, 0
			for _, pth := range expected {
				// Template spec path matches any concrete live path
				// with same segment count/shape prefix.
				found := have[pth]
				if !found && strings.Contains(pth, "{param}") {
					for h := range have {
						if len(strings.Split(h, "/")) == len(strings.Split(pth, "/")) &&
							strings.HasPrefix(h, strings.Split(pth, "{param}")[0]) {
							found = true
							break
						}
					}
				}
				if found {
					continue
				}
				missing++
				if missingNotes >= 10 {
					continue
				}
				missingNotes++
				n++
				out = append(out, cand(mkID("H42", n), "h42_specdrift",
					fmt.Sprintf("Spec path %s missing from live inventory (drift, note)", pth),
					"https://"+inv.Target+pth, "Info", "Low", "OWASP:2025 A05", "CWE-200",
					"Path is in config/spec.yaml but not in the live inventory. It may be removed, renamed, or undiscovered."))
			}
			undoc, undocNotes := 0, 0
			seenUndoc := map[string]bool{}
			for _, ep := range inv.Endpoints {
				pth := normalizeSpecPath(ep.Path)
				if pth == "" || seenSpec[pth] || seenUndoc[pth] {
					continue
				}
				kind := ep.Kind
				if kind == "" {
					kind = discovery.EndpointKind(ep.Path, ep.Protocol)
				}
				if kind == "static" {
					continue
				}
				seenUndoc[pth] = true
				undoc++
				if undocNotes >= 10 {
					continue
				}
				undocNotes++
				n++
				out = append(out, cand(mkID("H42", n), "h42_specdrift",
					fmt.Sprintf("Live path %s not in spec (undocumented drift, note)", pth),
					stripQueryFragPack(ep.URL), "Info", "Low", "OWASP:2025 A05", "CWE-200",
					"Path is in the live inventory but not config/spec.yaml. Undocumented surface - confirm it is intended and in scope."))
			}
			if missing > missingNotes {
				skips = append(skips, fmt.Sprintf("h42: %d spec paths missing live, notes capped at %d", missing, missingNotes))
			}
			if undoc > undocNotes {
				skips = append(skips, fmt.Sprintf("h42: %d live paths undocumented, notes capped at %d", undoc, undocNotes))
			}
			if missing == 0 && undoc == 0 {
				skips = append(skips, fmt.Sprintf("h42: spec and inventory agree (%d spec paths, no drift)", len(expected)))
			}
		}
	} else {
		skips = append(skips, "h42: config/spec.yaml missing - drift check skipped (config-missing)")
	}

	// H43/H54 — inventory hosts outside the scope target.
	// Only a host SHIKARI actually FETCHED is contamination
	// (Medium). Every other inventory host is a REFERENCE extracted
	// from a fetched document — a JS baseURL, a script src, a link
	// in a page. The scope guard forbids requesting it, so no
	// request ever left scope, and calling it a Medium candidate
	// was a false positive (plan/29 §2: the Azure backend host
	// and the Cloudflare beacon were both reference-only). The
	// only source that implies a real fetch is "katana" (an
	// external crawler); "crawl-homepage" is in scope by
	// definition, and crawl-link / js-* / deep-page rows are
	// strings found inside fetched documents, never fetched
	// themselves. Referenced hosts get an Info note so the scope
	// decision stays visible instead of disappearing.
	for h := range hosts {
		if h == "" || scope.HostAllowed(h) {
			continue
		}
		var srcs []string
		seenSrc := map[string]bool{}
		fetched := false
		for _, ep := range inv.Endpoints {
			if ep.Subdomain != h {
				continue
			}
			if !seenSrc[ep.Source] {
				seenSrc[ep.Source] = true
				srcs = append(srcs, ep.Source)
			}
			if ep.Source == "katana" {
				fetched = true
			}
		}
		if fetched {
			n++
			out = append(out, cand(mkID("H43", n), "h43_egress",
				fmt.Sprintf("Inventory host %s is outside scope (contamination, candidate)", h),
				"https://"+h, "Medium", "Medium", "OWASP:2025 A05", "CWE-200",
				"An inventory host was FETCHED (source: katana crawl) although it is not in scope.yaml. The scope guard should have blocked it — investigate before the next run."))
			continue
		}
		n++
		out = append(out, cand(mkID("H43", n), "h43_egress",
			fmt.Sprintf("Inventory host %s is outside scope (referenced, never probed)", h),
			"https://"+h, "Info", "Low", "OWASP:2025 A05", "CWE-200",
			fmt.Sprintf("Host appears in the inventory only as a reference (sources: %s) — SHIKARI never sent it a request (scope guard). Add it to scope.yaml only if it should be tested.", strings.Join(srcs, ", "))))
	}

	// H56 Live-User Safety — no staging host defined.
	if scope != nil && !hasStaging(scope) {
		n++
		out = append(out, cand(mkID("H56", n), "h56_liveuser",
			"No staging host defined — production is the only target (advisory)",
			"https://"+scope.Target, "Info", "Low", "OWASP:2025 A05", "CWE-200",
			"scope.yaml names no staging host. Live-user shield: run new hunters on staging first when a staging host exists."))
	}

	// H57 Resource/Lite-Mode — low-memory VM.
	// Hunters lane (2026-11-27): totalMemMB reads /proc/meminfo,
	// which does not exist on Windows - memMB==0 used to report
	// done-0 although nothing was checked. Unknown memory is a
	// skip with a reason now, not a silent done.
	memMB := totalMemMB()
	if memMB > 0 && memMB < 4096 {
		n++
		out = append(out, cand(mkID("H57", n), "h57_lite",
			fmt.Sprintf("Low-memory machine (%d MB) — Lite Mode recommended (advisory)", memMB),
			"https://"+inv.Target, "Info", "Low", "OWASP:2025 A05", "CWE-200",
			"Lite Mode: cap concurrent hunters, skip heavy JS fetching, keep the AI layer off."))
	} else if memMB == 0 {
		skips = append(skips, "h57: total memory unknown (no /proc/meminfo on this OS) - Lite-Mode check skipped")
	}
	_ = runtime.NumCPU

	// H58 Census & Key Custody (NEXT18): primary probe wired —
	// NHI/key route + secret-shaped name mining with census
	// counts, inventory-only (h58_census_next18.go). Pehle ye
	// hardcoded "probe not wired" skip tha; sirf altflow census
	// alternate chalta tha.
	{
		h58Cands, h58Skips := h58CensusProbe(inv, scope)
		out = append(out, h58Cands...)
		skips = append(skips, h58Skips...)
	}

	// Advisory stubs with no evidence source in this run — recorded
	// as skips, never as fake candidates:
	// H20 (no IaC refs), H29 (needs matrix 5xx data), H30 (needs a
	// confirmed finding — handled in report, H30 retest checklist),
	// H47 (no multi-version evidence beyond H10), H48 (CWE format
	// checked in validate), H49 (no browser-agent surface in
	// inventory), H50 (needs cascade data), H52 (no trust-UX
	// evidence), H55 (no external payload lists are used — hard
	// boundary, checked by `shikari truth`).
	// NEXT15: ek shared skip line 6 distinct hunter rows par
	// copy hoti thi -- har row ka reason identical, asal
	// missing evidence source sirf upar wale comment me tha.
	// Ab har hunter ki apni line, apni wajah. H20 ka skip tabhi
	// jab IaC candidate sach me 0 ho (presence loop upar
	// .tfstate/terraform par h20_iac note deta hai).
	{
		h20Notes := 0
		for _, cd := range out {
			if cd.Module == "h20_iac" {
				h20Notes++
			}
		}
		if h20Notes == 0 {
			skips = append(skips, "h20: no IaC reference (.tfstate/terraform) in inventory (no-surface) — no candidate emitted")
		}
	}
	skips = append(skips,
		"h29: no resilience matrix 5xx data in this inventory (no-surface) — no candidate emitted",
		"h47: no multi-version evidence beyond H10 in this inventory (no-surface) — no candidate emitted",
		"h49: no browser/computer-use agent surface in inventory (no-surface) — no candidate emitted",
		"h50: no cascade/circuit data in this inventory (no-surface) — no candidate emitted",
		"h52: no human-trust UX evidence in this inventory (no-surface) — no candidate emitted",
		"h30: retest checklist is written by `shikari report`",
		"h48/h59: checked in `shikari validate`",
		"h55: payload lists are the single vendored exception (plan/24, user-approved 2026-11-22) — checked by `shikari truth`",
	)
	// Plan/84: one verdict per hunter in this pack, from what the
	// run actually produced. Stub-only hunters (H29/H30/H47/H48/H49/
	// H50/H52/H55/H59) have no module entry - their verdict comes
	// from the stub skip lines above. H54 shares H43's egress block
	// (same surface, "H43/H54" in the code comment) so it takes
	// H43's count. H58 (NEXT18) verdicts from its own primary
	// probe above: h58_census candidate = ran, h58 no-surface
	// skip = skipped — census counts alone never mint ran.
	emitPackVerdicts([]string{"H07", "H11", "H15", "H20", "H21", "H27", "H28", "H29", "H30", "H31", "H32", "H33", "H34", "H35", "H42", "H43", "H47", "H48", "H49", "H50", "H52", "H55", "H56", "H57", "H58", "H59"},
		map[string]string{
			"H07": "h07_ssrf", "H21": "h21_privacy", "H11": "h11_websocket",
			"H15": "h15_oauth", "H27": "h27_wasm", "H28": "h28_a2a",
			"H31": "h31_tenant", "H33": "h33_passkey", "H34": "h34_mobile",
			"H35": "h35_ci", "H20": "h20_iac", "H32": "h32_dns",
			"H42": "h42_specdrift", "H43": "h43_egress", "H56": "h56_liveuser",
			"H57": "h57_lite", "H58": "h58_census",
		}, out, skips)
	{
		h43n := 0
		for _, cd := range out {
			if cd.Module == "h43_egress" {
				h43n++
			}
		}
		emitHunter("H54", 0, true, 0, "shares H43 egress block - rows counted once under H43, not double-counted here (phase374 H54)")
	}
	return out, skips
}

func hasStaging(s *core.Scope) bool {
	// phase374 H56: segment match - backstage.example.com is
	// not a staging host.
	for _, h := range s.InScope {
		for _, seg := range strings.FieldsFunc(strings.ToLower(h), func(r rune) bool {
			return r == '.' || r == '-' || r == '_'
		}) {
			if seg == "staging" || seg == "stage" || seg == "stg" || seg == "dev" || seg == "test" {
				return true
			}
		}
	}
	return false
}

// totalMemMB reads /proc/meminfo (Linux VM). 0 = unknown.
func totalMemMB() int {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			var kb int
			fmt.Sscanf(line, "MemTotal: %d kB", &kb)
			return kb / 1024
		}
	}
	return 0
}
