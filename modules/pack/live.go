package pack

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"shikari/core"
	"shikari/discovery"
)

// RunLive executes the live-probe hunters (GET only, rate-limited).
// baseURL is https://<target>. It returns candidates and a list of
// skip notes (hunter: reason) for hunters that could not run.
func RunLive(c *core.Client, inv discovery.Inventory, baseURL string) ([]core.Candidate, []string) {
	return RunLiveOpts(c, inv, baseURL, false)
}

// RunLiveOpts is RunLive with options. skipH16 omits the H16
// client-side taint section: the hunt runs the dedicated
// h16_clientside module separately, and running both emits every
// H16 candidate twice under the same EV-H16-* IDs (r8: 110 rows /
// 90 distinct IDs, the 15 h16_clientside rows byte-identical).
// A standalone pack-live run keeps skipH16=false, so its H16
// coverage is unchanged.
func RunLiveOpts(c *core.Client, inv discovery.Inventory, baseURL string, skipH16 bool) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0

	// H04 NextHunt - Next.js fingerprint + Server Actions surface.
	// Remaining-B: status-gated, marker-graded. Batch16: inventory
	// arm (_next rows are strong evidence when the base page is a
	// marketing/auth-wall/subpath app - base-only starved it),
	// auth-wall base = inconclusive not no-surface.
	{
		invRows, invSample := nextInventorySurface(inv)
		res, err := c.Get(baseURL + "/")
		strong, weak, buildID := []string{}, []string{}, ""
		status := 0
		if err == nil && res != nil {
			status = res.Status
			strong, weak, buildID = nextMarkers(res.Body, res.Headers.Get)
		}
		baseHit := err == nil && status >= 200 && status < 400 && (len(strong) >= 1 || len(weak) >= 2)
		if baseHit || invRows > 0 {
			n++
			proof := "Markers seen: strong=[" + strings.Join(strong, ",") + "] weak=[" + strings.Join(weak, ",") + "]"
			if buildID != "" {
				proof += " buildId=" + buildID
			}
			if invRows > 0 {
				proof += fmt.Sprintf(" inventory _next rows=%d (e.g. %s)", invRows, invSample)
			}
			proof += ". RSC endpoints, Server Actions and /_next/data routes are the test surface (chunk/action inventory via H02/H16); no version or action was exploited. Info presence note only."
			out = append(out, cand(mkID("H04", n), "h04_nexthunt",
				"Next.js app detected - RSC/Server Actions surface present (note)",
				baseURL+"/", "Info", "Low", "OWASP:2025 A05", "CWE-200", proof))
		} else if err != nil {
			skips = append(skips, "h04: base GET failed: "+core.Redact(err.Error())+" and no _next inventory rows (inconclusive)")
		} else if status == 401 || status == 403 {
			skips = append(skips, fmt.Sprintf("h04: base response auth-walled (status %d), no _next inventory rows - inconclusive, not no-surface", status))
		} else {
			skips = append(skips, "h04: no Next.js marker set on base response and no _next inventory rows (no-surface)")
		}
	}

	// H09 JWT/Session Lab - Set-Cookie flags on the base response.
	// Batch14: attributes are parsed (a VALUE containing "secure"
	// is not the Secure attribute), only session-shaped cookie
	// names are flagged (analytics cookies were Low/Medium noise),
	// SameSite=None without Secure is named, and a JWT-shaped
	// cookie value gets an identification note (alg/kid/jku
	// presence; acceptance is never claimed or probed).
	if res, err := c.Get(baseURL + "/"); err == nil {
		cookies := res.Headers["Set-Cookie"]
		if len(cookies) == 0 {
			skips = append(skips, "h09: no Set-Cookie on base response (no-surface; login-response cookies are a manual/session check)")
		}
		seenCookie := map[string]bool{}
		h09Notes := 0
		for _, sc := range cookies {
			name, value, attrs := parseSetCookieAttrs(sc)
			if name == "" || seenCookie[strings.ToLower(name)] {
				continue
			}
			seenCookie[strings.ToLower(name)] = true
			if jwtNote := jwtHeaderNote(value); jwtNote != "" && h09Notes < 10 {
				h09Notes++
				n++
				out = append(out, cand(mkID("H09", n), "h09_session",
					fmt.Sprintf("JWT-shaped cookie %q present (identification note)", name),
					baseURL+"/", "Info", "Low", "OWASP:2025 A07", "CWE-614",
					jwtNote+". Token value withheld; no token was forged or replayed."))
			}
			if !sessionCookieNamePack(name) {
				continue
			}
			var missing []string
			if _, ok := attrs["secure"]; !ok && strings.HasPrefix(strings.ToLower(baseURL), "https://") {
				missing = append(missing, "Secure")
			}
			if _, ok := attrs["httponly"]; !ok {
				missing = append(missing, "HttpOnly")
			}
			sameSite, hasSameSite := attrs["samesite"]
			if !hasSameSite {
				missing = append(missing, "SameSite")
			} else if strings.EqualFold(sameSite, "none") {
				if _, ok := attrs["secure"]; !ok {
					missing = append(missing, "Secure (required with SameSite=None)")
				} else {
					missing = append(missing, "SameSite restriction (None = cross-site by design)")
				}
			}
			if len(missing) > 0 && h09Notes < 10 {
				h09Notes++
				n++
				out = append(out, cand(mkID("H09", n), "h09_session",
					fmt.Sprintf("Session cookie %q missing flags: %s (candidate)", name, strings.Join(missing, ", ")),
					baseURL+"/", "Low", "Low", "OWASP:2025 A07", "CWE-614",
					fmt.Sprintf("Set-Cookie %q lacks %s (attributes parsed, value withheld). Confirm the cookie carries the session before reporting; a missing SameSite defaults to Lax in modern browsers, so impact needs the cross-site flow shown.", name, strings.Join(missing, ", "))))
			}
		}
	} else {
		skips = append(skips, "h09: base GET failed: "+core.Redact(err.Error()))
	}

	// H10 Version Diff - Remaining-B direction fix. The old logic
	// seeded on v1 and flagged v2/beta answering differently (the
	// NEW version being alive, normally intended) at Low/Medium.
	// Now: group versioned endpoints by template, newest seen is
	// the reference; OLDER siblings answering 200 with a different
	// normalised shape are the candidate (Info mere-alive; Low
	// only when the newest requires auth 401/403 and the old
	// answers guest 200 - an authz drop). A newer-than-inventory
	// version is an Info stale-inventory note. A nonexistent-
	// version control kills catch-all hosts; login/soft-404 bodies
	// never mint. Guest GET only, capped, denominator named.
	{
		type verGroup struct {
			template string
			byVer    map[int]discovery.Endpoint
			beta     *discovery.Endpoint
		}
		groups := map[string]*verGroup{}
		var groupOrder []string
		for _, ep := range inv.Endpoints {
			tmpl, ver, _ := versionOfPath(ep.Path)
			if ver < 0 {
				continue
			}
			g := groups[tmpl]
			if g == nil {
				g = &verGroup{template: tmpl, byVer: map[int]discovery.Endpoint{}}
				groups[tmpl] = g
				groupOrder = append(groupOrder, tmpl)
			}
			if ver == 0 {
				epCopy := ep
				g.beta = &epCopy
			} else if _, ok := g.byVer[ver]; !ok {
				g.byVer[ver] = ep
			}
		}
		if len(groupOrder) == 0 {
			skips = append(skips, "h10: no versioned endpoint (vN/beta/legacy segment) in inventory (no-surface)")
		}
		checkedGroups := 0
		for _, tmpl := range groupOrder {
			if checkedGroups >= 10 {
				skips = append(skips, "h10: version groups capped at 10 of "+fmt.Sprint(len(groupOrder)))
				break
			}
			checkedGroups++
			g := groups[tmpl]
			newest := 0
			for v := range g.byVer {
				if v > newest {
					newest = v
				}
			}
			var refEP discovery.Endpoint
			var refLabel string
			if newest > 0 {
				refEP = g.byVer[newest]
				refLabel = fmt.Sprintf("v%d", newest)
			} else if g.beta != nil {
				refEP = *g.beta
				refLabel = "beta"
			} else {
				continue
			}
			ref, err := c.Get(refEP.URL)
			if err != nil || ref == nil {
				continue
			}
			// Catch-all control: nonexistent version must not
			// answer the same normalised body as a variant.
			controlBody := ""
			if ctrl, cerr := c.Get(replaceVersionSegment(refEP.URL, "v987")); cerr == nil && ctrl != nil && ctrl.Status == 200 {
				controlBody = normalizeVersionBody(ctrl.Body)
			}
			type variant struct {
				label, url string
				older      bool
			}
			var variants []variant
			for v := newest - 1; v >= 1 && len(variants) < 3; v-- {
				variants = append(variants, variant{fmt.Sprintf("v%d", v), replaceVersionSegment(refEP.URL, fmt.Sprintf("v%d", v)), true})
			}
			if newest > 0 && g.beta == nil {
				variants = append(variants, variant{"beta", replaceVersionSegment(refEP.URL, "beta"), true})
			}
			if newest > 0 {
				variants = append(variants, variant{fmt.Sprintf("v%d", newest+1), replaceVersionSegment(refEP.URL, fmt.Sprintf("v%d", newest+1)), false})
			}
			for _, va := range variants {
				res, err := c.Get(va.url)
				if err != nil || res == nil || res.Status != 200 {
					continue
				}
				if loginOrSoft404(res.Status, res.Body) {
					continue
				}
				norm := normalizeVersionBody(res.Body)
				if controlBody != "" && norm == controlBody {
					continue // catch-all host
				}
				if ref.Status == 200 && norm == normalizeVersionBody(ref.Body) {
					continue // same handler/shape as reference
				}
				n++
				if va.older {
					sev, conf := "Info", "Low"
					note := "mere old-version-alive is an Info note; weaker authz/fields unproven"
					if ref.Status == 401 || ref.Status == 403 {
						sev, conf = "Low", "Medium"
						note = "authz drop: newest requires auth, old answers guest 200"
					}
					out = append(out, cand(mkID("H10", n), "h10_versiondiff",
						fmt.Sprintf("Old API version %s alive beside %s (%s)", va.label, refLabel, tmpl),
						va.url, sev, conf, "OWASP:2025 A05", "CWE-200",
						fmt.Sprintf("Guest GET %s (%s) answers 200 with a different normalised shape than %s (status %d); nonexistent-version control differs; %s. Confirm with own test-a session differential before reporting.", va.label, va.url, refLabel, ref.Status, note)))
				} else {
					out = append(out, cand(mkID("H10", n), "h10_versiondiff",
						fmt.Sprintf("Newer API version %s exists beyond inventory %s (%s) - stale inventory note", va.label, refLabel, tmpl),
						va.url, "Info", "Low", "OWASP:2025 A05", "CWE-200",
						"Newer version answering is normally intended; note only so discovery re-runs against it. No weakness claimed."))
				}
			}
		}
	}

	// H13 Cache Hunter + H14 Smuggling (header observation) + H19 Edge
	// + H23 Deception — one pass over inventory endpoints (cap 20).
	// H19 fires once per host, not per endpoint (edge header noise).
	edgeSeen := map[string]bool{}
	h13Seen := map[string]bool{}
	checked := 0
	for _, ep := range inv.Endpoints {
		if checked >= 20 {
			break
		}
		res, err := c.Get(ep.URL)
		if err != nil {
			continue
		}
		checked++
		cc := strings.ToLower(res.Headers.Get("Cache-Control"))
		if strings.Contains(cc, "public") && len(res.Headers["Set-Cookie"]) > 0 && !h13Seen[ep.Subdomain] {
			h13Seen[ep.Subdomain] = true
			n++
			out = append(out, cand(mkID("H13", n), "h13_cache",
				"Cacheable response sets a cookie (cache deception surface, candidate)",
				ep.URL, "Low", "Low", "OWASP:2025 A05", "CWE-524",
				"Response has Cache-Control: public AND Set-Cookie. A shared cache could store a session-dependent response; confirm with a second-role fetch before reporting. First matching endpoint on this host; other endpoints with the same headers are the same condition, not separate findings."))
		}
		if (res.Headers.Get("X-Vercel-Edge") != "" || res.Headers.Get("Cf-Ray") != "") && !edgeSeen[ep.Subdomain] {
			edgeSeen[ep.Subdomain] = true
			n++
			out = append(out, cand(mkID("H19", n), "h19_edge",
				"Edge/serverless header present — edge-origin surface (note)",
				ep.URL, "Info", "Low", "OWASP:2025 A05", "CWE-200",
				"Response carries an edge header. Edge functions are the origin surface; no edge bypass was tested."))
		}
		if res.Status == 200 && res.BodyLength < 10 {
			n++
			out = append(out, cand(mkID("H23", n), "h23_deception",
				"Endpoint answers 200 with a near-empty body (possible decoy, note)",
				ep.URL, "Info", "Low", "OWASP:2025 A05", "CWE-200",
				"200 with <10 bytes of body. Labelled as a possible decoy/honeypot; do not treat as a finding."))
		}
	}
	// H14 via raw TCP: Go's transport strips Transfer-Encoding, so a
	// raw HEAD is the only honest observation.
	if te, cl, err := rawHEADHeaders(baseURL); err == nil {
		if te && cl {
			n++
			out = append(out, cand(mkID("H14", n), "h14_smuggling",
				"Response carries both Transfer-Encoding and Content-Length (candidate)",
				baseURL+"/", "Low", "Low", "OWASP:2025 A05", "CWE-444",
				"Raw HEAD shows both TE and CL headers. Timing-based smuggling confirmation needs a Twin + approval; this is a header observation only."))
		}
	} else {
		skips = append(skips, "h14: raw HEAD failed: "+core.Redact(err.Error()))
	}

	// H25 PWA/Service Worker — /sw.js and /service-worker.js.
	// Hunters lane (2026-11-27): a dead base used to silently
	// report done-0 here; record the skip when no fetch works.
	swOK := false
	for _, sw := range []string{"/sw.js", "/service-worker.js"} {
		if res, err := c.Get(baseURL + sw); err == nil {
			swOK = true
			if res.Status == 200 {
				n++
				out = append(out, cand(mkID("H25", n), "h25_pwa",
					fmt.Sprintf("Service worker present at %s (surface, note)", sw),
					baseURL+sw, "Info", "Low", "OWASP:2025 A05", "CWE-200",
					"Service worker file is fetchable. Check its scope (/) and whether it caches authenticated responses before reporting anything."))
			}
		}
	}
	if !swOK {
		skips = append(skips, "h25: base GET failed - service-worker check skipped")
	}

	// H26 Extension - extension-manifest permissions (GET, safe).
	// Batch14: a PWA manifest is not an extension manifest, and
	// only broad permissions/host patterns are noted (the old
	// check flagged any "permissions" array, including benign
	// ones, and stayed silent on 404/invalid JSON). Inventory
	// manifest URLs are checked too, deduped and capped.
	{
		manifestURLs := []string{baseURL + "/manifest.json"}
		seenManifest := map[string]bool{manifestURLs[0]: true}
		for _, ep := range inv.Endpoints {
			if strings.HasSuffix(strings.ToLower(ep.Path), "/manifest.json") && !seenManifest[ep.URL] {
				seenManifest[ep.URL] = true
				manifestURLs = append(manifestURLs, ep.URL)
			}
			if len(manifestURLs) >= 5 {
				break
			}
		}
		h26Checked, h26PWA := 0, 0
		for _, mURL := range manifestURLs {
			res, err := c.Get(mURL)
			if err != nil {
				skips = append(skips, "h26: manifest GET failed: "+core.Redact(err.Error()))
				continue
			}
			if res.Status != 200 {
				continue
			}
			h26Checked++
			broad, isExt, isPWA := extensionManifestFindings(res.Body)
			if isPWA {
				h26PWA++
				continue
			}
			if isExt && len(broad) > 0 {
				n++
				out = append(out, cand(mkID("H26", n), "h26_extension",
					fmt.Sprintf("Extension manifest declares broad permissions: %s (note)", strings.Join(broad, ", ")),
					mURL, "Info", "Low", "OWASP:2025 A05", "CWE-200",
					"Extension manifest (manifest_version/host_permissions/content_scripts shape) declares broad permissions. Presence note only; nothing was installed and no permission was exercised."))
			}
		}
		if h26Checked == 0 {
			skips = append(skips, "h26: no manifest.json answered 200 (no-surface)")
		} else if h26PWA > 0 {
			skips = append(skips, fmt.Sprintf("h26: %d PWA manifest(s) seen - not an extension surface", h26PWA))
		}
	}

	// H16 Client-Side — source→sink taint over JS chunks (plan/20 fix).
	// Regex-only sink presence is NOT a candidate any more: only a
	// tainted (or unproven-variable) value reaching a sink is emitted.
	// Framework internals and constants are recorded in h16-trace.json.
	// Skipped when the hunt runs the dedicated h16_clientside module
	// (RunLiveOpts skipH16): running both emits every candidate twice
	// under the same EV-H16-* IDs (2026-12-03 defect (e)).
	if !skipH16 {
		h16Cands, traces := RunH16(c, inv, baseURL)
		out = append(out, h16Cands...)
		if len(traces) > 0 {
			if data, err := json.MarshalIndent(traces, "", "  "); err == nil {
				_ = os.WriteFile("h16-trace.json", data, 0o644)
			}
		}
	}
	// H22/H40 crypto inventory — JS chunk scan.
	chunks := FetchJSChunks(c, inv, 256)
	if len(chunks) > 0 {
		WriteCryptoInventory(".", chunks)
		WriteSBOM(".", chunks)
		_ = WriteJSCorpus(".", BuildJSCorpus(chunks, JSChunkUniverse(inv), 0, 0))
	}
	// Plan/84: one verdict per hunter in this pack, from what the
	// run actually produced (candidates by module slug, skips by
	// "hNN:" prefix). H18/H22/H40/H46/H53 write files, not
	// candidates - they ran iff JS chunks were fetched.
	// With skipH16, H16 is not a verdict of this pass at all: the
	// dedicated h16_clientside module owns it, and reporting it
	// here as done-0 would claim a run that never happened.
	verdictIDs := []string{"H04", "H09", "H10", "H13", "H14", "H19", "H23", "H25", "H26"}
	if !skipH16 {
		verdictIDs = append(verdictIDs, "H16")
	}
	emitPackVerdicts(verdictIDs,
		map[string]string{
			"H04": "h04_nexthunt", "H09": "h09_session", "H10": "h10_versiondiff",
			"H13": "h13_cache", "H14": "h14_smuggling", "H19": "h19_edge",
			"H23": "h23_deception", "H25": "h25_pwa", "H26": "h26_extension",
			"H16": "h16_clientside",
		}, out, skips)
	for _, id := range []string{"H18", "H22", "H40", "H46", "H53"} {
		if len(chunks) > 0 {
			emitHunter(id, 0, true, 0, "JS chunk pass ran - crypto inventory + SBOM written")
		} else {
			emitHunter(id, 0, false, 0, "no JS chunks fetched - crypto inventory + SBOM skipped")
		}
	}
	return out, skips
}

// RunH16 runs the h16 client-side hunter: fetch JS chunks, run
// source→sink taint analysis, and return candidates (tainted sinks
// only) plus the full trace (every occurrence, all verdicts).
func RunH16(c *core.Client, inv discovery.Inventory, baseURL string) ([]core.Candidate, []TaintResult) {
	var out []core.Candidate
	var traces []TaintResult
	n := 0
	// Cap 20, not 10: the homepage loads 18 chunks and the taint
	// verdict is only complete when every chunk is traced (plan/22).
	chunks := FetchJSChunks(c, inv, 256)
	for _, ch := range chunks {
		results := TaintTrace(ch.Body, ch.URL)
		traces = append(traces, results...)
		for _, r := range results {
			if r.Verdict != TaintCandidate {
				continue
			}
			n++
			conf := "Medium"
			marker := "taint:proven"
			if r.Source == "unproven variable" {
				conf = "Low"
				marker = "taint:unproven"
			}
			out = append(out, cand(mkID("H16", n), "h16_clientside",
				fmt.Sprintf("Tainted DOM sink %q in JS bundle (candidate)", r.Sink),
				ch.URL, "Low", conf, "OWASP:2025 A03", "CWE-79",
				fmt.Sprintf("Taint path: %s. %s [%s] Confirm with a live DOM trace before reporting — a sink is not an XSS by itself.", r.TaintPath, r.Reason, marker)))
		}
	}
	if traces == nil {
		traces = []TaintResult{}
	}
	return out, traces
}

// rawHEADHeaders performs a raw TCP HEAD and reports whether the
// response carried Transfer-Encoding and Content-Length.
func rawHEADHeaders(rawURL string) (te, cl bool, err error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, false, err
	}
	if u.Scheme != "http" {
		return false, false, fmt.Errorf("h14 raw HEAD: http only in Wave 5")
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	conn, err := net.DialTimeout("tcp", host, 5*time.Second)
	if err != nil {
		return false, false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", u.Host)
	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "transfer-encoding:") {
			te = true
		}
		if strings.HasPrefix(lower, "content-length:") {
			cl = true
		}
	}
	return te, cl, nil
}
