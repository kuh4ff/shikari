package multiflow

// ReconVariants is the job-driven table for the four recon
// tools (subfinder, dnsx, httpx, katana): every seeded flow
// for these tools in tools/flowrouting.go +
// tools/flowrouting_seed_laneA.go, distinct-counted:
//
//	subfinder 5: passive-union, all-sources-deep,
//	  f3-recursive-zones, f4-source-targeted,
//	  f5-multi-root-estate
//	dnsx 5: resolve-gate, cname-takeover-map,
//	  f3-wildcard-detection, f4-record-sweep, f5-brute
//	httpx 5: live-fingerprint, auth-delta,
//	  f2-non-standard-web-ports, f3-redirect-mapping,
//	  f4-pivot-fingerprints
//	katana 5: standard-unauth, auth-recrawl, headless-spa,
//	  f4-js-deep, f5-known-files-sweep
//
// 20 distinct seeded flows, 20 variants, no dedup collapse.
// Gates mirror the seed (auto, except dnsx.f5-brute
// approve:bruteforce). The two own-session flows
// (httpx.auth-delta, katana.auth-recrawl) are seeded auto +
// Auth own-session; here that precondition is the gate
// "session:own" so a session-less hunt gets a named blocked
// record instead of a silent no-job or a fake run. The wire
// lane approves "session:own" only when live own sessions
// exist; BuildReconArgv additionally refuses auth argv
// without attrs session=own, and the session secret itself
// never enters argv (placeholder only, substituted by the
// runner at exec time, never ledgered).
//
// Triggers are prior-result shaped: thin yield widens
// subfinder, SPA surface goes headless, non-standard open
// ports re-probe httpx on exactly those ports, a resolved
// CNAME feeds the takeover map. Same input dedups via the
// signal fingerprint; a changed input (new port set, new
// CNAME set, new root set) is a new job.
func ReconVariants() []Variant {
	return []Variant{
		// ---- subfinder (5) ----
		{
			FlowID: "subfinder.passive-union", Tool: "subfinder",
			TriggerKinds: []string{"scope.root"},
			Match:        func(s Signal) bool { return s.Attrs["scope"] == "root" },
			Produces:     []string{"host.candidate"},
			MaxJobs:      5, Cost: 2, Priority: 60,
			ArgvShape:   "subfinder -d <root> -silent -json -rl <rate>",
			TriggerNote: "first move per in-scope root",
		},
		{
			FlowID: "subfinder.all-sources-deep", Tool: "subfinder",
			TriggerKinds: []string{"yield.thin"},
			Produces:     []string{"host.candidate"},
			Supersedes:   []string{"subfinder.passive-union", "subfinder.f4-source-targeted"},
			MaxJobs:      3, Cost: 5, Priority: 45,
			ArgvShape:   "subfinder -d <root> -all -silent -json -rl <rate>",
			TriggerNote: "prior yield thin (live surface, almost no endpoints): widen to all sources",
		},
		{
			FlowID: "subfinder.f3-recursive-zones", Tool: "subfinder",
			TriggerKinds: []string{"scope.root"},
			Match:        func(s Signal) bool { return s.Attrs["subzones"] == "true" },
			Produces:     []string{"host.candidate"},
			MaxJobs:      3, Cost: 4, Priority: 40,
			ArgvShape:   "subfinder -d <root> -recursive -silent -json -rl <rate>",
			TriggerNote: "observed host two+ labels under root: sub-zones suspected",
		},
		{
			FlowID: "subfinder.f4-source-targeted", Tool: "subfinder",
			TriggerKinds: []string{"scope.root"},
			Match:        func(s Signal) bool { return s.Attrs["sources"] != "" },
			Produces:     []string{"host.candidate"},
			MaxJobs:      3, Cost: 2, Priority: 35,
			ArgvShape:   "subfinder -d <root> -sources <csv> -silent -json -rl <rate>",
			TriggerNote: "quota tight / one source down; attrs sources from user-configured SHIKARI_SUBFINDER_SOURCES csv, never invented",
		},
		{
			FlowID: "subfinder.f5-multi-root-estate", Tool: "subfinder",
			TriggerKinds: []string{"scope.root"},
			Match:        func(s Signal) bool { return s.Attrs["scope"] == "multi" },
			Produces:     []string{"host.candidate"},
			Supersedes:   []string{"subfinder.passive-union"},
			MaxJobs:      2, Cost: 4, Priority: 55,
			ArgvShape:   "subfinder -d <root1,root2,...> -silent -json -rl <rate>",
			TriggerNote: "store holds in-scope hosts outside the primary root: one estate-wide pass",
		},
		// ---- dnsx (5) ----
		{
			FlowID: "dnsx.resolve-gate", Tool: "dnsx",
			TriggerKinds: []string{"host.candidate"},
			Match: func(s Signal) bool {
				return s.Attrs["scope"] != "root" && s.Attrs["resolved"] != "true"
			},
			Produces: []string{"host.resolved"},
			MaxJobs:  300, Cost: 1, Priority: 58,
			ArgvShape:   "dnsx -silent -json -a -aaaa -cname -rl <rate> (host on stdin)",
			TriggerNote: "candidate host not yet resolved; wildcard-filtered resolve gate",
		},
		{
			FlowID: "dnsx.cname-takeover-map", Tool: "dnsx",
			TriggerKinds: []string{"host.resolved"},
			Match:        func(s Signal) bool { return s.Attrs["cname"] != "" },
			Produces:     []string{"host.cname-map"},
			MaxJobs:      200, Cost: 1, Priority: 42,
			ArgvShape:   "dnsx -silent -json -cname -resp -rl <rate> (host on stdin)",
			TriggerNote: "resolved host carries a CNAME: retain chain for takeover lane H32",
		},
		{
			FlowID: "dnsx.f3-wildcard-detection", Tool: "dnsx",
			TriggerKinds: []string{"host.candidate"},
			Match:        func(s Signal) bool { return s.Attrs["scope"] == "root" },
			Produces:     []string{"host.wildcard"},
			MaxJobs:      5, Cost: 2, Priority: 57,
			ArgvShape:   "dnsx -d <root> -wd <root> -silent -json -a -rl <rate>",
			TriggerNote: "once per root before candidate results are trusted (wildcard control)",
		},
		{
			FlowID: "dnsx.f4-record-sweep", Tool: "dnsx",
			TriggerKinds: []string{"host.candidate"},
			Match:        func(s Signal) bool { return s.Attrs["scope"] == "root" },
			Produces:     []string{"host.records"},
			MaxJobs:      5, Cost: 2, Priority: 38,
			ArgvShape:   "dnsx -silent -json -mx -txt -ns -soa -srv -ptr -rl <rate> (apex on stdin)",
			TriggerNote: "apex record sweep (mail/txt/ns/soa/srv/ptr) once per root",
		},
		{
			FlowID: "dnsx.f5-brute", Tool: "dnsx",
			Gate:         "approve:bruteforce",
			TriggerKinds: []string{"host.candidate"},
			Match:        func(s Signal) bool { return s.Attrs["scope"] == "root" },
			Produces:     []string{"host.candidate"},
			MaxJobs:      2, Cost: 20, Priority: 20,
			ArgvShape:   "dnsx -d <root> -w <wordlist> -silent -json -a -aaaa -rl <rate>",
			TriggerNote: "approve-gated brute; wordlist stamps at execution from provision cache / SHIKARI_DNS_WORDLIST, argv refuses without it",
		},
		// ---- httpx (5) ----
		{
			FlowID: "httpx.live-fingerprint", Tool: "httpx",
			TriggerKinds: []string{"host.resolved"},
			Match:        func(s Signal) bool { return s.Attrs["live"] != "true" },
			Produces:     []string{"host.live"},
			MaxJobs:      300, Cost: 1, Priority: 52,
			ArgvShape:   "httpx -u https://<host>/ -silent -json -td -title -sc -cl -location -ws -rl <rate>",
			TriggerNote: "resolved but not yet probed live: live + tech fingerprint gate",
		},
		{
			FlowID: "httpx.auth-delta", Tool: "httpx",
			Gate:         "session:own",
			TriggerKinds: []string{"host.live"},
			Produces:     []string{"host.auth-delta"},
			MaxJobs:      100, Cost: 2, Priority: 36,
			ArgvShape:   "httpx -u <url> -H {{session-header}} -silent -json -td -title -sc -cl -rl <rate>",
			TriggerNote: "own-session probe vs unauth delta; session bina named blocked (gate session:own), secret never in argv",
		},
		{
			FlowID: "httpx.f2-non-standard-web-ports", Tool: "httpx",
			TriggerKinds: []string{"port.open"},
			Match: func(s Signal) bool {
				return s.Attrs["scope"] == "host" && s.Attrs["web"] == "nonstandard" &&
					s.Attrs["ports"] != ""
			},
			Produces: []string{"host.live"},
			MaxJobs:  100, Cost: 2, Priority: 48,
			ArgvShape:   "httpx -u https://<host>/ -p <nonstandard-port-csv> -silent -json -td -title -sc -rl <rate>",
			TriggerNote: "port.open set holds non-standard ports: probe exactly those (fingerprint = port set)",
		},
		{
			FlowID: "httpx.f3-redirect-mapping", Tool: "httpx",
			TriggerKinds: []string{"host.live"},
			Match:        func(s Signal) bool { return s.Attrs["redirect"] == "true" },
			Produces:     []string{"host.redirect-map"},
			MaxJobs:      100, Cost: 1, Priority: 34,
			ArgvShape:   "httpx -u <url> -fr -maxr 5 -location -silent -json -sc -rl <rate>",
			TriggerNote: "live host answered 3xx / off-host location: map the redirect chain",
		},
		{
			FlowID: "httpx.f4-pivot-fingerprints", Tool: "httpx",
			TriggerKinds: []string{"host.live"},
			Match:        func(s Signal) bool { return s.Attrs["pivot"] == "true" },
			Produces:     []string{"host.pivot"},
			MaxJobs:      50, Cost: 2, Priority: 32,
			ArgvShape:   "httpx -u <url> -favicon -jarm -cdn -asn -cname -silent -json -rl <rate>",
			TriggerNote: "selected live host (tech observed): favicon/jarm/cdn/asn pivot fingerprints",
		},
		// ---- katana (5) ----
		{
			FlowID: "katana.standard-unauth", Tool: "katana",
			TriggerKinds: []string{"host.live"},
			Produces:     []string{"url.corpus", "js.bundle"},
			MaxJobs:      50, Cost: 3, Priority: 44,
			ArgvShape:   "katana -u <url> -jsonl -silent -d 3 -jc -fs fqdn -rl <rate>",
			TriggerNote: "standard unauth crawl, fqdn scope, per live host",
		},
		{
			FlowID: "katana.auth-recrawl", Tool: "katana",
			Gate:         "session:own",
			TriggerKinds: []string{"host.interesting"},
			Produces:     []string{"url.corpus"},
			MaxJobs:      20, Cost: 4, Priority: 30,
			ArgvShape:   "katana -u <url> -H {{session-header}} -jsonl -silent -d 2 -jc -fs fqdn -rl <rate>",
			TriggerNote: "authenticated re-crawl, interesting host only; session bina named blocked, state-changing-link denylist is the runner control",
		},
		{
			FlowID: "katana.headless-spa", Tool: "katana",
			TriggerKinds: []string{"surface.spa"},
			Produces:     []string{"url.corpus", "js.bundle"},
			MaxJobs:      5, Cost: 5, Priority: 46,
			ArgvShape:   "katana -u <url> -headless -jsonl -silent -d 2 -jc -fs fqdn -rl <rate>",
			TriggerNote: "SPA surface (tech/shell shape): standard crawl yields ~0, go headless",
		},
		{
			FlowID: "katana.f4-js-deep", Tool: "katana",
			TriggerKinds: []string{"js.bundle"},
			Produces:     []string{"url.corpus"},
			Supersedes:   []string{"katana.standard-unauth"},
			MaxJobs:      20, Cost: 3, Priority: 40,
			ArgvShape:   "katana -u <url> -jsonl -silent -d 5 -jc -jsl -aff -fs fqdn -rl <rate>",
			TriggerNote: "JS bundles observed in corpus: deep JS crawl (jsluice + form fill) on that host",
		},
		{
			FlowID: "katana.f5-known-files-sweep", Tool: "katana",
			TriggerKinds: []string{"host.live"},
			Match:        func(s Signal) bool { return s.Attrs["knownfiles"] == "true" },
			Produces:     []string{"url.corpus"},
			MaxJobs:      50, Cost: 2, Priority: 28,
			ArgvShape:   "katana -u <url> -kf all -jsonl -silent -d 1 -fs fqdn -rl <rate>",
			TriggerNote: "live host answered 200: known-files sweep (robots/sitemap/.well-known)",
		},
	}
}
