package multiflow

// ScanVariants is the ffuf/arjun/nuclei/dalfox job-driven
// variant table (multiflow batch-1 lane B): every seeded flow
// for the four tools, counted distinct from the seed sources:
//
//	tools/flowrouting.go          11 (ffuf 3, arjun 2, nuclei 3, dalfox 3)
//	tools/flowrouting_seed_laneA   5 (arjun f3/f4/f5, ffuf f2/f3)
//	tools/flowrouting_seed_laneBD 10 (dalfox f2/f3/f6, nuclei f4/f5/f6,
//	                                  arjun fb1/fb2/fb3/fb4)
//	total                         26 distinct FlowIDs, no duplicates
//
// Gates are copied from the seed rows exactly: auto stays auto,
// approve:payloads stays approve:payloads, and the stored-XSS
// write (dalfox.f3-stored-flow) stays approve:exploit -- never
// auto, never downgraded to payloads. TriggerKinds start from
// the seed precondition signals; Match narrows on payload attrs
// a prior result established (tech fingerprint, ranked param,
// own session, OAST readiness), so a variant runs because a
// result asked for it, not because the tool exists. Where the
// worklist's OR-trigger cannot express an AND (blind XSS needs
// stored surface AND oast.ready), the second fact is a Match
// attr the signal producer stamps only when it is true.
//
// This table is data only: argv_scan.go builds the argv,
// multiflow_signals_scan.go (main package) produces the
// signals, and wiring into the hunt checkpoints is a later
// lane -- nothing here executes by itself.

func attrEq(key, want string) func(Signal) bool {
	return func(s Signal) bool { return s.Attrs[key] == want }
}

func attrSet(key string) func(Signal) bool {
	return func(s Signal) bool { return s.Attrs[key] != "" }
}

func attrAll(pairs ...string) func(Signal) bool {
	return func(s Signal) bool {
		for i := 0; i+1 < len(pairs); i += 2 {
			if pairs[i+1] == "*" {
				if s.Attrs[pairs[i]] == "" {
					return false
				}
				continue
			}
			if s.Attrs[pairs[i]] != pairs[i+1] {
				return false
			}
		}
		return true
	}
}

// ScanVariants returns the 26-variant scan table. A fresh slice
// (and fresh Match closures) per call, like NmapVariants.
func ScanVariants() []Variant {
	return []Variant{
		// ---- ffuf (5) -------------------------------------
		{
			FlowID: "ffuf.content-precision", Tool: "ffuf",
			TriggerKinds: []string{"host.live"},
			Match:        attrSet("tech"),
			Produces:     []string{"candidate:exposed-path", "endpoint.selected"},
			MaxJobs:      20, Cost: 5, Priority: 30,
			ArgvShape:   "ffuf -u <base>/FUZZ -w <stack-wordlist> -mc 200,301,302,403 -ac -rate <r>",
			TriggerNote: "live host WITH tech fingerprint: wordlist is stack-matched, not generic; no tech, no precision claim",
		},
		{
			FlowID: "ffuf.f2-extension-pass", Tool: "ffuf",
			TriggerKinds: []string{"host.live"},
			Match:        attrSet("extensions"),
			Produces:     []string{"candidate:exposed-path"},
			MaxJobs:      20, Cost: 3, Priority: 25,
			ArgvShape:   "ffuf -u <base>/FUZZ -w <wordlist> -e <observed-extensions> -ac -rate <r>",
			TriggerNote: "extensions observed in inventory paths (e.g. .php) -- stack evidence only, never a guessed extension set",
		},
		{
			FlowID: "ffuf.f3-recursive", Tool: "ffuf",
			TriggerKinds: []string{"endpoint.selected"},
			Match:        attrEq("recursive", "true"),
			Produces:     []string{"candidate:exposed-path", "endpoint.selected"},
			MaxJobs:      10, Cost: 5, Priority: 20,
			ArgvShape:   "ffuf -u <dir>/FUZZ -w <wordlist> -recursion -recursion-depth 2 -ac -rate <r>",
			TriggerNote: "a discovered directory-like endpoint earns bounded recursion into itself, not the whole host again",
		},
		{
			FlowID: "ffuf.vhost", Tool: "ffuf",
			TriggerKinds: []string{"host.live"},
			Match:        attrEq("vhost", "candidate"),
			Produces:     []string{"host.live"},
			MaxJobs:      5, Cost: 3, Priority: 15,
			ArgvShape:   "ffuf -u <base> -H 'Host: FUZZ.<domain>' -w <vhost-wordlist> -ac -rate <r>",
			TriggerNote: "more than one in-scope host/subdomain observed: vhost space is real for this target, random-vhost control via -ac",
		},
		{
			FlowID: "ffuf.param-fuzz", Tool: "ffuf",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.param:any"},
			Produces:     []string{"candidate:param-behaviour"},
			MaxJobs:      20, Cost: 3, Priority: 35,
			ArgvShape:   "ffuf -u <url?param=FUZZ> -w <value-wordlist> -s -json -rate <r> (no -ac: echo calibration filters all, next10)",
			TriggerNote: "endpoint with a real parameter; value fuzzing sends payloads, so approve:payloads",
		},

		// ---- arjun (9) ------------------------------------
		{
			FlowID: "arjun.hidden-params", Tool: "arjun",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.selected"},
			Produces:     []string{"candidate:hidden-param", "endpoint.param:any"},
			MaxJobs:      20, Cost: 5, Priority: 30,
			ArgvShape:   "arjun -u <url> -oJ <out> -t 1 --rate-limit <r> --disable-redirects",
			TriggerNote: "selected endpoint, plain hidden-param mining (chunk anomaly)",
		},
		{
			FlowID: "arjun.json-body-params", Tool: "arjun",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"surface.api"},
			Match:        attrEq("json", "true"),
			Produces:     []string{"candidate:hidden-param"},
			MaxJobs:      20, Cost: 5, Priority: 35,
			ArgvShape:   "arjun -u <api-url> -m JSON -oJ <out> --rate-limit <r>",
			TriggerNote: "API surface with observed JSON body fields: mine the JSON body, not the query string",
		},
		{
			FlowID: "arjun.f3-import-mode", Tool: "arjun",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.selected"},
			Match:        attrSet("import_file"),
			Produces:     []string{"candidate:hidden-param"},
			MaxJobs:      5, Cost: 5, Priority: 20,
			ArgvShape:   "arjun -i <import-file> -oJ <out> --rate-limit <r>",
			TriggerNote: "staged import file exists (staged-manifest kind arjun-import, hash-verified; execution scope-guards every URL line)",
		},
		{
			FlowID: "arjun.f4-passive", Tool: "arjun",
			TriggerKinds: []string{"endpoint.selected"},
			Match:        attrEq("passive", "true"),
			Produces:     []string{"candidate:hidden-param"},
			MaxJobs:      20, Cost: 1, Priority: 25,
			ArgvShape:   "arjun -u <url> -m GET -w <small-wordlist> -oJ <out> --rate-limit <r>",
			TriggerNote: "endpoint came from a passive source (wayback/gau class): auto gate per seed, small wordlist only",
		},
		{
			FlowID: "arjun.f5-stable", Tool: "arjun",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.selected"},
			Match:        attrEq("stable", "true"),
			Produces:     []string{"candidate:hidden-param"},
			MaxJobs:      10, Cost: 8, Priority: 28,
			ArgvShape:   "arjun -u <url> --stable -oJ <out> --rate-limit <r>",
			TriggerNote: "baseline stability verdict: endpoint seen by 2+ distinct sources, host status 200, no 429 candidate (stable_evidence attr carries the proof)",
		},
		{
			FlowID: "arjun.fb1-ranked-get-flow", Tool: "arjun",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.selected"},
			Match:        attrAll("ranked", "true", "method", "GET"),
			Produces:     []string{"candidate:hidden-param", "endpoint.param:any"},
			Supersedes:   []string{"arjun.hidden-params"},
			MaxJobs:      20, Cost: 5, Priority: 40,
			ArgvShape:   "arjun -u <url> -m GET -w <ranked-wordlist> -oJ <out> --rate-limit <r>",
			TriggerNote: "ranked GET endpoint (params/api/auth evidence): ranked wordlist run supersedes the plain run on that endpoint",
		},
		{
			FlowID: "arjun.fb2-post-json-flow", Tool: "arjun",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"surface.api"},
			Match:        attrEq("method_class", "write"),
			Produces:     []string{"candidate:hidden-param"},
			MaxJobs:      20, Cost: 5, Priority: 38,
			ArgvShape:   "arjun -u <api-url> -m POST -oJ <out> --rate-limit <r>",
			TriggerNote: "write-method API endpoint (POST/PUT/PATCH observed): body param mining, distinct from JSON-field mining",
		},
		{
			FlowID: "arjun.fb3-authenticated-flow", Tool: "arjun",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.selected"},
			Match:        attrEq("auth", "true"),
			Produces:     []string{"candidate:hidden-param"},
			MaxJobs:      20, Cost: 5, Priority: 36,
			ArgvShape:   "arjun -u <url> --headers <own-session-header-file> -oJ <out> --rate-limit <r>",
			TriggerNote: "endpoint observed behind own-account auth (auth flag / auth roles): own session only, header from attrs, never invented",
		},
		{
			FlowID: "arjun.fb4-chunk-retry-flow", Tool: "arjun",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.selected"},
			Match:        attrEq("chunk", "large"),
			Produces:     []string{"candidate:hidden-param"},
			MaxJobs:      10, Cost: 8, Priority: 22,
			ArgvShape:   "arjun -u <url> --chunk-size <small> -oJ <out> --rate-limit <r>",
			TriggerNote: "large known param set: chunk anomaly likely, retry with a small chunk size instead of repeating the same run",
		},

		// ---- nuclei (6) -----------------------------------
		{
			FlowID: "nuclei.tech-shard", Tool: "nuclei",
			TriggerKinds: []string{"host.live"},
			Match:        attrSet("tech"),
			Produces:     []string{"candidate:template-match"},
			MaxJobs:      20, Cost: 8, Priority: 35,
			ArgvShape:   "nuclei -u <url> -t <ledger-shard-list> -o <out> -tags <tech> -etags intrusive,dos,fuzz,bruteforce,default-login -rate-limit <r>",
			TriggerNote: "tech fingerprint observed: shard routed by that tech, intrusive classes excluded on the auto gate",
		},
		{
			FlowID: "nuclei.exposure-shard", Tool: "nuclei",
			TriggerKinds: []string{"host.live"},
			Produces:     []string{"candidate:exposure", "candidate:template-match"},
			MaxJobs:      20, Cost: 5, Priority: 30,
			ArgvShape:   "nuclei -u <url> -t <ledger-shard-list> -o <out> -severity info,low,medium -etags intrusive,dos,fuzz,bruteforce,default-login -rate-limit <r>",
			TriggerNote: "every live host gets the exposure/misconfig shard, info severity split from the tech shard",
		},
		{
			FlowID: "nuclei.dast-fuzz", Tool: "nuclei",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.param:any"},
			Produces:     []string{"candidate:dast-match", "candidate:template-match"},
			MaxJobs:      20, Cost: 8, Priority: 40,
			ArgvShape:   "nuclei -u <param-url> -t <ledger-shard-list> -o <out> -dast -rate-limit <r<=2>",
			TriggerNote: "ranked param endpoint: DAST/fuzz templates send payloads, approve:payloads and rate capped at 2",
		},
		{
			FlowID: "nuclei.f4-oast-shard", Tool: "nuclei",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"host.live"},
			Match:        attrEq("oast", "ready"),
			Produces:     []string{"candidate:template-match", "candidate:oast-callback"},
			MaxJobs:      10, Cost: 8, Priority: 32,
			ArgvShape:   "nuclei -u <url> -t <ledger-shard-list> -o <out> -interactsh-server <own-oast> -rate-limit <r>",
			TriggerNote: "host live AND own OAST ready (seed: host.live+oast.ready): interactsh templates only against the own collaborator",
		},
		{
			FlowID: "nuclei.f5-authenticated-shard", Tool: "nuclei",
			TriggerKinds: []string{"host.live"},
			Match:        attrEq("session", "own"),
			Produces:     []string{"candidate:template-match"},
			MaxJobs:      10, Cost: 8, Priority: 33,
			ArgvShape:   "nuclei -u <url> -t <ledger-shard-list> -o <out> -H <own-session-header> -etags intrusive,dos,fuzz,bruteforce,default-login -rate-limit <r>",
			TriggerNote: "live own session exists for this host: authenticated shard, own account only, header from attrs",
		},
		{
			FlowID: "nuclei.f6-reconfirm-single-template", Tool: "nuclei",
			TriggerKinds: []string{"candidate:template-match"},
			Produces:     []string{"candidate:template-match"},
			MaxJobs:      20, Cost: 1, Priority: 45,
			ArgvShape:   "nuclei -u <candidate-url> -t <single-template> -rate-limit <r>",
			TriggerNote: "a template already matched: reconfirm that single template on that URL, benign-control host is the consumer's job",
		},

		// ---- dalfox (6) -----------------------------------
		{
			FlowID: "dalfox.reflected-ranked", Tool: "dalfox",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.reflecting"},
			Produces:     []string{"candidate:xss"},
			MaxJobs:      20, Cost: 5, Priority: 40,
			ArgvShape:   "dalfox url <url> --context-aware -p <reflecting-param> --skip-discovery --delay <1000/r>",
			TriggerNote: "reflecting param proven by a prior result: context-aware scan pinned to that param",
		},
		{
			FlowID: "dalfox.blind-oast", Tool: "dalfox",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.stored-surface"},
			Match:        attrEq("oast", "ready"),
			Produces:     []string{"candidate:blind-xss", "candidate:oast-callback"},
			MaxJobs:      10, Cost: 5, Priority: 30,
			ArgvShape:   "dalfox url <stored-url> -b <own-oast-url> --delay <1000/r>",
			TriggerNote: "stored surface AND oast.ready (seed AND, encoded as Match attr): per-payload OAST token, own collaborator only",
		},
		{
			FlowID: "dalfox.dom-verify", Tool: "dalfox",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"candidate:xss"},
			Produces:     []string{"candidate:xss"},
			MaxJobs:      20, Cost: 3, Priority: 45,
			ArgvShape:   "dalfox url <candidate-url> --only-poc r --delay <1000/r> (headless verify hand-off)",
			TriggerNote: "XSS candidate exists: DOM execution verification hand-off, not another blind payload spray",
		},
		{
			FlowID: "dalfox.f2-raw-request-authenticated-flow", Tool: "dalfox",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.reflecting"},
			Match:        attrEq("session", "own"),
			Produces:     []string{"candidate:xss"},
			MaxJobs:      10, Cost: 5, Priority: 38,
			ArgvShape:   "dalfox url <url> -H <own-session-header> --context-aware --delay <1000/r>",
			TriggerNote: "reflecting surface behind own-account auth: raw authenticated flow, own session only",
		},
		{
			FlowID: "dalfox.f3-stored-flow", Tool: "dalfox",
			Gate:         "approve:exploit",
			TriggerKinds: []string{"endpoint.stored-surface"},
			Produces:     []string{"candidate:xss"},
			MaxJobs:      5, Cost: 8, Priority: 25,
			ArgvShape:   "dalfox url <stored-url> --data <form-body> --delay <1000/r>",
			TriggerNote: "stored flow is an exploit-adjacent WRITE on the target: approve:exploit exactly as seeded, auto never, payloads approval does not cover it; trigger narrowed from seed endpoint.reflecting to the stored surface it writes to",
		},
		{
			FlowID: "dalfox.f6-waf-evasion-flow", Tool: "dalfox",
			Gate:         "approve:payloads",
			TriggerKinds: []string{"endpoint.reflecting"},
			Match:        attrEq("waf", "true"),
			Produces:     []string{"candidate:xss"},
			MaxJobs:      10, Cost: 8, Priority: 28,
			ArgvShape:   "dalfox url <url> --waf-evasion --delay <1000/r>",
			TriggerNote: "WAF fingerprint observed on the host AND param reflects: evasion variant earns its run, otherwise plain reflected flow",
		},
	}
}
