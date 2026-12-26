package main

// Chain lane 2 execution stamping: the attrs no signal
// producer can prove, stamped at execution from provisioned
// data / user env / the live own-session set -- the same
// place output_file and oast already stamp
// (multiflowRunGenericJob). Nothing here downloads: consent
// fetch is `shikari provision fetch --yes` only, and a miss
// is a named argv-gap with that command in it, never a
// guessed path.
//
//   - wordlist (ffuf 5, arjun 2, dnsx.f5): user env override
//     first (SHIKARI_WEB_WORDLIST / SHIKARI_DNS_WORDLIST /
//     SHIKARI_PARAM_WORDLIST, existence-checked), else the
//     pinned SecLists cache file (SHA-256 re-verified by
//     core/provision on every resolve).
//   - template (nuclei 5 shard flows): SHIKARI_NUCLEI_TEMPLATES
//     user root first, else the pinned nuclei-templates
//     cache subset; dast flow points at dast/, http shards
//     at http/ with their own tag/severity filters.
//   - template-id (nuclei.f6): the candidate signal carries
//     an id ("wordpress-detect"), not a path -- resolved to
//     the one file under the templates root, or named miss.
//   - header (auth flows): the live own session's Cookie (or
//     Authorization) header for the job URL's host, from the
//     live-checked session set cmdHunt passes in. The value
//     rides argv only; the ledger argv is redacted
//     (multiflowRedactArgv) and signals never carry it.
//   - import_file (arjun.f3): every URL line in the staged
//     import file must be in scope before arjun launches --
//     arjun -i would otherwise probe whatever the file lists.

import (
	"net/url"
	"os"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/core/provision"
)

// multiflowWordlistEnv maps a provision wordlist key to the
// user env override that wins over the cache.
var multiflowWordlistEnv = map[string]string{
	provision.WordlistWebContent: "SHIKARI_WEB_WORDLIST",
	provision.WordlistDNS:        "SHIKARI_DNS_WORDLIST",
	provision.WordlistParams:     "SHIKARI_PARAM_WORDLIST",
}

func multiflowEnvFile(env string) string {
	p := strings.TrimSpace(os.Getenv(env))
	if p == "" {
		return ""
	}
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	return ""
}

// multiflowProvisionStamp fills wordlist/template attrs for
// one job. It returns a named blocked reason when the flow
// needs provisioned data that is not there, "" otherwise
// (including flows that need nothing).
func multiflowProvisionStamp(job *multiflow.Job) string {
	return multiflowProvisionStampIn("", nil, job)
}

// multiflowProvisionStampIn is multiflowProvisionStamp with
// the hunt runDir/scope for the corpus fallback below.
func multiflowProvisionStampIn(runDir string, s *core.Scope, job *multiflow.Job) string {
	if job.Attrs == nil {
		job.Attrs = map[string]string{}
	}
	if key, ok := provision.WordlistKeyForFlow(job.FlowID); ok && job.Attrs["wordlist"] == "" {
		if p := multiflowEnvFile(multiflowWordlistEnv[key]); p != "" {
			job.Attrs["wordlist"] = p
		} else if p, ok := provision.ResolveWordlist(key); ok {
			job.Attrs["wordlist"] = p
		} else if p := laneMResolveWordlist(key, runDir,
			laneMLoadCorpus(runDir, s), "", runDir != ""); p != "" {
			// Hunt-next7: hunt-derived corpus terms are not
			// provisioned data and need no download consent
			// -- bridge flows (feroxbuster/gobuster) already
			// ran on exactly this staged list via Lane M,
			// while tuned ffuf/arjun/dnsx hard-blocked
			// provision-missing on the same hunt surface.
			// Env/pinned cache still win; corpus terms are
			// only what this hunt observed, labelled in
			// attrs so the ledger never claims SecLists.
			job.Attrs["wordlist"] = p
			job.Attrs["wordlist_source"] = "corpus-derived"
		} else {
			return "argv-gap:provision-missing:" + job.FlowID + " needs wordlist (" + key +
				") -- run `shikari provision fetch --yes` (consent, pinned SHA-256) or set " +
				multiflowWordlistEnv[key]
		}
	}
	if _, ok := provision.TemplateShardForFlow(job.FlowID); ok && job.Attrs["template"] == "" {
		if root := strings.TrimSpace(os.Getenv("SHIKARI_NUCLEI_TEMPLATES")); root != "" {
			shard, _ := provision.TemplateShardForFlow(job.FlowID)
			p := root + string(os.PathSeparator) + shard
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				job.Attrs["template"] = p
			} else if st, err := os.Stat(root); err == nil && st.IsDir() {
				job.Attrs["template"] = root // flat user templates dir
			}
		}
		if job.Attrs["template"] == "" {
			if p, ok := provision.TemplateShardPath(job.FlowID); ok {
				job.Attrs["template"] = p
			} else {
				return "argv-gap:provision-missing:" + job.FlowID +
					" needs nuclei templates -- run `shikari provision fetch --yes` (consent, pinned SHA-256) or set SHIKARI_NUCLEI_TEMPLATES"
			}
		}
	}
	if job.FlowID == provision.F6Flow {
		id := job.Attrs["template"]
		if id == "" {
			return "argv-gap:provision-missing:" + job.FlowID +
				" needs template (candidate carried no template-id)"
		}
		root := strings.TrimSpace(os.Getenv("SHIKARI_NUCLEI_TEMPLATES"))
		if p, ok := provision.ResolveTemplateID(root, id); ok {
			job.Attrs["template"] = p
		} else {
			return "argv-gap:provision-missing:" + job.FlowID + " template-id " + id +
				" not found under templates root -- run `shikari provision fetch --yes` (consent, pinned SHA-256) or set SHIKARI_NUCLEI_TEMPLATES"
		}
	}
	return ""
}

// multiflowAuthFlows are the tuned flows whose argv carries
// an own-session header (placeholder or attrs header).
// Master-wave IDOR/AUTH lane: auth rides to every scan/recon
// flow whose argv builder accepts a session header, not only
// the five dedicated authenticated flows. Dedicated flows
// REQUIRE the header (named block without a session); the
// rest take it optionally - no session = unauthenticated run
// exactly as before, session captured = authenticated surface.
var multiflowAuthFlows = map[string]bool{
	"httpx.auth-delta": true, "katana.auth-recrawl": true,
	"arjun.fb3-authenticated-flow":             true,
	"nuclei.f5-authenticated-shard":            true,
	"dalfox.f2-raw-request-authenticated-flow": true,
	// optional-header flows (builder: scanHeaderOptional)
	"ffuf.content-precision": true, "ffuf.f2-extension-pass": true,
	"ffuf.f3-recursive":   true,
	"arjun.hidden-params": true, "arjun.json-body-params": true,
	"arjun.fb1-ranked-get-flow": true, "arjun.fb2-post-json-flow": true,
	"arjun.f5-stable":   true,
	"nuclei.tech-shard": true, "nuclei.exposure-shard": true,
	"nuclei.dast-fuzz": true, "nuclei.f4-oast-shard": true,
	"nuclei.f6-reconfirm-single-template": true,
	"dalfox.reflected-ranked":             true, "dalfox.blind-oast": true,
	"dalfox.dom-verify": true, "dalfox.f3-stored-flow": true,
	"dalfox.f6-waf-evasion-flow": true,
}

// multiflowSessionHeaderValue picks the header line for one
// job from the live-checked own sessions: first session that
// actually sends material to the job URL's host (domain/path
// filtered by core.Session), Cookie first, else a captured
// Authorization header. "" = no session proves this host;
// the caller blocks by name, never invents a header.
func multiflowSessionHeaderValue(job multiflow.Job, sessions []core.Session, s *core.Scope) string {
	raw := job.Attrs["url"]
	if raw == "" {
		raw = job.Attrs["base_url"]
	}
	if raw == "" {
		if strings.HasPrefix(job.Target, "http://") || strings.HasPrefix(job.Target, "https://") {
			raw = job.Target
		} else {
			raw = "https://" + job.Target
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	if s != nil && !s.HostAllowed(u.Hostname()) {
		return "" // session material never rides out of scope
	}
	for _, sess := range sessions {
		if c := sess.HeaderForURL(raw); c != "" {
			return "Cookie: " + c
		}
		headers := sess.AuthHeaders(raw)
		var names []string
		for name := range headers {
			if !strings.EqualFold(name, "Cookie") {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		for _, name := range names {
			if strings.EqualFold(name, "Authorization") && headers[name] != "" {
				return name + ": " + headers[name]
			}
		}
	}
	return ""
}

// multiflowImportGuard verifies a staged arjun import file:
// every non-empty line an http/https URL on an in-scope
// host, bounded count. Returns "" or a named blocked reason.
func multiflowImportGuard(job multiflow.Job, s *core.Scope) string {
	if job.FlowID != "arjun.f3-import-mode" {
		return ""
	}
	p := job.Attrs["import_file"]
	if p == "" {
		return "" // argv builder names the missing input
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "argv-gap:arjun.f3-import-mode import_file unreadable: " + err.Error()
	}
	n := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		n++
		if n > 500 {
			return "argv-gap:arjun.f3-import-mode import_file over 500 URL cap, refused"
		}
		u, err := url.Parse(line)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "argv-gap:arjun.f3-import-mode import_file line is not an http/https URL, refused"
		}
		if s != nil && !s.HostAllowed(u.Hostname()) {
			return "argv-gap:arjun.f3-import-mode import_file URL host " + u.Hostname() +
				" out of scope, refused (arjun -i probes every line)"
		}
	}
	if n == 0 {
		return "argv-gap:arjun.f3-import-mode import_file holds no URLs, refused"
	}
	return ""
}

// multiflowWordlistTimeout sizes a wordlist job's timeout
// from the list length and the rate cap: 4751 words at
// 5 req/s needs ~950s, so the 300s default would kill the
// scan mid-list and journal a degraded partial as the flow.
// Bounded [base, 1800]; unknown length keeps base.
func multiflowWordlistTimeout(job multiflow.Job, rate, base int) int {
	key, ok := provision.WordlistKeyForFlow(job.FlowID)
	if !ok {
		return base
	}
	lines := provision.WordlistLines(key)
	if p := job.Attrs["wordlist"]; p != "" {
		if n := multiflowCountLines(p, 200000); n > 0 {
			lines = n
		}
	}
	if lines <= 0 {
		return base
	}
	r := rate
	if r <= 0 {
		r = 1
	}
	if r > 5 {
		r = 5 // scan rate cap in argv builders
	}
	need := lines/r + 120
	if need < base {
		return base
	}
	if need > 1800 {
		return 1800
	}
	return need
}

func multiflowCountLines(path string, capLines int) int {
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 32<<20 {
		return 0
	}
	n := strings.Count(string(data), "\n")
	if n > capLines {
		return capLines
	}
	return n
}
