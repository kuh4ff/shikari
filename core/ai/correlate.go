// AI correlation layer (plan/65): reads the collected per-target
// state (the info-flow artifacts, plan/64) and decides the NEXT
// MOVE — which hunters to prioritize and which payload classes to
// try — from what the pipeline already found.
//
// Two modes, both real:
//
//   - WITHOUT AI (no key, or the gateway 401/403s): the
//     deterministic rule engine below. Correlate() is pure: same
//     state in, same decisions out, every decision carrying its
//     evidence (which artifact, which value triggered it).
//   - WITH AI (key configured, gateway answers): the same rule
//     decisions PLUS provider suggestions from CorrelateWithProvider.
//     The provider's reply passes through the AI Firewall, is
//     labelled with the provider name, and is ADVISORY ONLY —
//     AI proposes, never executes; the existing approval gates
//     still own every run. A gateway failure returns the rule
//     decisions plus a one-line note; a model response is never
//     faked when the call failed.
//
// The correlation layer never invents state: it only reads the
// artifacts in the target dir. No finding exists until validate
// confirms it.
package ai

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// TargetState is the collected per-target state the correlation
// layer reads — the shape of orchestrate's state.json, plus the
// individual artifacts as fallback when state.json is absent.
type TargetState struct {
	Target      string            `json:"target"`
	BaseURL     string            `json:"base_url"`
	Subdomains  []string          `json:"subdomains"`
	LiveHosts   []string          `json:"live_hosts"`
	Ports       []PortRef         `json:"ports"`
	PortsCaveat string            `json:"ports_caveat,omitempty"`
	URLs        []string          `json:"urls"`
	Endpoints   []string          `json:"endpoints"`
	Fingerprint map[string]string `json:"fingerprint"`
	Headers     map[string]string `json:"headers,omitempty"`
	JSChunks    []string          `json:"js_chunks,omitempty"`
	Candidates  int               `json:"candidates"`
	Confirmed   int               `json:"confirmed"`
}

// PortRef is one scanned port row (mirrors orchestrate.PortRow
// without importing orchestrate — ai must not depend on it).
type PortRef struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Service string `json:"service"`
	Source  string `json:"source"`
}

// LoadTargetState reads a per-target info-flow dir. state.json is
// preferred; when it is absent the individual artifacts
// (subdomains.txt, live-hosts.txt, endpoints.txt, fingerprint.json,
// headers.json, js-inventory.json, ports.json) are read instead, so
// a hand-built or partially-written dir still correlates. A
// discover-run dir has none of those — it has inventory.json plus
// discovery/subdomains.json and discovery/ports.json — so those
// are bridged last (plan/82 #7): without the bridge, correlate
// over a session dir reports "no signal" on a real surface.
func LoadTargetState(dir string) (*TargetState, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err == nil {
		var st TargetState
		if err := json.Unmarshal(raw, &st); err != nil {
			return nil, fmt.Errorf("ai: state.json unparsable: %w", err)
		}
		return &st, nil
	}
	st := &TargetState{Target: filepath.Base(dir)}
	readLines := func(name string) []string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil
		}
		var out []string
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				out = append(out, l)
			}
		}
		return out
	}
	st.Subdomains = readLines("subdomains.txt")
	st.LiveHosts = readLines("live-hosts.txt")
	st.URLs = readLines("urls.txt")
	st.Endpoints = readLines("endpoints.txt")
	if b, err := os.ReadFile(filepath.Join(dir, "fingerprint.json")); err == nil {
		_ = json.Unmarshal(b, &st.Fingerprint)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "headers.json")); err == nil {
		_ = json.Unmarshal(b, &st.Headers)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "js-inventory.json")); err == nil {
		var js struct {
			Chunks []string `json:"js_chunks"`
		}
		if json.Unmarshal(b, &js) == nil {
			st.JSChunks = js.Chunks
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "ports.json")); err == nil {
		var pd struct {
			Ports  []PortRef `json:"ports"`
			Caveat string    `json:"caveat,omitempty"`
		}
		if json.Unmarshal(b, &pd) == nil {
			st.Ports = pd.Ports
			st.PortsCaveat = pd.Caveat
		}
	}
	// Plan/82 #7 bridge: a discover-run dir. Only fills what the
	// artifacts above left empty — a state.json or a flow dir
	// always wins. The wider subdomain enum (with live flags)
	// comes first: it is the full enumeration, including names
	// discovery never probed live.
	if len(st.Subdomains) == 0 {
		if b, err := os.ReadFile(filepath.Join(dir, "discovery", "subdomains.json")); err == nil {
			var sd struct {
				Subdomains []struct {
					Name string `json:"name"`
					Live bool   `json:"live"`
				} `json:"subdomains"`
			}
			if json.Unmarshal(b, &sd) == nil {
				for _, s := range sd.Subdomains {
					if s.Name == "" {
						continue
					}
					st.Subdomains = append(st.Subdomains, s.Name)
					if s.Live {
						st.LiveHosts = append(st.LiveHosts, s.Name)
					}
				}
			}
		}
	}
	if len(st.Endpoints) == 0 {
		if b, err := os.ReadFile(filepath.Join(dir, "inventory.json")); err == nil {
			var inv struct {
				Target    string `json:"target"`
				Endpoints []struct {
					Subdomain string `json:"subdomain"`
					URL       string `json:"url"`
				} `json:"endpoints"`
			}
			if json.Unmarshal(b, &inv) == nil {
				if inv.Target != "" {
					st.Target = inv.Target
				}
				seenHost := map[string]bool{}
				for _, h := range st.LiveHosts {
					seenHost[h] = true
				}
				seenSub := map[string]bool{}
				for _, s := range st.Subdomains {
					seenSub[s] = true
				}
				for _, e := range inv.Endpoints {
					if e.URL != "" {
						st.Endpoints = append(st.Endpoints, e.URL)
						// Every inventoried URL was probed live
						// by discovery, so its host is live.
						if u, err := url.Parse(e.URL); err == nil && u.Host != "" && !seenHost[u.Host] {
							seenHost[u.Host] = true
							st.LiveHosts = append(st.LiveHosts, u.Host)
						}
					}
					if e.Subdomain != "" && !seenSub[e.Subdomain] {
						seenSub[e.Subdomain] = true
						st.Subdomains = append(st.Subdomains, e.Subdomain)
					}
				}
			}
		}
	}
	if len(st.Ports) == 0 {
		if b, err := os.ReadFile(filepath.Join(dir, "discovery", "ports.json")); err == nil {
			var pd struct {
				Ports []struct {
					Host    string `json:"host"`
					Port    int    `json:"port"`
					Service string `json:"service"`
				} `json:"ports"`
				Scanned bool `json:"scanned"`
			}
			if json.Unmarshal(b, &pd) == nil {
				for _, p := range pd.Ports {
					// A scanned row is evidence (R8); an
					// unscanned row stays assumed (Source
					// empty) so R8 ignores it, like the
					// state.json path.
					src := ""
					if pd.Scanned {
						src = "scanned"
					}
					st.Ports = append(st.Ports, PortRef{Host: p.Host, Port: p.Port, Service: p.Service, Source: src})
				}
			}
		}
	}
	return st, nil
}

// Decision is one next move: which hunters to run next and which
// payload classes to try, with the evidence that triggered it.
// Source is "rule-engine" or the provider name; Advisory is always
// true — a decision is a proposal, never an execution.
type Decision struct {
	RuleID         string   `json:"rule_id"`
	Title          string   `json:"title"`
	Priority       int      `json:"priority"` // 1 = run first
	Hunters        []string `json:"hunters"`
	PayloadClasses []string `json:"payload_classes"`
	Reason         string   `json:"reason"`
	Evidence       []string `json:"evidence"`
	Source         string   `json:"source"`
	Advisory       bool     `json:"advisory"`
}

// Rule is one deterministic correlation rule: a condition over the
// collected state, and the next move it implies.
type Rule struct {
	ID             string
	Title          string
	Priority       int
	Hunters        []string
	PayloadClasses []string
	Reason         string
	Match          func(*TargetState) []string // nil = no match; else evidence lines
}

func containsFold(hay, needle string) bool {
	return strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
}

func fingerprintText(st *TargetState) string {
	var parts []string
	for k, v := range st.Fingerprint {
		parts = append(parts, k+" "+v)
	}
	for _, v := range st.Headers {
		parts = append(parts, v)
	}
	return strings.Join(parts, " ")
}

func endpointHas(st *TargetState, needle string) []string {
	var ev []string
	for _, e := range st.Endpoints {
		if containsFold(e, needle) {
			ev = append(ev, e)
		}
	}
	return ev
}

// Rules is the deterministic rule engine (the no-key path). Every
// rule is deliberately narrow: it fires only on evidence the
// pipeline actually collected, and its evidence names the artifact.
func Rules() []Rule {
	return []Rule{
		{
			ID: "R1-wordpress", Title: "WordPress stack — prioritize WP hunters", Priority: 1,
			Hunters: []string{"wpscan", "wpprobe", "nuclei"}, PayloadClasses: []string{"sqli", "xss", "known-cve"},
			Reason: "Fingerprint says WordPress: version + plugin enumeration decides the next payloads; an old core/plugins version maps to known CVEs via exploitdb.",
			Match: func(st *TargetState) []string {
				if containsFold(fingerprintText(st), "wordpress") {
					return []string{"fingerprint.json: WordPress detected"}
				}
				return nil
			},
		},
		{
			ID: "R2-exposed-git", Title: "Exposed .git — hunt secrets in history", Priority: 1,
			Hunters: []string{"gitleaks", "trufflehog"}, PayloadClasses: []string{"secret-exposure"},
			Reason: "A reachable .git/HEAD means the whole repo history (and any secret ever committed) may be downloadable; scan it offline, never live-exploit.",
			Match: func(st *TargetState) []string {
				if ev := endpointHas(st, ".git/HEAD"); len(ev) > 0 {
					return append([]string{"endpoints.txt: .git/HEAD reachable"}, ev...)
				}
				return nil
			},
		},
		{
			ID: "R3-s3-looking-host", Title: "S3-looking host — try the S3 hunters", Priority: 1,
			Hunters: []string{"s3scanner", "s3enum", "cloud-enum"}, PayloadClasses: []string{"exposed-storage"},
			Reason: "A subdomain or endpoint that looks like S3 storage is tested for public read exactly like the Bybit Report F pattern: unsigned GET, ListBucket, PUT — read-only, own objects only.",
			Match: func(st *TargetState) []string {
				var ev []string
				for _, h := range append(append([]string{}, st.Subdomains...), st.LiveHosts...) {
					if containsFold(h, "s3") || containsFold(h, "amazonaws") || containsFold(h, "storage.googleapis") {
						ev = append(ev, "subdomains/live-hosts: "+h)
					}
				}
				return ev
			},
		},
		{
			ID: "R4-js-secrets", Title: "JS chunks collected — scan them for secrets", Priority: 1,
			Hunters: []string{"jsluice", "jsleak", "jsubfinder"}, PayloadClasses: []string{"secret-exposure"},
			Reason: "JS chunks are where API keys and hidden endpoints live; a chunk inventory with no secret scan is unfinished recon.",
			Match: func(st *TargetState) []string {
				if len(st.JSChunks) > 0 {
					return []string{fmt.Sprintf("js-inventory.json: %d chunk(s) collected, unscanned", len(st.JSChunks))}
				}
				return nil
			},
		},
		{
			ID: "R5-login-page", Title: "Login surface — test auth logic, never brute-force", Priority: 2,
			Hunters: []string{"nuclei", "dalfox"}, PayloadClasses: []string{"auth-logic", "otp-bypass"},
			Reason: "A login page means auth-logic tests (lockout, OTP, session handling) on the user's OWN account only; online credential brute force is out of scope and never proposed.",
			Match: func(st *TargetState) []string {
				seen := map[string]bool{}
				var ev []string
				for _, n := range []string{"/login", "/auth", "/signin", "/forgot-password"} {
					for _, e := range endpointHas(st, n) {
						if !seen[e] {
							seen[e] = true
							ev = append(ev, e)
						}
					}
				}
				if len(ev) > 0 {
					return append([]string{"endpoints.txt: login/auth surface present"}, ev...)
				}
				return nil
			},
		},
		{
			ID: "R6-missing-sec-headers", Title: "Missing security headers — header hunters", Priority: 2,
			Hunters: []string{"nuclei", "nikto"}, PayloadClasses: []string{"clickjacking", "h05"},
			Reason: "No CSP / X-Frame-Options on a live host is a header finding in itself and a clickjacking precondition.",
			Match: func(st *TargetState) []string {
				if len(st.Headers) == 0 {
					return nil // no header evidence collected — do not guess
				}
				var missing []string
				joined := strings.ToLower(fingerprintText(st))
				for _, h := range []string{"content-security-policy", "x-frame-options", "strict-transport-security"} {
					if !strings.Contains(joined, h) {
						missing = append(missing, h)
					}
				}
				if len(missing) > 0 {
					return []string{"headers.json: missing " + strings.Join(missing, ", ")}
				}
				return nil
			},
		},
		{
			ID: "R7-server-version-leak", Title: "Server/version leak — map to known CVEs", Priority: 2,
			Hunters: []string{"testssl", "sslyze", "exploitdb"}, PayloadClasses: []string{"known-cve"},
			Reason: "A Server header with a version (or an old TLS stack) maps to known CVEs via exploitdb/grype; the version is the evidence, the CVE is the correlation.",
			Match: func(st *TargetState) []string {
				txt := fingerprintText(st)
				if containsFold(txt, "server:") || containsFold(txt, "x-powered-by") {
					return []string{"headers.json/fingerprint.json: server/version disclosed: " + txt}
				}
				return nil
			},
		},
		{
			ID: "R8-nonweb-ports", Title: "Non-web ports open — verify scope, then scan", Priority: 2,
			Hunters: []string{"nmap", "nuclei"}, PayloadClasses: []string{"exposed-service"},
			Reason: "Ports like 22/3306/6379 on a web host need a scope check first (the port may be out of scope even when the host is in); only then does service fingerprinting follow.",
			Match: func(st *TargetState) []string {
				var ev []string
				for _, p := range st.Ports {
					if p.Source == "" {
						continue // assumed, never scanned — not evidence
					}
					if p.Port != 80 && p.Port != 443 && p.Port != 8080 && p.Port != 8443 {
						ev = append(ev, fmt.Sprintf("ports.json: %s:%d (%s, via %s)", p.Host, p.Port, p.Service, p.Source))
					}
				}
				return ev
			},
		},
		{
			ID: "R9-api-surface", Title: "API surface — prioritize API hunters", Priority: 1,
			Hunters: []string{"kiterunner", "arjun", "nuclei"}, PayloadClasses: []string{"a01", "sqli", "h02"},
			Reason: "Endpoints under /api/ mean BOLA/IDOR and injection hunters go first; parameter discovery (arjun) feeds them.",
			Match: func(st *TargetState) []string {
				if ev := endpointHas(st, "/api/"); len(ev) > 0 {
					return append([]string{"endpoints.txt: API surface present"}, ev...)
				}
				return nil
			},
		},
		{
			ID: "R10-graphql", Title: "GraphQL endpoint — GraphQL hunters", Priority: 2,
			Hunters: []string{"nuclei", "arjun"}, PayloadClasses: []string{"a01", "h02"},
			Reason: "A /graphql endpoint means introspection + field-level authz tests; same BOLA family as R9, different shape.",
			Match: func(st *TargetState) []string {
				if ev := endpointHas(st, "graphql"); len(ev) > 0 {
					return append([]string{"endpoints.txt: GraphQL endpoint present"}, ev...)
				}
				return nil
			},
		},
		{
			ID: "R11-no-endpoints", Title: "No endpoints — widen discovery, do not hunt blind", Priority: 1,
			Hunters: []string{"ffuf", "gobuster", "gau"}, PayloadClasses: []string{},
			Reason: "Zero endpoints means the hunters have nothing to aim at; the next move is more discovery (bigger wordlist, archived URLs), not a blind hunt.",
			Match: func(st *TargetState) []string {
				if len(st.Endpoints) == 0 && len(st.LiveHosts) > 0 {
					return []string{"endpoints.txt: 0 endpoints despite live hosts — discovery is the bottleneck"}
				}
				return nil
			},
		},
		{
			ID: "R12-takeover-candidates", Title: "Many subdomains, few live — check takeovers", Priority: 3,
			Hunters: []string{"subjack", "subzy"}, PayloadClasses: []string{"subdomain-takeover"},
			Reason: "Enumerated subdomains that never resolve live are takeover candidates; the takeover checkers confirm dangling DNS before anything is filed.",
			Match: func(st *TargetState) []string {
				if len(st.Subdomains) > 0 && len(st.LiveHosts) == 0 {
					return []string{fmt.Sprintf("subdomains.txt: %d subdomains, 0 live hosts", len(st.Subdomains))}
				}
				if len(st.Subdomains) > 3*maxInt(1, len(st.LiveHosts)) && len(st.Subdomains) > 5 {
					return []string{fmt.Sprintf("subdomains.txt: %d subdomains vs %d live hosts", len(st.Subdomains), len(st.LiveHosts))}
				}
				return nil
			},
		},
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Correlate runs the deterministic rule engine over collected state.
// Decisions are sorted by priority (1 first), then rule ID. An empty
// return means the state holds no signal the rules recognise —
// which is itself an answer (nothing to prioritize), not an error.
func Correlate(st *TargetState) []Decision {
	var out []Decision
	for _, r := range Rules() {
		ev := r.Match(st)
		if len(ev) == 0 {
			continue
		}
		out = append(out, Decision{
			RuleID: r.ID, Title: r.Title, Priority: r.Priority,
			Hunters:        append([]string{}, r.Hunters...),
			PayloadClasses: append([]string{}, r.PayloadClasses...),
			Reason:         r.Reason, Evidence: ev, Source: "rule-engine", Advisory: true,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// CorrelateDir loads a per-target dir and correlates it.
func CorrelateDir(dir string) ([]Decision, *TargetState, error) {
	st, err := LoadTargetState(dir)
	if err != nil {
		return nil, nil, err
	}
	return Correlate(st), st, nil
}

// CorrelateWithProvider runs the rule engine and then asks the
// provider for additional next-move suggestions. The provider's
// reply is firewall-scanned and labelled with the provider name;
// its suggestions are advisory-only and carry no evidence (the
// provider never saw the raw artifacts, only a summary). When the
// provider call fails — including the known gateway states
// (Xingchi HTTP 403, AgentRouter HTTP 401) — the error is returned
// alongside the rule decisions, the model is NOT claimed to have
// answered, and the caller reports "rule engine only".
func CorrelateWithProvider(st *TargetState, p Provider) ([]Decision, []Decision, error) {
	ruleDecisions := Correlate(st)
	// Outbound firewall + budget: the prompt is redacted before
	// egress and capped; an oversized reply is truncated before
	// parsing, never trusted whole.
	prompt := RedactForModel(buildCorrelatePrompt(st))
	if err := NewBudget().Use(prompt); err != nil {
		return ruleDecisions, nil, err
	}
	reply, err := p.Complete(prompt)
	if err != nil {
		return ruleDecisions, nil, err
	}
	if len(reply) > 20000 {
		reply = reply[:20000]
	}
	clean, blocked := Scan(reply)
	if blocked {
		return ruleDecisions, nil, fmt.Errorf("ai: model reply blocked by AI firewall (possible injection) — rule engine only")
	}
	suggestions := parseCorrelateReply(clean, p.Name())
	return ruleDecisions, suggestions, nil
}

func buildCorrelatePrompt(st *TargetState) string {
	var b strings.Builder
	fmt.Fprintf(&b, "You are advising a web bug-bounty hunter. Collected state for target %s:\n", st.Target)
	fmt.Fprintf(&b, "- subdomains: %d, live hosts: %d, endpoints: %d, JS chunks: %d, open ports: %d\n",
		len(st.Subdomains), len(st.LiveHosts), len(st.Endpoints), len(st.JSChunks), len(st.Ports))
	if len(st.Fingerprint) > 0 {
		fmt.Fprintf(&b, "- fingerprint: %v\n", st.Fingerprint)
	}
	if len(st.Endpoints) > 0 {
		shown := st.Endpoints
		if len(shown) > 20 {
			shown = shown[:20]
		}
		fmt.Fprintf(&b, "- endpoints (first %d): %v\n", len(shown), shown)
	}
	b.WriteString("Suggest the next 3 hunters to run and which payload classes to try, one per line as 'HUNTER: <tool> — <one-line reason>'. ")
	b.WriteString("Propose only; never claim a vulnerability exists. Do not invent endpoints, versions, or findings.")
	return RedactForModel(b.String())
}

// parseCorrelateReply extracts "HUNTER: <tool> — <reason>" lines.
// Anything else is ignored — the model cannot add decisions in
// any other shape, which keeps its output auditable.
func parseCorrelateReply(clean, providerName string) []Decision {
	// Compiler rules (wave4-B): at most 3 suggestions, deduplicated,
	// and the tool id must be a known hunter/tool - an invented or
	// shell-shaped id is dropped here and receipted by
	// CompileDecisions if it ever reaches the queue.
	var out []Decision
	seen := map[string]bool{}
	for _, line := range strings.Split(clean, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(strings.ToUpper(line), "HUNTER:") {
			continue
		}
		rest := strings.TrimSpace(line[len("HUNTER:"):])
		tool, reason := rest, ""
		if i := strings.Index(rest, "—"); i >= 0 {
			tool, reason = strings.TrimSpace(rest[:i]), strings.TrimSpace(rest[i+len("—"):])
		} else if i := strings.Index(rest, "-"); i >= 0 {
			tool, reason = strings.TrimSpace(rest[:i]), strings.TrimSpace(rest[i+1:])
		}
		tool = strings.ToLower(strings.TrimSpace(tool))
		if tool == "" || seen[tool] || !toolIDRe.MatchString(tool) || !IsKnownToolID(tool) {
			continue
		}
		seen[tool] = true
		out = append(out, Decision{
			RuleID: "AI-suggestion", Title: "Model suggestion: " + tool, Priority: 3,
			Hunters: []string{tool}, PayloadClasses: []string{},
			Reason:   reason,
			Evidence: []string{"model suggestion — no artifact evidence; verify against the collected state before running"},
			Source:   providerName, Advisory: true,
		})
		if len(out) >= 3 {
			break
		}
	}
	return out
}

// RenderDecisions renders decisions as human-readable text for the
// CLI. The source of every decision is printed — rule-engine vs
// provider — so a reader can never mistake a rule for a model
// answer or vice versa.
func RenderDecisions(target string, rule, model []Decision, modelNote string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "correlation for %s\n", target)
	if modelNote != "" {
		fmt.Fprintf(&b, "model: %s\n", modelNote)
	}
	if len(rule) == 0 && len(model) == 0 {
		b.WriteString("no signal: the collected state matches no correlation rule — widen discovery first.\n")
	} else {
		for _, d := range append(append([]Decision{}, rule...), model...) {
			fmt.Fprintf(&b, "\n[P%d] %s (%s, source: %s, advisory only)\n", d.Priority, d.Title, d.RuleID, d.Source)
			fmt.Fprintf(&b, "  hunters: %s\n", strings.Join(d.Hunters, ", "))
			if len(d.PayloadClasses) > 0 {
				fmt.Fprintf(&b, "  payload classes: %s\n", strings.Join(d.PayloadClasses, ", "))
			}
			fmt.Fprintf(&b, "  why: %s\n", d.Reason)
			for _, e := range d.Evidence {
				fmt.Fprintf(&b, "  evidence: %s\n", e)
			}
		}
	}
	// Plan/82 #6: the per-rule board — every rule R1–R12 with its
	// triggered/not-triggered state, so the live screen can show
	// the brain as a board instead of a placeholder. It renders
	// even with no signal (all twelve not triggered).
	b.WriteString("\nrule board (R1–R12 — triggered or not, from the same state):\n")
	b.WriteString(RenderRuleBoard(rule))
	return b.String()
}

// RenderRuleBoard renders one line per correlation rule with its
// triggered/not-triggered state. triggered carries the rule
// decisions that fired (from Correlate); every other rule in
// Rules() is listed as not triggered — silence is a state, not
// missing data. Lines start with ✓/○ so the live screen can pick
// the board out of correlation.txt.
func RenderRuleBoard(triggered []Decision) string {
	byID := map[string]Decision{}
	for _, d := range triggered {
		byID[d.RuleID] = d
	}
	var b strings.Builder
	for _, r := range Rules() {
		if d, ok := byID[r.ID]; ok {
			ev := ""
			if len(d.Evidence) > 0 {
				ev = ": " + d.Evidence[0]
			}
			fmt.Fprintf(&b, "✓ %s — triggered%s\n", r.ID, ev)
		} else {
			fmt.Fprintf(&b, "○ %s — not triggered\n", r.ID)
		}
	}
	return b.String()
}
