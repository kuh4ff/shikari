// Package targettype classifies a target from discovered structure
// (plan/68): routes, forms, JS chunks, headers and API shapes —
// and turns the classification into a machine-readable hunt plan
// (targettype-plan.json) that drives which hunters run first, which
// payload classes, and which tools.
//
// The classifier is EVIDENCE-ONLY and deterministic: same discovered
// structure in, same class out. It never guesses a class without
// evidence — when no class's signals reach the threshold the answer
// is "unknown" with the reason why (too few endpoints, no class
// signal, or a tie the evidence cannot break). Fingerprint values
// that are pure infrastructure (Cloudflare, Vercel, HSTS, HTTP/3)
// are never class signals: they say where the site runs, not what
// it is.
//
// The plan is ADVISORY ONLY. It reorders hunter modules and
// payload classes; it never bypasses the scope guard, never enables
// destructive tests, and never generates a payload — the existing
// approval gates (--payloads --approve payloads, --approve graphql,
// --approve race) still own every run. A plan for a class the
// evidence does not support is never emitted: the "why" (evidence
// per rule) travels with the plan so a human can see why the tool
// chose that path.
package targettype

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Target classes. The taxonomy is the site's shape, not its stack:
// a Next.js shop is e-commerce, a Next.js escrow app is saas-app.
const (
	ClassECommerce = "e-commerce"
	ClassSaaS      = "saas-app"
	ClassSearch    = "search"
	ClassSocial    = "social"
	ClassContent   = "content-blog"
	ClassAPIOnly   = "api-only"
	ClassStatic    = "static"
	ClassAuthGated = "auth-gated"
	ClassUnknown   = "unknown"
)

// AllClasses lists every class in tie-break priority order: on a
// score tie the earlier class wins. Product-shape classes outrank
// the auth shape (a SaaS with a login wall is still a SaaS —
// auth-gated only wins when auth is the dominant structure), and
// unknown is last by construction (it never wins a tie: it is only
// returned when no class reaches the threshold).
var AllClasses = []string{
	ClassECommerce, ClassSaaS, ClassSearch, ClassSocial,
	ClassContent, ClassAPIOnly, ClassAuthGated, ClassStatic,
	ClassUnknown,
}

// PlanVersion is written into every plan so a reader can tell
// which rule set produced it.
const PlanVersion = "targettype/2"

// PlanFile is the artifact name, written next to the other
// per-target artifacts (inventory.json, fingerprint.json, ...).
const PlanFile = "targettype-plan.json"

// ClassifyThreshold is the minimum winning score for a class to be
// claimed. Below it the answer is "unknown" — a guess with a
// thin margin is worse than admitting the evidence is thin.
const ClassifyThreshold = 4

// FormInput is one HTML form the discovery pass recorded on an
// endpoint (action/method/inputs only — never submitted values).
type FormInput struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs"`
}

// EndpointInput is one discovered endpoint: path, params and forms
// are what the classifier reads. URL is kept for the evidence
// strings; Kind ("route"/"api"/"static") and Protocol come from
// the discovery inventory when present.
type EndpointInput struct {
	Path     string      `json:"path"`
	URL      string      `json:"url"`
	Params   []string    `json:"params,omitempty"`
	Forms    []FormInput `json:"forms,omitempty"`
	Kind     string      `json:"kind,omitempty"`
	Protocol string      `json:"protocol,omitempty"`
}

// Input is everything the classifier reads. Every field is
// discovered evidence: nothing here is fetched by the classifier
// itself, and nothing is invented.
type Input struct {
	Target      string            `json:"target"`
	Endpoints   []EndpointInput   `json:"endpoints"`
	Fingerprint map[string]string `json:"fingerprint,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	JSChunks    []string          `json:"js_chunks,omitempty"`
}

// Evidence is one fired rule: which rule, which class it supports,
// its weight, and the discovered values that triggered it.
type Evidence struct {
	RuleID string `json:"rule_id"`
	Class  string `json:"class"`
	Weight int    `json:"weight"`
	Text   string `json:"text"`
}

// Result is the classification: the winning class (or "unknown"),
// its confidence, every class's score, and the evidence behind it.
type Result struct {
	Class      string         `json:"class"`
	Confidence string         `json:"confidence"` // high | medium | low | none
	Scores     map[string]int `json:"scores"`
	Evidence   []Evidence     `json:"evidence"`
	Reason     string         `json:"reason"`
}

// HunterStep is one hunter module in the plan's order, with the
// reason it is placed there and the evidence it rests on.
type HunterStep struct {
	Module   string   `json:"module"`
	Priority int      `json:"priority"` // 1 = run first
	Reason   string   `json:"reason"`
	Evidence []string `json:"evidence,omitempty"`
}

// PayloadStep is one payload class in the plan's order. The class
// names are the magic payload slugs (core/payloads) plus the
// identification labels the correlation layer already uses
// (secret-exposure, known-cve, auth-logic). Listing a class here
// does NOT generate payloads — the hunt's approval gate does that.
type PayloadStep struct {
	Class    string `json:"class"`
	Priority int    `json:"priority"` // 1 = try first
	Reason   string `json:"reason"`
}

// ToolStrategy is one tool's preferred strategy variants for a
// target type (Brain v2 DESIGN.md §5.2, Plan v2): the variant IDs
// in priority order, taken from the §4 mapping table. Advisory
// only (like the rest of the plan) — the strategy engine treats
// these as weights, not a fixed sequence, and feedback (§6) can
// override them. Variants are strategy-profile values the tool
// actually offers; a §4 variant the profile does not offer is
// omitted, never invented (see strategyMapping notes).
type ToolStrategy struct {
	Tool     string   `json:"tool"`
	Variants []string `json:"variants"` // §2 IDs, priority order
	Reason   string   `json:"reason"`
}

// Plan is the machine-readable strategy for one target: the class,
// why it was chosen, and the hunter/payload/tool order it implies.
// Advisory is always true — a plan proposes, never executes.
type Plan struct {
	Target         string         `json:"target"`
	Class          string         `json:"class"`
	Confidence     string         `json:"confidence"`
	Scores         map[string]int `json:"scores"`
	Evidence       []Evidence     `json:"evidence"`
	Reason         string         `json:"reason"`
	HunterOrder    []HunterStep   `json:"hunter_order"`
	PayloadClasses []PayloadStep  `json:"payload_classes"`
	Tools          []string       `json:"tools"`
	Strategies     []ToolStrategy `json:"strategies,omitempty"`
	Notes          []string       `json:"notes"`
	Advisory       bool           `json:"advisory"`
	Version        string         `json:"version"`
	Generated      string         `json:"generated_utc"`
}

// rule is one classification signal: a class, a weight, and a
// matcher over the extracted signals. Match returns evidence lines
// (discovered values) or nil when the rule does not fire.
type rule struct {
	ID     string
	Class  string
	Weight int
	Title  string
	Match  func(*signals) []string
}

// signals is the Input reduced to the shapes rules match on:
// lowercased path segments, form input names, param names,
// fingerprint text, and endpoint-kind counts.
type signals struct {
	paths       []string // lowercased paths, one per endpoint
	segments    map[string][]string
	formInputs  map[string]bool
	params      map[string]bool
	fpText      string
	apiCount    int
	appCount    int // non-static endpoints (routes + api)
	staticCount int
	total       int
	hasForms    bool
}

func extractSignals(in Input) *signals {
	s := &signals{
		segments:   map[string][]string{},
		formInputs: map[string]bool{},
		params:     map[string]bool{},
	}
	var fpParts []string
	for k, v := range in.Fingerprint {
		fpParts = append(fpParts, strings.ToLower(k+" "+v))
	}
	for _, v := range in.Headers {
		fpParts = append(fpParts, strings.ToLower(v))
	}
	s.fpText = strings.Join(fpParts, " ")
	for _, ep := range in.Endpoints {
		p := strings.ToLower(strings.TrimSpace(ep.Path))
		if p == "" && ep.URL != "" {
			p = pathOf(ep.URL)
		}
		if p == "" {
			p = "/"
		}
		s.paths = append(s.paths, p)
		s.total++
		segs := pathSegments(p)
		s.segments[p] = segs
		kind := strings.ToLower(ep.Kind)
		if kind == "" {
			kind = kindOf(p, ep.Protocol)
		}
		switch kind {
		case "api":
			s.apiCount++
			s.appCount++
		case "static":
			s.staticCount++
		default:
			s.appCount++
		}
		for _, f := range ep.Forms {
			s.hasForms = true
			for _, n := range f.Inputs {
				s.formInputs[strings.ToLower(n)] = true
			}
		}
		for _, prm := range ep.Params {
			s.params[strings.ToLower(prm)] = true
		}
	}
	return s
}

// pathOf extracts the path from a full URL; "/" when unparseable.
func pathOf(raw string) string {
	rest := raw
	for _, prefix := range []string{"https://", "http://"} {
		rest = strings.TrimPrefix(rest, prefix)
	}
	if i := strings.Index(rest, "/"); i >= 0 {
		rest = rest[i:]
	} else {
		return "/"
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" {
		return "/"
	}
	return strings.ToLower(rest)
}

// pathSegments splits a path into its segments, lowercased.
// "/api/v1/auth/login" -> ["api","v1","auth","login"].
func pathSegments(p string) []string {
	var out []string
	for _, seg := range strings.Split(p, "/") {
		if seg != "" {
			out = append(out, strings.ToLower(seg))
		}
	}
	return out
}

// kindOf mirrors discovery.EndpointKind for the shapes the
// classifier sees when Kind is absent: /api/* (or a graphql
// protocol) is api, a known asset extension (or a vendor-injected
// /cdn-cgi/* or /beacon.min.js/* path) is static, the rest is a
// route. Static assets are never class signals on their own.
func kindOf(p, protocol string) string {
	if strings.HasPrefix(p, "/api/") || p == "/api" || protocol == "graphql" {
		return "api"
	}
	if strings.HasPrefix(p, "/cdn-cgi/") || strings.HasPrefix(p, "/beacon.min.js/") {
		return "static"
	}
	for _, ext := range []string{".js", ".css", ".map", ".json", ".xml", ".txt",
		".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
		".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3", ".pdf"} {
		if strings.HasSuffix(p, ext) {
			return "static"
		}
	}
	return "route"
}

// hasSegment reports whether any endpoint has a path segment
// matching pred, and returns the matching paths (evidence, capped
// at 5 so one noisy rule cannot flood the artifact).
func (s *signals) hasSegment(pred func(string) bool) []string {
	var ev []string
	for p, segs := range s.segments {
		for _, seg := range segs {
			if pred(seg) {
				ev = append(ev, p)
				break
			}
		}
		if len(ev) >= 5 {
			break
		}
	}
	sort.Strings(ev)
	return ev
}

func segEq(names ...string) func(string) bool {
	return func(seg string) bool {
		for _, n := range names {
			if seg == n {
				return true
			}
		}
		return false
	}
}

func segPrefix(prefixes ...string) func(string) bool {
	return func(seg string) bool {
		for _, p := range prefixes {
			if strings.HasPrefix(seg, p) {
				return true
			}
		}
		return false
	}
}

// Rules is the evidence table (plan/68 §2): one rule per signal,
// each deliberately narrow — it fires only on discovered values,
// and its evidence names those values. Weights: 3 = class-defining
// (cart, checkout, dashboard, feed, blog, login wall), 2 = strong
// supporting signal, 1 = weak corroboration.
func Rules() []rule {
	return []rule{
		// --- e-commerce ---
		{ID: "TT-EC-CART", Class: ClassECommerce, Weight: 3, Title: "cart route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("cart", "carts", "basket")); len(ev) > 0 {
					return append([]string{"cart route present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-EC-CHECKOUT", Class: ClassECommerce, Weight: 3, Title: "checkout route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("checkout", "check-out", "payment", "payments", "pay")); len(ev) > 0 {
					return append([]string{"checkout/payment route present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-EC-PRODUCT", Class: ClassECommerce, Weight: 2, Title: "product catalogue routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("product", "products", "shop", "store", "category", "categories")); len(ev) > 0 {
					return append([]string{"product/shop routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-EC-ORDER", Class: ClassECommerce, Weight: 2, Title: "order routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("order", "orders")); len(ev) > 0 {
					return append([]string{"order routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-EC-PRICE-FORM", Class: ClassECommerce, Weight: 3, Title: "price/quantity form fields",
			Match: func(s *signals) []string {
				var found []string
				for _, n := range []string{"productid", "quantity", "price", "unitprice"} {
					if s.formInputs[n] {
						found = append(found, n)
					}
				}
				if len(found) > 0 {
					return []string{"commerce form fields: " + strings.Join(found, ", ")}
				}
				return nil
			}},
		{ID: "TT-EC-SHOP-FP", Class: ClassECommerce, Weight: 3, Title: "shop platform fingerprint",
			Match: func(s *signals) []string {
				for _, n := range []string{"shopify", "woocommerce", "magento", "prestashop", "opencart"} {
					if strings.Contains(s.fpText, n) {
						return []string{"fingerprint: " + n}
					}
				}
				return nil
			}},
		// --- saas-app ---
		{ID: "TT-SAAS-DASHBOARD", Class: ClassSaaS, Weight: 3, Title: "dashboard route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("dashboard", "workspace", "workspaces", "app")); len(ev) > 0 {
					return append([]string{"app dashboard/workspace route present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SAAS-DEAL", Class: ClassSaaS, Weight: 2, Title: "deal / deal-room routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segPrefix("deal")); len(ev) > 0 {
					return append([]string{"deal routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SAAS-MARKET", Class: ClassSaaS, Weight: 2, Title: "marketplace / wallet / payout routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("marketplace", "wallet", "wallets", "payout", "payouts", "escrow")); len(ev) > 0 {
					return append([]string{"marketplace/wallet/payout routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SAAS-BILLING", Class: ClassSaaS, Weight: 2, Title: "subscription / billing routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("subscription", "subscriptions", "subscribe", "billing", "plans", "pricing")); len(ev) > 0 {
					return append([]string{"subscription/billing routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SAAS-AUTH-API", Class: ClassSaaS, Weight: 2, Title: "auth + user API surface",
			Match: func(s *signals) []string {
				var ev []string
				for _, p := range s.paths {
					if strings.Contains(p, "/auth/") || strings.HasSuffix(p, "/users/me") || strings.HasSuffix(p, "/user/me") {
						ev = append(ev, p)
					}
				}
				if len(ev) > 0 {
					sort.Strings(ev)
					if len(ev) > 5 {
						ev = ev[:5]
					}
					return append([]string{"auth/user API surface present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SAAS-WS", Class: ClassSaaS, Weight: 1, Title: "websocket API route",
			Match: func(s *signals) []string {
				for _, p := range s.paths {
					if strings.Contains(p, "/ws/") || strings.HasSuffix(p, "/ws") {
						return []string{"websocket route present: " + p}
					}
				}
				return nil
			}},
		// --- search ---
		{ID: "TT-SEARCH-ROUTE", Class: ClassSearch, Weight: 3, Title: "search route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segPrefix("search")); len(ev) > 0 {
					return append([]string{"search route present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SEARCH-PARAM", Class: ClassSearch, Weight: 2, Title: "search query params",
			Match: func(s *signals) []string {
				var found []string
				for _, n := range []string{"q", "query", "s", "keyword"} {
					if s.params[n] {
						found = append(found, n)
					}
				}
				if len(found) > 0 {
					return []string{"search params present: " + strings.Join(found, ", ")}
				}
				return nil
			}},
		{ID: "TT-SEARCH-FP", Class: ClassSearch, Weight: 2, Title: "search engine fingerprint",
			Match: func(s *signals) []string {
				for _, n := range []string{"elasticsearch", "algolia", "solr", "typesense", "meilisearch"} {
					if strings.Contains(s.fpText, n) {
						return []string{"fingerprint: " + n}
					}
				}
				return nil
			}},
		// --- social ---
		{ID: "TT-SOC-FEED", Class: ClassSocial, Weight: 3, Title: "feed route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("feed", "timeline", "home")); len(ev) > 0 {
					return append([]string{"feed/timeline route present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SOC-GRAPH", Class: ClassSocial, Weight: 2, Title: "follow / friends routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("follow", "following", "followers", "friends", "friend")); len(ev) > 0 {
					return append([]string{"follow/friends routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SOC-MSG", Class: ClassSocial, Weight: 2, Title: "messages / inbox routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("messages", "message", "inbox", "chat", "dm")); len(ev) > 0 {
					return append([]string{"messages/inbox routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-SOC-PROFILE", Class: ClassSocial, Weight: 1, Title: "profile routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("profile", "profiles")); len(ev) > 0 {
					return append([]string{"profile routes present"}, ev...)
				}
				return nil
			}},
		// --- content-blog ---
		{ID: "TT-BLOG-ROUTE", Class: ClassContent, Weight: 3, Title: "blog route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("blog", "blogs", "article", "articles", "news", "posts")); len(ev) > 0 {
					return append([]string{"blog/article routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-BLOG-MULTI", Class: ClassContent, Weight: 1, Title: "multiple content routes",
			Match: func(s *signals) []string {
				ev := s.hasSegment(segEq("blog", "blogs", "article", "articles", "news", "posts"))
				if len(ev) >= 2 {
					return []string{fmt.Sprintf("multiple content routes present (%d shown)", len(ev))}
				}
				return nil
			}},
		{ID: "TT-BLOG-FP", Class: ClassContent, Weight: 3, Title: "blog CMS fingerprint",
			Match: func(s *signals) []string {
				for _, n := range []string{"wordpress", "ghost", "drupal", "joomla", "medium"} {
					if strings.Contains(s.fpText, n) {
						return []string{"fingerprint: " + n}
					}
				}
				return nil
			}},
		// --- api-only ---
		{ID: "TT-API-SHARE", Class: ClassAPIOnly, Weight: 3, Title: "API-dominated surface",
			Match: func(s *signals) []string {
				if s.appCount >= 3 && s.apiCount*5 >= s.appCount*3 { // >= 60% API
					return []string{fmt.Sprintf("API routes %d of %d app endpoints (%.0f%%)", s.apiCount, s.appCount, 100*float64(s.apiCount)/float64(s.appCount))}
				}
				return nil
			}},
		{ID: "TT-API-SPEC", Class: ClassAPIOnly, Weight: 3, Title: "OpenAPI / Swagger spec",
			Match: func(s *signals) []string {
				for _, p := range s.paths {
					if strings.Contains(p, "openapi") || strings.Contains(p, "swagger") {
						return []string{"API spec present: " + p}
					}
				}
				return nil
			}},
		{ID: "TT-API-GRAPHQL", Class: ClassAPIOnly, Weight: 2, Title: "GraphQL endpoint",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("graphql")); len(ev) > 0 {
					return append([]string{"GraphQL endpoint present"}, ev...)
				}
				return nil
			}},
		// --- auth-gated ---
		{ID: "TT-AUTH-LOGIN", Class: ClassAuthGated, Weight: 2, Title: "login route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("login", "signin", "sign-in", "auth", "authenticate")); len(ev) > 0 {
					return append([]string{"login/auth route present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-AUTH-REGISTER", Class: ClassAuthGated, Weight: 2, Title: "register route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("register", "signup", "sign-up")); len(ev) > 0 {
					return append([]string{"register route present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-AUTH-RECOVERY", Class: ClassAuthGated, Weight: 1, Title: "password recovery / OTP routes",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("forgot-password", "reset-password", "verify-otp", "otp", "verify")); len(ev) > 0 {
					return append([]string{"recovery/OTP routes present"}, ev...)
				}
				return nil
			}},
		{ID: "TT-AUTH-OAUTH", Class: ClassAuthGated, Weight: 1, Title: "OAuth authorize route",
			Match: func(s *signals) []string {
				if ev := s.hasSegment(segEq("oauth", "authorize")); len(ev) > 0 {
					return append([]string{"OAuth routes present"}, ev...)
				}
				return nil
			}},
		// --- static ---
		{ID: "TT-STATIC-ONLY", Class: ClassStatic, Weight: 4, Title: "homepage + static assets only",
			Match: func(s *signals) []string {
				if s.total >= 2 && s.apiCount == 0 && !s.hasForms && s.appCount <= 1 {
					return []string{fmt.Sprintf("only %d endpoint(s): homepage + %d static asset(s), no API, no forms, no auth routes", s.total, s.staticCount)}
				}
				return nil
			}},
	}
}

// Classify scores every class from the discovered evidence and
// returns the winner — or "unknown" when no class reaches the
// threshold, or when the evidence is too thin to score at all.
// It is pure: same Input in, same Result out.
func Classify(in Input) *Result {
	scores := map[string]int{}
	for _, c := range AllClasses {
		scores[c] = 0
	}
	var evidence []Evidence
	if len(in.Endpoints) == 0 {
		return &Result{Class: ClassUnknown, Confidence: "none", Scores: scores,
			Evidence: []Evidence{},
			Reason:   "no endpoints discovered — nothing to classify; widen discovery first"}
	}
	if len(in.Endpoints) <= 1 {
		return &Result{Class: ClassUnknown, Confidence: "none", Scores: scores,
			Evidence: []Evidence{},
			Reason:   fmt.Sprintf("only %d endpoint(s) discovered — discovery too thin to classify; widen discovery first", len(in.Endpoints))}
	}
	s := extractSignals(in)
	for _, r := range Rules() {
		ev := r.Match(s)
		if len(ev) == 0 {
			continue
		}
		scores[r.Class] += r.Weight
		evidence = append(evidence, Evidence{RuleID: r.ID, Class: r.Class, Weight: r.Weight, Text: strings.Join(ev, "; ")})
	}
	sort.Slice(evidence, func(i, j int) bool {
		if evidence[i].Weight != evidence[j].Weight {
			return evidence[i].Weight > evidence[j].Weight
		}
		return evidence[i].RuleID < evidence[j].RuleID
	})
	// Winner: highest score, ties broken by AllClasses priority.
	best, bestScore := ClassUnknown, 0
	for _, c := range AllClasses {
		if c == ClassUnknown {
			continue
		}
		if scores[c] > bestScore {
			best, bestScore = c, scores[c]
		}
	}
	if bestScore < ClassifyThreshold {
		// Name the strongest class so the human sees how close it was.
		runnerUp := ""
		for _, c := range AllClasses {
			if c != ClassUnknown && scores[c] == bestScore && bestScore > 0 {
				runnerUp = c
				break
			}
		}
		reason := fmt.Sprintf("no class reached the threshold (%d): strongest score %d", ClassifyThreshold, bestScore)
		if runnerUp != "" {
			reason += fmt.Sprintf(" (%s)", runnerUp)
		}
		reason += " — widen discovery first, do not guess a class"
		return &Result{Class: ClassUnknown, Confidence: "none", Scores: scores, Evidence: evidence, Reason: reason}
	}
	confidence := "low"
	switch {
	case bestScore >= 8:
		confidence = "high"
	case bestScore >= 5:
		confidence = "medium"
	}
	return &Result{Class: best, Confidence: confidence, Scores: scores, Evidence: evidence,
		Reason: fmt.Sprintf("classified %s: score %d (threshold %d), %d evidence rule(s) fired", best, bestScore, ClassifyThreshold, len(evidence))}
}

// --- strategy tables: which hunters / payload classes / tools each class implies ---

// strategy is the per-class plan template. Hunter modules are the
// --modules names (targets.KnownModules); payload classes are the
// magic slugs plus the correlation layer's identification labels.
// Tools are tools/catalog.json names; a missing tool is skipped by
// the resolver, never faked as present.
type strategy struct {
	hunters  []hunterSpec
	payloads []payloadSpec
	tools    []string
	notes    []string
}

type hunterSpec struct {
	module string
	reason string
}

type payloadSpec struct {
	class  string
	reason string
}

func strategies() map[string]strategy {
	return map[string]strategy{
		ClassECommerce: {
			hunters: []hunterSpec{
				{"bugclasses", "price/quantity business-logic hunters first — client-side price is the class-defining surface"},
				{"a01", "IDOR/BOLA on order, cart and user objects"},
				{"h05", "cart → checkout multi-step flow (needs config/flows.json + --har)"},
				{"pack-live", "live probing of the commerce surface"},
				{"h08", "race on checkout/cart actions — needs --approve race + config/race-targets.json, never auto-enabled"},
				{"a05", "misconfiguration / header checks"},
				{"h16_clientside", "client-side sinks on product/search pages"},
				{"h02", "bundle / API-shape checks"},
				{"pack-inventory", "inventory-driven probing"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
			},
			payloads: []payloadSpec{
				{"business-logic", "price/quantity boundary values — identification only, no transaction ever completes"},
				{"race", "duplicate checkout/cart submissions — identification only"},
				{"sqli", "product/search/order parameters"},
				{"xss-reflected", "search and product reflection points"},
				{"csrf-ident", "cart/checkout forms — token presence only"},
				{"open-redirect", "login/checkout redirect parameters"},
				{"jwt", "session token shape — identification only"},
				{"xss-stored", "reviews / profile fields"},
			},
			tools: []string{"nuclei", "dalfox", "arjun", "ffuf", "sqlmap", "gau", "katana"},
			notes: []string{"commerce means money flows: never complete a purchase, never change a price, never touch a real order"},
		},
		ClassSaaS: {
			hunters: []hunterSpec{
				{"a01", "BOLA/IDOR on /api objects (deals, orders, users) is the first move — the API is the app"},
				{"bugclasses", "bug-class hunters across the API + app surface"},
				{"h02", "bundle / API-shape checks"},
				{"h06", "GraphQL introspection — only when a GraphQL endpoint was discovered"},
				{"pack-live", "live probing of the API + app routes"},
				{"h05", "multi-step flows (login → dashboard → deal) — needs config/flows.json + --har"},
				{"a05", "misconfiguration / header checks"},
				{"h16_clientside", "client-side sinks in the SPA bundle"},
				{"pack-inventory", "inventory-driven probing"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
				{"h08", "race on state transitions — needs --approve race + config/race-targets.json, never auto-enabled"},
			},
			payloads: []payloadSpec{
				{"sqli", "API query parameters"},
				{"business-logic", "deal/order state transitions — identification only"},
				{"xss-reflected", "search and reflected inputs"},
				{"jwt", "session token shape — identification only"},
				{"csrf-ident", "state-changing forms — token presence only"},
				{"ssrf-safe", "URL parameters — safe hosts only, never internal"},
				{"graphql", "GraphQL endpoint when present"},
				{"websocket", "websocket routes when present"},
				{"xss-dom", "DOM sinks in the SPA bundle"},
			},
			tools: []string{"nuclei", "arjun", "kiterunner", "dalfox", "ffuf", "jsluice", "jsleak", "jsubfinder", "trufflehog", "gitleaks"},
			notes: []string{"SaaS auth is real auth: test only the user's own account, one request at a time; expired sessions are re-prompted, never bypassed"},
		},
		ClassSearch: {
			hunters: []hunterSpec{
				{"bugclasses", "injection bug classes first — the query box is the whole surface"},
				{"pack-live", "live probing of search endpoints"},
				{"a01", "access-control on search/admin objects"},
				{"a05", "misconfiguration / header checks"},
				{"h16_clientside", "DOM sinks on results pages"},
				{"h02", "bundle / API-shape checks"},
				{"pack-inventory", "inventory-driven probing"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
			},
			payloads: []payloadSpec{
				{"xss-reflected", "the query parameter is the reflection point"},
				{"sqli", "search backend queries"},
				{"nosqli", "NoSQL-backed search"},
				{"xpath", "XML-backed search indexes"},
				{"ssti", "templated results pages — math evaluation only"},
				{"open-redirect", "search redirect parameters"},
				{"xss-dom", "DOM sinks on results pages"},
			},
			tools: []string{"nuclei", "dalfox", "sqlmap", "ffuf", "arjun"},
			notes: []string{"search means heavy GET traffic: stay inside the scope rate limit; a search box is not an invitation to enumerate"},
		},
		ClassSocial: {
			hunters: []hunterSpec{
				{"a01", "access-control on posts, profiles and messages first"},
				{"bugclasses", "bug-class hunters across the social surface"},
				{"h16_clientside", "stored-XSS sinks in feeds and profiles"},
				{"pack-live", "live probing"},
				{"a05", "misconfiguration / header checks"},
				{"h02", "bundle / API-shape checks"},
				{"pack-inventory", "inventory-driven probing"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
			},
			payloads: []payloadSpec{
				{"xss-stored", "posts, comments and profile fields — reflection only"},
				{"csrf-ident", "follow/post/message actions — token presence only"},
				{"business-logic", "follow/like counters — identification only"},
				{"open-redirect", "login/share redirect parameters"},
				{"xss-reflected", "search and profile reflection points"},
				{"ssrf-safe", "link-preview URL parameters — safe hosts only, never internal"},
			},
			tools: []string{"nuclei", "dalfox", "ffuf", "arjun", "katana"},
			notes: []string{"social means other people's content: never read, repost or probe another user's posts, messages or profile data"},
		},
		ClassContent: {
			hunters: []hunterSpec{
				{"bugclasses", "bug-class hunters, CMS CVEs first when the fingerprint names one"},
				{"a05", "misconfiguration / header checks"},
				{"pack-live", "live probing"},
				{"a01", "access-control on admin/author objects"},
				{"h16_clientside", "client-side sinks on article pages"},
				{"h02", "bundle / API-shape checks"},
				{"pack-inventory", "inventory-driven probing"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
			},
			payloads: []payloadSpec{
				{"known-cve", "CMS core/plugin version → known CVEs via exploitdb"},
				{"xss-stored", "comment and author fields — reflection only"},
				{"sqli", "article/search parameters"},
				{"xss-reflected", "search reflection points"},
				{"traversal", "file parameters — marker file only"},
				{"file-inclusion", "include parameters — marker file only, no wrappers"},
			},
			tools: []string{"wpscan", "nuclei", "nikto", "ffuf", "dalfox", "sqlmap"},
			notes: []string{"a blog is mostly public content: the interesting surface is the CMS version and the admin/author boundary, not the articles"},
		},
		ClassAPIOnly: {
			hunters: []hunterSpec{
				{"a01", "BOLA/IDOR across the API is the first move — there is no UI to hide behind"},
				{"h02", "bundle / API-shape checks"},
				{"h06", "GraphQL introspection — only when a GraphQL endpoint was discovered"},
				{"bugclasses", "bug-class hunters across the API surface"},
				{"pack-live", "live probing"},
				{"pack-inventory", "inventory-driven probing"},
				{"a05", "misconfiguration / header checks"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
			},
			payloads: []payloadSpec{
				{"sqli", "API query parameters"},
				{"graphql", "GraphQL endpoint when present"},
				{"jwt", "token shape — identification only"},
				{"business-logic", "state transitions — identification only"},
				{"ssrf-safe", "URL parameters — safe hosts only, never internal"},
				{"nosqli", "NoSQL-backed endpoints"},
				{"xss-reflected", "reflected error/message fields"},
			},
			tools: []string{"arjun", "kiterunner", "nuclei", "ffuf", "dalfox", "gau"},
			notes: []string{"no UI means no DOM XSS surface — the hunt is parameters, auth and object references; parameter discovery (arjun) feeds everything else"},
		},
		ClassStatic: {
			hunters: []hunterSpec{
				{"pack-inventory", "JS-chunk and asset inventory first — secrets live in the bundle"},
				{"a05", "misconfiguration / header checks"},
				{"bugclasses", "bug-class hunters on the thin surface"},
				{"pack-live", "live probing"},
				{"a01", "access-control (usually nothing behind it — recorded, not assumed)"},
				{"h16_clientside", "client-side sinks in the bundle"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
			},
			payloads: []payloadSpec{
				{"secret-exposure", "JS chunks and assets — offline scan only"},
				{"known-cve", "server/version fingerprint → known CVEs via exploitdb"},
				{"clickjacking-ident", "frame-ancestors / X-Frame-Options absence"},
				{"xss-reflected", "any reflected parameter — usually none exist"},
			},
			tools: []string{"jsluice", "jsleak", "jsubfinder", "trufflehog", "gitleaks", "nuclei", "nikto", "testssl"},
			notes: []string{"a static site has almost no live surface — most of the value is the offline JS/secret scan; do not invent endpoints to hunt"},
		},
		ClassAuthGated: {
			hunters: []hunterSpec{
				{"a01", "session and access-control tests on the user's OWN account only"},
				{"h05", "login / recovery multi-step flows — needs config/flows.json + --har"},
				{"bugclasses", "bug-class hunters on the auth surface"},
				{"pack-live", "live probing"},
				{"a05", "misconfiguration / header checks"},
				{"h16_clientside", "client-side sinks on auth pages"},
				{"h02", "bundle / API-shape checks"},
				{"pack-inventory", "inventory-driven probing"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
			},
			payloads: []payloadSpec{
				{"auth-logic", "lockout, OTP and session handling — own account only, never brute force"},
				{"jwt", "token shape — identification only"},
				{"csrf-ident", "login/recovery forms — token presence only"},
				{"business-logic", "registration / recovery state transitions — identification only"},
				{"open-redirect", "post-login redirect parameters"},
				{"xss-reflected", "login error reflection points"},
			},
			tools: []string{"nuclei", "dalfox", "ffuf", "arjun", "testssl", "sslyze"},
			notes: []string{"auth-gated means the app is behind a wall: online credential brute force is out of scope and is never proposed; an expired session is a re-prompt, never a bypass"},
		},
		ClassUnknown: {
			hunters: []hunterSpec{
				{"a01", "generic access-control first — no class signal to specialise on"},
				{"a05", "misconfiguration / header checks"},
				{"bugclasses", "bug-class hunters, generic order"},
				{"pack-live", "live probing"},
				{"pack-inventory", "inventory-driven probing"},
				{"h16_clientside", "client-side sinks"},
				{"h02", "bundle / API-shape checks"},
				{"ai-pack", "AI-assisted pack"},
				{"psw", "PortSwigger lab patterns"},
			},
			payloads: []payloadSpec{
				{"xss-reflected", "generic reflection points"},
				{"sqli", "generic injection points"},
			},
			tools: []string{"nuclei", "ffuf", "gobuster", "gau", "katana", "arjun"},
			notes: []string{"unknown means the evidence was too thin to specialise — widen discovery (bigger wordlist, archived URLs, JS chunks) before hunting blind"},
		},
	}
}

// BuildPlan runs Classify and turns the result into the plan the
// hunt phases consume. GraphQL and websocket payload/hunter steps
// are included only when the discovered evidence shows those
// endpoints — a plan never proposes a hunter for a surface that
// was not found.
// strategyMapping is the Brain v2 §4 target-type → strategy
// table, made machine-readable (Plan v2). Every one of the 9
// classes has a cell for each of the 15 strategyTools (5 pilots
// + 10 C1a profiles) — §4.5 rule 4: no empty cells. The 4 classes
// §4 maps get their §4 top-3 dimensions' variants, in priority
// order; the other 5 classes get the generic mapping (§4.5 rule
// 2, extended to 15 tools in Phase C). The other 102 profiles
// are NOT in this table — they are engine-derived via profile
// target_weights (DESIGN §4.1); the Plan carries the hand-mapped
// strategy for the tools the user named.
//
// Two §4 variants are deliberately OMITTED (never invented):
// S72 (openapi-spec input-source) for nuclei on saas-app and
// api-only — §4 names it, but the nuclei profile only offers
// S66/S67/S77 for input-source, so S72 is not a selectable
// nuclei variant. The engine's hardcoded weights table skips it
// the same way (a preference for a value the profile does not
// offer is ignored).
var strategyMapping = map[string]map[string]ToolStrategy{
	ClassECommerce: {
		"nuclei":     {Tool: "nuclei", Variants: []string{"S96", "S97", "sev-critical", "sev-high", "S66"}, Reason: "price/business-logic bugs live on cart/checkout routes — live-crawl input; CVE/misconfig templates first"},
		"sqlmap":     {Tool: "sqlmap", Variants: []string{"S116", "S53", "S02"}, Reason: "product/search params are GET, union-based is common; plain URL encoding (catalog WAF is light)"},
		"ffuf":       {Tool: "ffuf", Variants: []string{"S93", "S145", "S143"}, Reason: "shop platforms (woocommerce/magento) paths; PHP extensions; recursion into admin/shop dirs"},
		"john":       {Tool: "john", Variants: []string{"wordlist-rockyou", "rules-on", "S128", "hash-staged", "S131"}, Reason: "staged shop hashes (leaked DB creds) — rockyou + rules first, crack op, staged hashes, fork 4"},
		"msfconsole": {Tool: "msfconsole", Variants: []string{"mod-http-version", "S135", "targets-5", "S60", "S104"}, Reason: "version-scan the shop stack (HTTP) check-only; 5 targets, full-rate, same-tool reconfirm"},
		"dalfox":     {Tool: "dalfox", Variants: []string{"S15", "S45", "S02", "blind-off", "S139"}, Reason: "shop search/cart params are reflected GET — query param, plain URL encoding, blind off, WAF light"},
		"katana":     {Tool: "katana", Variants: []string{"S76", "js-on", "S79", "fields-all", "S60"}, Reason: "shop JS bundles + subdomains — depth 5, JS crawl, full subdomain, all fields"},
		"gobuster":   {Tool: "gobuster", Variants: []string{"mode-dir", "wl-medium", "S145", "status-200-301-302", "S60"}, Reason: "shop platforms (woocommerce/magento) paths; PHP extensions; redirects too (cart flow)"},
		"httpx":      {Tool: "httpx", Variants: []string{"probe-tech", "S53", "redirects-on", "S66", "S60"}, Reason: "shop stack fingerprint + cart redirects — tech detect, GET, follow redirects, live-crawl input"},
		"subfinder":  {Tool: "subfinder", Variants: []string{"sources-all", "threads-50", "timeout-30s", "resolvers-system", "S60"}, Reason: "shop subdomains (store, checkout, api) — all sources, 50 threads"},
		"amass":      {Tool: "amass", Variants: []string{"mode-enum", "sources-all", "S60", "resolvers-system", "brute-off"}, Reason: "shop enum, all sources, brute off (rate limits)"},
		"gau":        {Tool: "gau", Variants: []string{"provider-wayback", "subs-include", "threads-10", "timeout-120s", "from-all", "output-json"}, Reason: "shop URL history incl. subdomains — wayback, all dates, JSON output"},
		"trufflehog": {Tool: "trufflehog", Variants: []string{"source-filesystem", "entropy-default", "include-all", "S60", "S104"}, Reason: "staged shop code/config — filesystem scan, default entropy, same-tool reconfirm"},
		"gitleaks":   {Tool: "gitleaks", Variants: []string{"source-dir", "config-default", "log-all", "size-default", "S60", "S104"}, Reason: "staged shop code — dir scan, default config, same-tool reconfirm"},
		"wpscan":     {Tool: "wpscan", Variants: []string{"enum-plugins", "detect-mixed", "S60", "S104"}, Reason: "shop plugins (woocommerce) are the CVE surface — plugin enum, mixed detection"},
	},
	ClassSaaS: {
		"nuclei":     {Tool: "nuclei", Variants: []string{"S98", "S95", "S61"}, Reason: "API-first app — vulns/default templates; slow for API rate-limits (openapi-spec S72 is not offered by the nuclei profile)"},
		"sqlmap":     {Tool: "sqlmap", Variants: []string{"S114", "S54", "S03"}, Reason: "API params are blind-heavy; JSON body is POST; WAF double-encoding try"},
		"ffuf":       {Tool: "ffuf", Variants: []string{"S93", "status-200-301-302", "S148"}, Reason: "API routes + dashboard paths; redirects too (auth redirect); noise filter on"},
		"john":       {Tool: "john", Variants: []string{"wordlist-rockyou", "rules-on", "S128", "hash-staged", "S130"}, Reason: "staged SaaS hashes — rockyou + rules first, crack op, staged hashes, fork single"},
		"msfconsole": {Tool: "msfconsole", Variants: []string{"mod-ssl-version", "S135", "targets-5", "S61", "S105"}, Reason: "version-scan the SaaS TLS stack check-only; 5 targets, slow for API rate-limits, cross-tool reconfirm"},
		"dalfox":     {Tool: "dalfox", Variants: []string{"S17", "S47", "S03", "blind-on", "S140"}, Reason: "SPA/DOM XSS in JSON APIs — DOM class, JSON body field, double-URL encoding, blind on, WAF evasion"},
		"katana":     {Tool: "katana", Variants: []string{"S75", "js-on", "S78", "fields-url-path", "S61"}, Reason: "SPA needs JS crawl — depth 3, JS on, single host, url+path, slow for rate limits"},
		"gobuster":   {Tool: "gobuster", Variants: []string{"mode-dir", "wl-medium", "S144", "status-200", "S61"}, Reason: "API/dashboard routes, no extensions — dir mode, medium wordlist, 200 only, slow"},
		"httpx":      {Tool: "httpx", Variants: []string{"probe-status", "S53", "redirects-on", "S66", "S61"}, Reason: "dashboard/API liveness; auth redirects — status probe, GET, follow redirects, live-crawl, slow"},
		"subfinder":  {Tool: "subfinder", Variants: []string{"sources-all", "threads-50", "timeout-120s", "resolvers-custom", "S61"}, Reason: "SaaS subdomains incl. staging — all sources, custom resolvers, slow"},
		"amass":      {Tool: "amass", Variants: []string{"mode-enum", "sources-api", "S61", "resolvers-custom", "brute-off"}, Reason: "SaaS via API sources — enum, API sources, slow, custom resolvers, brute off"},
		"gau":        {Tool: "gau", Variants: []string{"provider-commoncrawl", "subs-include", "threads-10", "timeout-120s", "from-recent", "output-json"}, Reason: "SaaS URLs change fast — commoncrawl, recent dates only, JSON output"},
		"trufflehog": {Tool: "trufflehog", Variants: []string{"source-git", "entropy-high", "include-code", "S61", "S105"}, Reason: "SaaS secrets live in git history — git source, high entropy, code only, cross-tool reconfirm"},
		"gitleaks":   {Tool: "gitleaks", Variants: []string{"source-git", "config-custom", "log-since", "size-large", "S61", "S105"}, Reason: "SaaS git history — git source, custom rules, since, large, cross-tool reconfirm"},
		"wpscan":     {Tool: "wpscan", Variants: []string{"enum-users", "detect-passive", "S61", "S105"}, Reason: "SaaS WP installs are rare — passive user enum only, slow"},
	},
	ClassAPIOnly: {
		"nuclei":     {Tool: "nuclei", Variants: []string{"S98", "S95", "sev-critical", "sev-high", "sev-medium"}, Reason: "API templates; medium too (API misconfig is common) (openapi-spec S72 is not offered by the nuclei profile)"},
		"sqlmap":     {Tool: "sqlmap", Variants: []string{"S114", "S115", "S06", "S120"}, Reason: "API WAF unicode try; blind + error; level 3 (many API params)"},
		"ffuf":       {Tool: "ffuf", Variants: []string{"S92", "S54", "status-200"}, Reason: "API fuzzing is POST-body; small wordlist (narrow API surface)"},
		"john":       {Tool: "john", Variants: []string{"wordlist-rockyou", "rules-off", "S129", "hash-pot", "S131"}, Reason: "API hash audit — show the already-cracked pot first, rockyou, no rules, fork 4"},
		"msfconsole": {Tool: "msfconsole", Variants: []string{"mod-http-version", "S135", "targets-1", "S60", "S104"}, Reason: "version-scan the API host check-only; 1 target, full-rate, same-tool reconfirm"},
		"dalfox":     {Tool: "dalfox", Variants: []string{"S16", "S47", "S06", "blind-on", "S140"}, Reason: "stored XSS via API fields — stored class, JSON body field, unicode encoding, blind on, WAF evasion"},
		"katana":     {Tool: "katana", Variants: []string{"S74", "js-off", "S78", "fields-url", "S60"}, Reason: "API surface is shallow — depth 1, no JS, single host, URL only, full-rate"},
		"gobuster":   {Tool: "gobuster", Variants: []string{"mode-fuzz", "wl-small", "S144", "status-200", "S60"}, Reason: "narrow API surface — fuzz mode, small wordlist, no extensions, 200 only"},
		"httpx":      {Tool: "httpx", Variants: []string{"probe-status", "S58", "redirects-off", "S77", "S60"}, Reason: "API endpoint liveness — status probe, HEAD is cheap, no redirects, single URL"},
		"subfinder":  {Tool: "subfinder", Variants: []string{"sources-default", "threads-10", "timeout-30s", "resolvers-system", "S60"}, Reason: "API hosts are few — default sources, 10 threads"},
		"amass":      {Tool: "amass", Variants: []string{"mode-intel", "sources-default", "S60", "resolvers-system", "brute-off"}, Reason: "API intel gathering — intel mode, default sources, brute off"},
		"gau":        {Tool: "gau", Variants: []string{"provider-otx", "subs-exclude", "threads-1", "timeout-45s", "from-all", "output-plain"}, Reason: "API endpoints from threat intel — otx, subs exclude, 1 thread, plain output"},
		"trufflehog": {Tool: "trufflehog", Variants: []string{"source-staged", "entropy-default", "include-all", "S60", "S104"}, Reason: "staged API code — staged source, default entropy, same-tool reconfirm"},
		"gitleaks":   {Tool: "gitleaks", Variants: []string{"source-staged", "config-default", "log-all", "size-default", "S60", "S104"}, Reason: "staged API code — staged source, default config, same-tool reconfirm"},
		"wpscan":     {Tool: "wpscan", Variants: []string{"enum-vulns", "detect-passive", "S60", "S104"}, Reason: "API-only sites rarely run WP — vuln check only, passive"},
	},
	ClassContent: {
		"nuclei":     {Tool: "nuclei", Variants: []string{"S96", "sev-critical", "sev-high", "S60"}, Reason: "CMS CVEs are the first target; blog rate-limits are low so full-rate is fine"},
		"sqlmap":     {Tool: "sqlmap", Variants: []string{"S115", "S53", "S119"}, Reason: "WP params are GET, error-based is common; shallow first, feedback deepens"},
		"ffuf":       {Tool: "ffuf", Variants: []string{"S145", "S143", "S93"}, Reason: "wp-content/wp-admin paths; PHP extensions; recursion (plugin dirs)"},
		"john":       {Tool: "john", Variants: []string{"wordlist-rockyou", "rules-on", "S128", "hash-single", "S130"}, Reason: "staged blog hashes — rockyou + rules first, crack op, single hash, fork single"},
		"msfconsole": {Tool: "msfconsole", Variants: []string{"mod-http-version", "S135", "targets-5", "S60", "S108"}, Reason: "version-scan the blog stack check-only; 5 targets, identify-only (a version scanner's job IS identification)"},
		"dalfox":     {Tool: "dalfox", Variants: []string{"S15", "S46", "S02", "blind-off", "S139"}, Reason: "WP comment/search forms are reflected — reflected class, form field, plain URL encoding, blind off"},
		"katana":     {Tool: "katana", Variants: []string{"S75", "js-off", "S79", "fields-url-path", "S60"}, Reason: "WP subdomains + plugin paths — depth 3, no JS, full subdomain, url+path"},
		"gobuster":   {Tool: "gobuster", Variants: []string{"mode-dir", "wl-large", "S145", "status-200-301-302", "S60"}, Reason: "wp-content/wp-admin/plugin dirs — dir mode, large wordlist, PHP extensions, redirects too"},
		"httpx":      {Tool: "httpx", Variants: []string{"probe-tls", "S53", "redirects-on", "S66", "S60"}, Reason: "CMS TLS + live-crawl input — TLS probe, GET, follow redirects (archive-gau S67 is not offered by the httpx profile)"},
		"subfinder":  {Tool: "subfinder", Variants: []string{"sources-recursive", "threads-100", "timeout-30s", "resolvers-system", "S60"}, Reason: "blog networks have deep subdomain trees — recursive sources, 100 threads"},
		"amass":      {Tool: "amass", Variants: []string{"mode-enum", "sources-all", "S60", "resolvers-system", "brute-on"}, Reason: "blog subdomains benefit from brute-force — enum, all sources, brute on"},
		"gau":        {Tool: "gau", Variants: []string{"provider-wayback", "subs-include", "threads-10", "timeout-45s", "from-all", "output-plain"}, Reason: "blog URL history is the richest archive source — wayback, subs include, plain output"},
		"trufflehog": {Tool: "trufflehog", Variants: []string{"source-filesystem", "entropy-high", "include-all", "S60", "S108"}, Reason: "WP config/plugins — filesystem scan, high entropy, identify-only"},
		"gitleaks":   {Tool: "gitleaks", Variants: []string{"source-dir", "config-custom", "log-all", "size-large", "S60", "S108"}, Reason: "WP code — dir scan, custom rules, large, identify-only"},
		"wpscan":     {Tool: "wpscan", Variants: []string{"enum-plugins", "detect-aggressive", "S60", "S104"}, Reason: "blog WP plugins/themes are the first target — plugin enum, aggressive detection"},
	},
}

// genericStrategies is the §4.5 rule 2 fallback for the 5
// classes §4 does not map (search, social, static, auth-gated,
// unknown): no invented preferences, just the generic weights,
// extended to all 15 strategyTools in Phase C.
var genericStrategies = map[string]ToolStrategy{
	"nuclei":     {Tool: "nuclei", Variants: []string{"S95", "sev-critical", "sev-high", "S66"}, Reason: "generic mapping (no §4 cell for this class): default templates, critical/high, live-crawl"},
	"sqlmap":     {Tool: "sqlmap", Variants: []string{"S116", "S114", "S53", "S02"}, Reason: "generic mapping (no §4 cell for this class): union then boolean-blind, GET, plain URL encoding"},
	"ffuf":       {Tool: "ffuf", Variants: []string{"S93", "status-200", "S144"}, Reason: "generic mapping (no §4 cell for this class): medium wordlist, status 200, no extensions"},
	"john":       {Tool: "john", Variants: []string{"wordlist-rockyou", "rules-off", "S128", "hash-staged", "S130"}, Reason: "generic mapping (no §4 cell for this class): rockyou, no rules, crack op, staged hashes, fork single"},
	"msfconsole": {Tool: "msfconsole", Variants: []string{"mod-http-version", "S135", "targets-1", "S60", "S104"}, Reason: "generic mapping (no §4 cell for this class): HTTP version scan check-only, 1 target, same-tool reconfirm"},
	"dalfox":     {Tool: "dalfox", Variants: []string{"S15", "S45", "S02", "blind-off", "S139"}, Reason: "generic mapping (no §4 cell for this class): reflected XSS, query param, plain URL encoding, blind off"},
	"katana":     {Tool: "katana", Variants: []string{"S75", "js-off", "S78", "fields-url", "S60"}, Reason: "generic mapping (no §4 cell for this class): depth 3, no JS, single host, URL only"},
	"gobuster":   {Tool: "gobuster", Variants: []string{"mode-dir", "wl-medium", "S144", "status-200", "S60"}, Reason: "generic mapping (no §4 cell for this class): dir mode, medium wordlist, no extensions, 200 only"},
	"httpx":      {Tool: "httpx", Variants: []string{"probe-status", "S53", "redirects-off", "S77", "S60"}, Reason: "generic mapping (no §4 cell for this class): status probe, GET, no redirects, single URL"},
	"subfinder":  {Tool: "subfinder", Variants: []string{"sources-default", "threads-10", "timeout-30s", "resolvers-system", "S60"}, Reason: "generic mapping (no §4 cell for this class): default sources, 10 threads"},
	"amass":      {Tool: "amass", Variants: []string{"mode-enum", "sources-default", "S60", "resolvers-system", "brute-off"}, Reason: "generic mapping (no §4 cell for this class): enum, default sources, brute off"},
	"gau":        {Tool: "gau", Variants: []string{"provider-wayback", "subs-exclude", "threads-1", "timeout-45s", "from-all", "output-plain"}, Reason: "generic mapping (no §4 cell for this class): wayback, subs exclude, 1 thread, plain output"},
	"trufflehog": {Tool: "trufflehog", Variants: []string{"source-staged", "entropy-default", "include-all", "S60", "S104"}, Reason: "generic mapping (no §4 cell for this class): staged source, default entropy, same-tool reconfirm"},
	"gitleaks":   {Tool: "gitleaks", Variants: []string{"source-dir", "config-default", "log-all", "size-default", "S60", "S104"}, Reason: "generic mapping (no §4 cell for this class): dir source, default config, same-tool reconfirm"},
	"wpscan":     {Tool: "wpscan", Variants: []string{"enum-plugins", "detect-mixed", "S60", "S104"}, Reason: "generic mapping (no §4 cell for this class): plugin enum, mixed detection"},
}

// strategyTools is the fixed tool order for Plan.Strategies
// (deterministic JSON, deterministic tests). Phase C: the 5
// pilots + the 10 C1a profiles (DESIGN §4.1). The other 102
// profiles are NOT listed — they are engine-derived via profile
// target_weights, not Plan cells.
var strategyTools = []string{"nuclei", "sqlmap", "ffuf", "john", "msfconsole", "dalfox", "katana", "gobuster", "httpx", "subfinder", "amass", "gau", "trufflehog", "gitleaks", "wpscan"}

// buildStrategies returns the Plan v2 Strategies for a class:
// the §4 cell when the class is mapped, the generic mapping
// otherwise. Every class gets all 15 tools (no empty cells);
// a mapped cell must list all 15 tools (the loader test pins
// the count — a missing tool is a missing cell, not a fallback).
func buildStrategies(class string) []ToolStrategy {
	out := make([]ToolStrategy, 0, len(strategyTools))
	if byTool, ok := strategyMapping[class]; ok {
		for _, tool := range strategyTools {
			if ts, ok := byTool[tool]; ok {
				out = append(out, ts)
			}
		}
		return out
	}
	for _, tool := range strategyTools {
		out = append(out, genericStrategies[tool])
	}
	return out
}

// StrategiesFor returns the Plan v2 Strategies for a class
// (the §4 cell when mapped, the generic mapping otherwise).
// Exported so the strategy engine's tests can prove every
// variant the plan names is actually offered by the tool's
// profile (a plan variant the profile does not offer would be
// silently ignored by the engine — a bug the tests must catch).
func StrategiesFor(class string) []ToolStrategy {
	return buildStrategies(class)
}

func BuildPlan(in Input) *Plan {
	res := Classify(in)
	st := strategies()[res.Class]
	// Evidence-derived conditions, computed from the input once.
	s := extractSignals(in)
	hasGraphQL := len(s.hasSegment(segEq("graphql"))) > 0
	hasWS := false
	for _, p := range s.paths {
		if strings.Contains(p, "/ws/") || strings.HasSuffix(p, "/ws") {
			hasWS = true
		}
	}
	evByClass := map[string][]string{}
	for _, e := range res.Evidence {
		evByClass[e.Class] = append(evByClass[e.Class], e.RuleID+": "+e.Text)
	}
	var hunters []HunterStep
	for i, h := range st.hunters {
		// h06 (GraphQL) only when a GraphQL endpoint was discovered.
		if h.module == "h06" && !hasGraphQL {
			continue
		}
		hunters = append(hunters, HunterStep{
			Module: h.module, Priority: i + 1, Reason: h.reason,
			Evidence: evByClass[res.Class],
		})
	}
	// Re-number priorities after the conditional drop.
	for i := range hunters {
		hunters[i].Priority = i + 1
	}
	var payloads []PayloadStep
	for i, p := range st.payloads {
		if p.class == "graphql" && !hasGraphQL {
			continue
		}
		if p.class == "websocket" && !hasWS {
			continue
		}
		payloads = append(payloads, PayloadStep{Class: p.class, Priority: i + 1, Reason: p.reason})
	}
	for i := range payloads {
		payloads[i].Priority = i + 1
	}
	notes := append([]string{},
		"advisory only: this plan reorders hunters and payload classes; it never bypasses the scope guard and never enables destructive tests or payloads without the existing approval gates",
		"classification is evidence-only: every hunter/payload placement above traces to the evidence list, and a class is never guessed without it",
	)
	notes = append(notes, st.notes...)
	return &Plan{
		Target: in.Target, Class: res.Class, Confidence: res.Confidence,
		Scores: res.Scores, Evidence: res.Evidence, Reason: res.Reason,
		HunterOrder: hunters, PayloadClasses: payloads, Tools: st.tools,
		Strategies: buildStrategies(res.Class),
		Notes:      notes, Advisory: true, Version: PlanVersion,
		Generated: time.Now().UTC().Format(time.RFC3339),
	}
}

// ReorderModules reorders a module list by a plan's hunter order
// (advisory selection only): modules named in the plan come first
// in plan order; modules the plan does not name keep their original
// relative order after them. No module is added or removed — the
// plan reorders, never expands, the hunt set.
func ReorderModules(mods []string, plan *Plan) []string {
	if plan == nil || len(plan.HunterOrder) == 0 {
		return append([]string{}, mods...)
	}
	rank := map[string]int{}
	for _, h := range plan.HunterOrder {
		rank[h.Module] = h.Priority
	}
	type item struct {
		mod string
		idx int
	}
	inPlan, rest := []item{}, []item{}
	for i, m := range mods {
		if _, ok := rank[m]; ok {
			inPlan = append(inPlan, item{m, i})
		} else {
			rest = append(rest, item{m, i})
		}
	}
	sort.SliceStable(inPlan, func(i, j int) bool { return rank[inPlan[i].mod] < rank[inPlan[j].mod] })
	out := make([]string, 0, len(mods))
	for _, it := range inPlan {
		out = append(out, it.mod)
	}
	for _, it := range rest {
		out = append(out, it.mod)
	}
	return out
}

// --- loading discovered evidence from disk ---

// stateFile mirrors orchestrate's state.json (the fields the
// classifier reads).
type stateFile struct {
	Target      string            `json:"target"`
	Endpoints   []string          `json:"endpoints"`
	Fingerprint map[string]string `json:"fingerprint"`
	Headers     map[string]string `json:"headers"`
	JSChunks    []string          `json:"js_chunks"`
}

// inventoryFile mirrors discovery's inventory.json (the richer
// shape: paths, params, forms, kinds).
type inventoryFile struct {
	Target    string `json:"target"`
	Endpoints []struct {
		Path   string   `json:"path"`
		URL    string   `json:"url"`
		Params []string `json:"params"`
		Forms  []struct {
			Action string   `json:"action"`
			Method string   `json:"method"`
			Inputs []string `json:"inputs"`
		} `json:"forms"`
		Kind     string `json:"kind"`
		Protocol string `json:"protocol"`
	} `json:"endpoints"`
}

// jsInventoryFile mirrors orchestrate's js-inventory.json.
type jsInventoryFile struct {
	Chunks []string `json:"js_chunks"`
}

// LoadDir reads the discovered evidence from a per-target
// info-flow dir (flow-out/<slug>/ or an auto target dir).
// inventory.json is preferred (it carries params/forms/kinds);
// state.json is the fallback for endpoint URLs. fingerprint.json,
// headers.json and js-inventory.json are read when present; a
// missing one is empty evidence, never an error — the classifier
// scores what exists and says so in the plan.
func LoadDir(dir string) (*Input, error) {
	in := &Input{Target: filepath.Base(dir)}
	if b, err := os.ReadFile(filepath.Join(dir, "inventory.json")); err == nil {
		var inv inventoryFile
		if err := json.Unmarshal(b, &inv); err != nil {
			return nil, fmt.Errorf("targettype: inventory.json unparsable: %w", err)
		}
		if inv.Target != "" {
			in.Target = inv.Target
		}
		for _, ep := range inv.Endpoints {
			ei := EndpointInput{Path: ep.Path, URL: ep.URL, Params: ep.Params, Kind: ep.Kind, Protocol: ep.Protocol}
			for _, f := range ep.Forms {
				ei.Forms = append(ei.Forms, FormInput{Action: f.Action, Method: f.Method, Inputs: f.Inputs})
			}
			in.Endpoints = append(in.Endpoints, ei)
		}
	} else if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err == nil {
		var st stateFile
		if err := json.Unmarshal(b, &st); err != nil {
			return nil, fmt.Errorf("targettype: state.json unparsable: %w", err)
		}
		if st.Target != "" {
			in.Target = st.Target
		}
		for _, u := range st.Endpoints {
			in.Endpoints = append(in.Endpoints, EndpointInput{Path: pathOf(u), URL: u})
		}
		in.Fingerprint = st.Fingerprint
		in.Headers = st.Headers
		in.JSChunks = st.JSChunks
	} else {
		return nil, fmt.Errorf("targettype: no inventory.json or state.json in %s", dir)
	}
	// The individual artifacts override/extend what state.json
	// carried (inventory.json path never reads them).
	if b, err := os.ReadFile(filepath.Join(dir, "fingerprint.json")); err == nil {
		_ = json.Unmarshal(b, &in.Fingerprint)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "headers.json")); err == nil {
		_ = json.Unmarshal(b, &in.Headers)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "js-inventory.json")); err == nil {
		var js jsInventoryFile
		if json.Unmarshal(b, &js) == nil {
			in.JSChunks = js.Chunks
		}
	}
	return in, nil
}

// LoadInventoryFile reads a discovery inventory.json file
// (repo-root inventory.json, twin-run/inventory.json, or a fresh
// twin.Setup dir) into an Input.
func LoadInventoryFile(path string) (*Input, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var inv inventoryFile
	if err := json.Unmarshal(b, &inv); err != nil {
		return nil, fmt.Errorf("targettype: %s unparsable: %w", path, err)
	}
	in := &Input{Target: inv.Target}
	for _, ep := range inv.Endpoints {
		ei := EndpointInput{Path: ep.Path, URL: ep.URL, Params: ep.Params, Kind: ep.Kind, Protocol: ep.Protocol}
		for _, f := range ep.Forms {
			ei.Forms = append(ei.Forms, FormInput{Action: f.Action, Method: f.Method, Inputs: f.Inputs})
		}
		in.Endpoints = append(in.Endpoints, ei)
	}
	return in, nil
}

// WritePlan writes plan as targettype-plan.json under dir.
func WritePlan(dir string, plan *Plan) error {
	b, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, PlanFile), append(b, '\n'), 0o644)
}

// LoadPlan reads a targettype-plan.json back (round-trip check).
func LoadPlan(dir string) (*Plan, error) {
	b, err := os.ReadFile(filepath.Join(dir, PlanFile))
	if err != nil {
		return nil, err
	}
	var p Plan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("targettype: %s unparsable: %w", PlanFile, err)
	}
	return &p, nil
}
