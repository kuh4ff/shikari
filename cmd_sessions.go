// Session/cookie CLI surface (plan/56): `shikari auth` (the cookie
// editor), `shikari idor` (the extract → live-check → test-both
// flow), the live-check + deep-replay wiring inside hunt, and the
// AI cookie-planner hook.
//
// Security: cookie VALUES never appear in any output here. List
// and test print masked views (name + truncated hash + expiry +
// role + live state) only. Paste input is read from stdin or a
// file and parsed by core/sessions — a bad shape is rejected with
// a clear error, never stored half-parsed.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/ai"
	"shikari/core/auth"
	"shikari/core/authz"
	"shikari/core/events"
	"shikari/core/gate"
	"shikari/core/intercept"
	"shikari/core/sessions"
	"shikari/core/store"
	"shikari/discovery"
	a01 "shikari/modules/a01_access"
)

// sessionStorePath resolves the session store path: --store when
// given, else config/sessions.json in the working directory.
// Always absolute (wave8-B): home-chdir can silently move the
// working directory, and a relative "config/sessions.json" in
// output hid which store actually received the session.
func sessionStorePath(args []string) string {
	path := flagVal(args, "--store", sessions.DefaultPath("."))
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// cmdAuth dispatches the cookie editor. `auth --jwt <token>` keeps
// its old read-only JWT decoding; every other form is the session
// editor (add/list/test/remove/import).
func cmdAuth(args []string) error {
	if tok := flagVal(args, "--jwt", ""); tok != "" {
		return cmdAuthJWT(tok)
	}
	if len(args) == 0 {
		printCommandHelp("auth")
		return nil
	}
	switch args[0] {
	case "add":
		return cmdAuthAdd(args[1:])
	case "capture":
		return cmdAuthCapture(args[1:])
	case "list":
		return cmdAuthList(args[1:])
	case "test":
		return cmdAuthTest(args[1:])
	case "remove":
		return cmdAuthRemove(args[1:])
	case "import":
		return cmdAuthImport(args[1:])
	case "identify":
		return cmdAuthIdentify(args[1:])
	case "lab-shape":
		return cmdAuthLabShape(args[1:])
	default:
		return fmt.Errorf("unknown auth subcommand %q (capture, add, list, test, identify, remove, import, lab-shape)", args[0])
	}
}

// cmdAuthJWT decodes a JWT (read-only). The signature is never printed.
func cmdAuthJWT(tok string) error {
	t, err := auth.Decode(tok)
	if err != nil {
		return err
	}
	fmt.Printf("alg: %s\nexpired: %v\nhas_role_claim: %v\nclaims: %v\n(signature redacted, never stored)\n",
		t.Algorithm, t.Expired, t.HasRoleClaim, core.Redact(fmt.Sprint(t.Claims)))
	if t.Algorithm == "none" {
		fmt.Println("note: alg=none — flag, not proof; validate before reporting.")
	}
	return nil
}

// cmdAuthAdd adds one session: --role names the account, and the
// cookie comes from --paste (stdin) or --file <path> (JSON or a
// raw header). The pasted value is never printed.
func cmdAuthAdd(args []string) error {
	role := flagVal(args, "--role", "")
	if role == "" {
		return fmt.Errorf("usage: shikari auth add --role <role> --paste (paste the cookie on stdin) or --file <cookies.json>")
	}
	var data []byte
	var err error
	switch {
	case flagVal(args, "--file", "") != "":
		data, err = os.ReadFile(flagVal(args, "--file", ""))
		if err != nil {
			return fmt.Errorf("auth add: cannot read file: %w", err)
		}
	case hasFlag(args, "--paste"):
		data, err = io.ReadAll(os.Stdin)
		if err != nil {
			return fmt.Errorf("auth add: cannot read paste: %w", err)
		}
	default:
		return fmt.Errorf("usage: shikari auth add --role %s --paste (or --file <cookies.json>)", role)
	}
	sess, warnings, err := sessions.ParseSessionInputWithWarnings(data, role)
	if err != nil {
		return fmt.Errorf("auth add: %v", err)
	}
	for _, w := range warnings {
		fmt.Printf("auth add: warning — %s\n", w)
	}
	// Bind to the target (--target, else scope target). A
	// target carried inside the JSON is preserved; a
	// contradicting capture target is a hard FAIL, never a
	// silent rebind (audit case 15).
	wantTarget := sessions.NormalizeTarget(flagVal(args, "--target", ""))
	if wantTarget == "" {
		if sc, serr := loadScope(args); serr == nil {
			wantTarget = sessions.NormalizeTarget(sc.Target)
		}
	}
	st := sessions.NewStore(sessionStorePath(args))
	existing, _ := st.Load()
	if err := sessions.ValidateCapture(sess, wantTarget, existing); err != nil {
		return fmt.Errorf("auth add: %v", err)
	}
	if sess.Target == "" {
		sess.Target = wantTarget
	}
	if err := st.Add(sess); err != nil {
		return fmt.Errorf("auth add: %v", err)
	}
	view := sess.View()
	fmt.Printf("auth: added session %s for target %s (%d cookie(s), %d auth header(s)):\n", role, domainOrDash(sess.Target), len(view.Cookies), len(view.Headers))
	for _, cv := range view.Cookies {
		fmt.Printf("  %s (hash %s, path %s%s)\n", cv.Name, cv.Hash, cv.Path, expirySuffix(cv.Expires))
	}
	for _, hn := range sessions.SortedHeaderNames(view.Headers) {
		fmt.Printf("  %s (hash %s, Bearer/CSRF capture)\n", hn, view.Headers[hn])
	}
	fmt.Printf("auth: stored 0600 in %s - the value is never printed or logged\n", st.Path)
	for _, line := range sessions.MarkerGuidanceLines(role, sess.Markers) {
		fmt.Println("auth: " + line)
	}
	return nil
}

func expirySuffix(exp string) string {
	if exp == "" {
		return ", no expiry recorded"
	}
	return ", expires " + exp
}

// cmdAuthList prints the masked session list: roles, cookie names,
// truncated hashes, expiry, live state when known. Never values.
func cmdAuthList(args []string) error {
	st := sessions.NewStore(sessionStorePath(args))
	all, err := st.Load()
	if err != nil {
		return fmt.Errorf("auth list: %v", err)
	}
	if len(all) == 0 {
		fmt.Println("auth: no sessions stored — add one with `shikari auth add --role test-a --paste`")
		return nil
	}
	fmt.Printf("auth: %d session(s) in %s (values never shown):\n", len(all), st.Path)
	for _, s := range all {
		view := s.View()
		fmt.Printf("  %s (target %s):\n", view.Role, domainOrDash(view.Target))
		for _, cv := range view.Cookies {
			fmt.Printf("    %s (domain %s, hash %s%s)\n", cv.Name, domainOrDash(cv.Domain), cv.Hash, expirySuffix(cv.Expires))
		}
		if s.IdentifiedAuthCookie != "" {
			fmt.Printf("    auth cookie: %s (%s, host %s)\n", s.IdentifiedAuthCookie, s.AuthConfidence, s.ProfileHost)
		} else {
			fmt.Printf("    auth cookie: unidentified — run `shikari auth identify` to test every cookie\n")
		}
		if s.Expired() {
			fmt.Printf("    state: expired by recorded expiry — %s\n", sessions.RecaptureMessage(s.Role, s.Target))
		}
	}
	return nil
}

func domainOrDash(d string) string {
	if d == "" {
		return "-"
	}
	return d
}

// cmdAuthTest live-checks every stored session against the
// scope's /api/user/me probe and prints the per-cookie table.
// Expired sessions are listed with their re-prompt instruction
// and the command exits 1 — a dead session must not silently
// pass a "test".
func cmdAuthTest(args []string) error {
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	inv, err := discovery.LoadInventory(".")
	if err != nil {
		inv = discovery.Inventory{}
	}
	st := sessions.NewStore(sessionStorePath(args))
	rawAll, err := loadStoredSessions(st.Path)
	if err != nil {
		return fmt.Errorf("auth test: %v", err)
	}
	// Only this scope target's sessions are probed — another
	// target's cookies are never sent here.
	raw := sessions.ForTarget(rawAll, s.Target)
	if len(raw) == 0 {
		fmt.Println("auth test: no sessions stored for this target — add one with `shikari auth add --role test-a --paste`")
		return nil
	}
	c := core.NewClient(s)
	base := probeBaseFromInv(inv, s)
	_, results, _ := liveCheckSessionsWithRoutes(c, base, raw, true, LiveProbeRoutes(inv, base))
	expired := sessions.ExpiredRoles(results)
	if len(expired) > 0 {
		return fmt.Errorf("auth test: %d session(s) expired (%s) — degraded: IDOR swap cannot run until re-captured (exact step per role above), then re-run `shikari auth test`", len(expired), strings.Join(expired, ", "))
	}
	fmt.Println("auth test: all stored sessions live or undecided (see states above)")
	return nil
}

// cmdAuthRemove deletes one role's session.
func cmdAuthRemove(args []string) error {
	role := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		role = args[0]
	}
	if role == "" {
		role = flagVal(args, "--role", "")
	}
	if role == "" {
		return fmt.Errorf("usage: shikari auth remove <role>")
	}
	st := sessions.NewStore(sessionStorePath(args))
	var found bool
	var err error
	if target := flagVal(args, "--target", ""); target != "" {
		found, err = st.RemoveTarget(target, role)
	} else {
		found, err = st.Remove(role)
	}
	if err != nil {
		return fmt.Errorf("auth remove: %v", err)
	}
	if !found {
		fmt.Printf("auth: no session for role %s — nothing removed\n", role)
		return nil
	}
	fmt.Printf("auth: removed session %s\n", role)
	return nil
}

// cmdAuthImport imports a whole sessions file: a JSON array of
// sessions, a {"sessions": [...]} object, or (with --role) one
// session's cookies. Each imported role replaces any stored
// session of the same role.
func cmdAuthImport(args []string) error {
	file := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		file = args[0]
	}
	if file == "" {
		file = flagVal(args, "--file", "")
	}
	if file == "" {
		return fmt.Errorf("usage: shikari auth import <file.json> [--role <role> for a single session's cookies]")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("auth import: cannot read %s: %w", file, err)
	}
	st := sessions.NewStore(sessionStorePath(args))
	wantTarget := sessions.NormalizeTarget(flagVal(args, "--target", ""))
	if wantTarget == "" {
		if sc, serr := loadScope(args); serr == nil {
			wantTarget = sessions.NormalizeTarget(sc.Target)
		}
	}
	existing, _ := st.Load()
	if role := flagVal(args, "--role", ""); role != "" {
		sess, warnings, err := sessions.ParseSessionInputWithWarnings(data, role)
		if err != nil {
			return fmt.Errorf("auth import: %v", err)
		}
		for _, w := range warnings {
			fmt.Printf("auth import: warning — %s\n", w)
		}
		if err := sessions.ValidateCapture(sess, wantTarget, existing); err != nil {
			return fmt.Errorf("auth import: %v", err)
		}
		if sess.Target == "" {
			sess.Target = wantTarget
		}
		if err := st.Add(sess); err != nil {
			return fmt.Errorf("auth import: %v", err)
		}
		fmt.Printf("auth: imported session %s (%d cookie(s)) from %s\n", role, len(sess.Cookies), file)
		return nil
	}
	imported, err := sessions.ParseSessionsFile(data)
	if err != nil {
		return fmt.Errorf("auth import: %v", err)
	}
	// Gate ALL imported sessions (domain-vs-target, distinct
	// by auth-cookie hash — including against each other)
	// before storing ANY: test-a == test-b in one file is a
	// hard FAIL with nothing stored (audit case 13).
	staged := append([]sessions.Session{}, existing...)
	for i := range imported {
		if err := sessions.ValidateCapture(imported[i], wantTarget, staged); err != nil {
			return fmt.Errorf("auth import: %v", err)
		}
		if imported[i].Target == "" {
			imported[i].Target = wantTarget
		}
		staged = append(staged, imported[i])
	}
	for _, sess := range imported {
		if err := st.Add(sess); err != nil {
			return fmt.Errorf("auth import: %v", err)
		}
	}
	roles := sessions.Roles(imported)
	fmt.Printf("auth: imported %d session(s) (%s) from %s\n", len(imported), strings.Join(roles, ", "), file)
	return nil
}

// cmdAuthIdentify runs per-site cookie identification (DESIGN.md
// §1.4, 3 Dec 2026) for every stored session: static ranking
// (Pass 0/1) + live ablation (Pass 2) against the probe routes
// (inventory-derived + host fallback). The outcome is written
// back to the store (identified_auth_cookie / auth_confidence
// / profile_host) and printed masked: names, scores, statuses
// and body-equality booleans only — never cookie values, never
// response bodies.
func cmdAuthIdentify(args []string) error {
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	inv, err := discovery.LoadInventory(".")
	if err != nil {
		inv = discovery.Inventory{}
	}
	st := sessions.NewStore(sessionStorePath(args))
	all, err := st.Load()
	if err != nil {
		return fmt.Errorf("auth identify: %v", err)
	}
	if len(all) == 0 {
		fmt.Println("auth identify: no sessions stored — add one with `shikari auth add --role test-a --paste`")
		return nil
	}
	c := core.NewClient(s)
	base := probeBaseFromInv(inv, s)
	routes := LiveProbeRoutes(inv, base)
	probe := func(u, header string) (int, string, error) {
		res, err := c.GetWithCookie(u, header)
		if err != nil {
			return 0, "", err
		}
		return res.Status, res.Body, nil
	}
	target := sessions.ProbeHost(base)
	for i := range all {
		id := sessions.IdentifyAuthCookie(probe, base, all[i], target, routes)
		sessions.ApplyIdentification(&all[i], id)
		fmt.Printf("auth identify %s: %s", all[i].Role, id.Confidence)
		if id.AuthCookie != "" {
			fmt.Printf(" — auth cookie %s", id.AuthCookie)
		}
		if id.SecondAuthCookie != "" {
			fmt.Printf(" (+ %s)", id.SecondAuthCookie)
		}
		if id.Route != "" {
			fmt.Printf(" (route %s)", id.Route)
		}
		fmt.Printf(" — %d request(s) sent\n", id.RequestsSent)
		for _, r := range id.Ranked {
			fmt.Printf("    %s: score %d [%s]\n", r.Name, r.Score, strings.Join(r.Signals, ", "))
		}
		for _, r := range id.Excluded {
			fmt.Printf("    %s: excluded (%s)\n", r.Name, r.Excluded)
		}
		for _, ev := range id.Ablations {
			fmt.Printf("    ablate %s: remove-flips=%v solo-reproduces=%v -> %s\n", ev.Name, ev.RemoveFlips, ev.SoloReproduces, ev.Verdict)
		}
		if id.Note != "" {
			fmt.Printf("    %s\n", id.Note)
		}
	}
	if err := st.Save(all); err != nil {
		return fmt.Errorf("auth identify: %v", err)
	}
	fmt.Println("auth identify: outcomes stored in config/sessions.json (identified_auth_cookie / auth_confidence / profile_host)")
	return nil
}

// LiveProbeRoutes builds the live-check / ablation probe routes
// for a run (3 Dec 2026, G6): the base-host defaults first
// (hostinger hpanel fallback when the base is a hostinger host),
// then authed-looking paths from the inventory (cap 4 routes
// total). Routes are tried in order until one decides.
func LiveProbeRoutes(inv discovery.Inventory, base string) []sessions.ProbeRoute {
	routes := sessions.DefaultProbeRoutes(base)
	seen := map[string]bool{}
	for _, r := range routes {
		seen[r.Host+"|"+r.Path] = true
	}
	for _, ep := range inv.Endpoints {
		if len(routes) >= 4 {
			break
		}
		p := ep.Path
		if i := strings.Index(p, "?"); i >= 0 {
			p = p[:i]
		}
		if !looksAuthedPath(p) {
			continue
		}
		if seen["|"+p] {
			continue
		}
		seen["|"+p] = true
		routes = append(routes, sessions.ProbeRoute{Path: p})
	}
	return routes
}

// looksAuthedPath reports whether an inventory path looks like
// an authenticated route (a candidate live-check probe): user /
// account / profile / auth / session / dashboard paths under
// /api (or the dashboard itself).
func looksAuthedPath(path string) bool {
	lower := strings.ToLower(path)
	for _, sub := range []string{"/api/user", "/api/account", "/api/me", "/api/profile", "/api/auth", "/api/session", "/api/dashboard", "/dashboard"} {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// loadStoredSessions loads sessions from path in structured form
// (core/sessions.Store). The v1 format preserves per-cookie
// expiry; legacy arrays parse to the same shape. The CLI paths
// that live-check use this — NOT core.LoadSessions, whose
// header-string form drops expiry, so a recorded past expiry
// would read as live (caught by the plan/57 expired test).
func loadStoredSessions(path string) ([]sessions.Session, error) {
	return sessions.NewStore(path).Load()
}
func toStructuredSessions(raw []core.Session) ([]sessions.Session, []string) {
	var out []sessions.Session
	var dropped []string
	for _, r := range raw {
		cookies, err := sessions.ParseHeaderCookies(r.Cookie)
		if err != nil {
			dropped = append(dropped, r.Role)
			fmt.Printf("sessions: role %s skipped — cookie header does not parse: %v\n", r.Role, err)
			continue
		}
		out = append(out, sessions.Session{Role: r.Role, Cookies: cookies})
	}
	return out, dropped
}

// toCoreSessions converts structured sessions back to the
// header-string form the hunters take — plus the structured
// cookies, so send paths can filter by domain/path (G2, 3 Dec
// 2026) instead of blasting one header at every host.
func toCoreSessions(structured []sessions.Session) []core.Session {
	out := make([]core.Session, 0, len(structured))
	for _, s := range structured {
		cs := core.Session{Role: s.Role, Target: s.Target, Cookie: s.Header(),
			Headers: s.Headers, Markers: s.Markers, IdentityHash: s.IdentityHash}
		for _, c := range s.Cookies {
			cs.Cookies = append(cs.Cookies, core.SessionCookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HostOnly: c.HostOnly, Expires: c.Expires, FlagsKnown: c.FlagsKnown})
		}
		out = append(out, cs)
	}
	return out
}

// probeBaseFromInv derives the live-check base from the inventory
// (first endpoint's scheme+host, which carries the twin's port),
// falling back to the scope target.
func probeBaseFromInv(inv discovery.Inventory, s *core.Scope) string {
	for _, ep := range inv.Endpoints {
		if u, err := url.Parse(ep.URL); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host
		}
	}
	if s != nil {
		return sessions.BaseURLFor(s.Target)
	}
	return ""
}

// liveCheckSessions runs the live check over the stored sessions
// and returns the LIVE core sessions (expired excluded, unknown
// kept), the per-role results, and the recorded primary-pair
// selection (rule engine). When verbose it prints the per-cookie
// table and the expired re-prompt lines. It never fails: an
// undecided session is recorded as unknown, and an empty store
// yields empty results with one "no session" line.
func liveCheckSessions(c *core.Client, base string, structured []sessions.Session, verbose bool) ([]core.Session, []sessions.LiveResult, string) {
	return liveCheckSessionsWithRoutes(c, base, structured, verbose, sessions.DefaultProbeRoutes(base))
}

// liveCheckSessionsWithRoutes is liveCheckSessions with an
// explicit probe-route set (inventory-derived + host fallback,
// see LiveProbeRoutes). Callers without an inventory in scope
// use liveCheckSessions (base-host defaults).
func liveCheckSessionsWithRoutes(c *core.Client, base string, structured []sessions.Session, verbose bool, routes []sessions.ProbeRoute) ([]core.Session, []sessions.LiveResult, string) {
	// Central isolation (bugs lane C): only exact-target
	// sessions for this client's scope are ever probed or
	// replayed. Main hunt / validate replay / dashboard used
	// to live-check EVERY stored session against the current
	// target, so a previous target's (or legacy unbound)
	// cookie could ride here. Callers that already filtered
	// (auth test, idor) are unaffected.
	if c != nil && c.Scope != nil && sessions.NormalizeTarget(c.Scope.Target) != "" {
		filtered := sessions.ForTarget(structured, c.Scope.Target)
		if verbose && len(filtered) < len(structured) {
			fmt.Printf("sessions: %d stored session(s) belong to other targets or are legacy unbound - excluded, never sent to %s\n", len(structured)-len(filtered), sessions.NormalizeTarget(c.Scope.Target))
		}
		structured = filtered
	}
	if len(structured) == 0 {
		if verbose {
			fmt.Println("sessions: none in config/sessions.json — auth-gated replay skipped (never faked)")
		}
		return nil, nil, ""
	}
	probe := func(u string, headers map[string]string) (int, error) {
		res, err := c.GetWithHeaders(u, headers)
		if err != nil {
			return 0, err
		}
		return res.Status, nil
	}
	results := sessions.LiveCheckHeadersAllWithRoutes(probe, base, structured, routes)
	if verbose {
		fmt.Printf("sessions live-check (base %s):\n", strings.TrimSuffix(base, "/"))
		for _, r := range results {
			fmt.Printf("  %s: %s — %s\n", r.Role, r.State, core.Redact(r.Note))
			if r.State == sessions.Expired {
				fmt.Printf("    %s\n", sessions.RecaptureMessage(r.Role, r.Target))
			}
		}
	}
	liveStructured := sessions.LiveSessions(structured, results)
	// next2 identity A!=B live wire: VerifyDistinctIdentities
	// existed but no caller ran it, so two captures of the
	// SAME account passed as a pair. Probe guest/A/B on the
	// identity routes now; same-account drops B from the live
	// pair (authz replay on one account proves nothing),
	// unknown stays named-unproven, never claimed distinct.
	if len(liveStructured) >= 2 && c != nil {
		if sel, serr := sessions.SelectPair(liveStructured); serr == nil {
			iprobe := func(u string, headers map[string]string) (int, string, error) {
				res, err := c.GetWithHeaders(u, headers)
				if err != nil || res == nil {
					return 0, "", err
				}
				return res.Status, res.Body, nil
			}
			verdict := sessions.VerifyDistinctIdentities(iprobe, base, liveStructured[sel.A], liveStructured[sel.B])
			if verbose {
				fmt.Printf("sessions identity A!=B: %s (%s)\n", verdict.Verdict, core.Redact(verdict.Note))
			}
			if verdict.Verdict == "same-account" {
				kept := liveStructured[:0]
				for i, ls := range liveStructured {
					if i != sel.B {
						kept = append(kept, ls)
					}
				}
				liveStructured = kept
			}
		}
	}
	live := toCoreSessions(liveStructured)
	selection := ""
	if sel, err := sessions.SelectPair(liveStructured); err == nil {
		selection = sel.Via + ": " + sel.Reason
		if verbose {
			fmt.Printf("sessions selection: %s (%s)\n", sel.RolesOf(liveStructured), sel.Reason)
		}
	} else if verbose {
		fmt.Printf("sessions selection: %v\n", err)
	}
	return live, results, selection
}

// modelCookiePlanner is the AI hook for cookie selection
// (plan/56 §3): it asks the configured provider which two roles
// should be A (owner) and B (other), given role names ONLY — no
// cookie value ever reaches the model. The reply is firewall
// scanned and JSON-parsed; any failure is an error and the caller
// falls back to the rule engine with the cause recorded.
func modelCookiePlanner(p ai.Provider) sessions.AIPlanner {
	return func(roles []string) (int, int, string, error) {
		prompt := fmt.Sprintf("You are selecting a cookie pair for a cross-account IDOR test. "+
			"Roles (names only, no credentials): %s. "+
			"Reply with JSON only, no other text: {\"a\": <index of the owner session>, \"b\": <index of the other session>, \"reason\": \"<one sentence>\"}. "+
			"Prefer a lower-privilege role as B when the roles suggest one.", strings.Join(roles, ", "))
		raw, err := p.Complete(prompt)
		if err != nil {
			return 0, 0, "", fmt.Errorf("model call failed: %v", err)
		}
		clean, _ := ai.Scan(raw)
		start := strings.Index(clean, "{")
		end := strings.LastIndex(clean, "}")
		if start < 0 || end <= start {
			return 0, 0, "", fmt.Errorf("model reply has no JSON object")
		}
		var ans struct {
			A      int    `json:"a"`
			B      int    `json:"b"`
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal([]byte(clean[start:end+1]), &ans); err != nil {
			return 0, 0, "", fmt.Errorf("model reply JSON does not parse: %v", err)
		}
		if ans.Reason == "" {
			ans.Reason = "selected this pair (no reason given)"
		}
		return ans.A, ans.B, ans.Reason, nil
	}
}

// selectPairForRun picks the primary pair for a run: the AI
// planner when --ai-select is given and a provider is configured,
// else the rule engine. The returned string is the recorded
// selection (via + reason); the deep replay still tries every
// live cookie in turn either way.
func selectPairForRun(args []string, liveStructured []sessions.Session) string {
	if !hasFlag(args, "--ai-select") {
		if sel, err := sessions.SelectPair(liveStructured); err == nil {
			return sel.Via + ": " + sel.Reason
		}
		return ""
	}
	prov, present, err := ai.NewProviderFromEnv()
	if err != nil || !present {
		fmt.Println("idor: --ai-select requested but no AI provider is configured (SHIKARI_AI_API_KEY unset) — rule engine used")
		if sel, err := sessions.SelectPair(liveStructured); err == nil {
			return sel.Via + ": " + sel.Reason
		}
		return ""
	}
	sel, err := sessions.SelectPairWithPlanner(liveStructured, modelCookiePlanner(prov))
	if err != nil {
		return ""
	}
	fmt.Printf("idor: AI planner (%s) selected %s — %s\n", prov.Name(), sel.RolesOf(liveStructured), sel.Reason)
	return sel.Via + ": " + sel.Reason
}

// distinctPeerIndices returns indices of distinct-account
// peer sessions: same-account duplicates dropped (first kept),
// test-admin dropped when at least two non-admin peers remain.
func distinctPeerIndices(structured []sessions.Session) []int {
	var idx []int
	for i, s := range structured {
		dup := false
		for _, j := range idx {
			if sessions.SameAccount(structured[j], s) {
				dup = true
				break
			}
		}
		if !dup {
			idx = append(idx, i)
		}
	}
	peers := 0
	for _, i := range idx {
		if structured[i].Role != "test-admin" {
			peers++
		}
	}
	if peers >= 2 {
		out := idx[:0]
		for _, i := range idx {
			if structured[i].Role != "test-admin" {
				out = append(out, i)
			}
		}
		idx = out
	}
	return idx
}

// listCrossCheck is the twin list-endpoint cross-check: what
// /api/idor-candidates names vs what the extractor found.
type listCrossCheck struct {
	Present            bool     `json:"present"`
	Listed             []string `json:"listed,omitempty"`
	MissingFromExtract []string `json:"missing_from_extract,omitempty"`
	ExtraInExtract     []string `json:"extra_in_extract,omitempty"`
	Agree              bool     `json:"agree"`
}

// idorReport is the full idor-run record (idor-report.json):
// live-check states, the recorded selection, the optional list
// cross-check, and the deep-replay report. Roles, statuses and
// URLs only — never cookie values.
type idorReport struct {
	Live           []sessions.LiveResult `json:"live_check,omitempty"`
	Selection      string                `json:"selection,omitempty"`
	ListCrossCheck *listCrossCheck       `json:"list_cross_check,omitempty"`
	Extracted      int                   `json:"extracted"`
	Tested         int                   `json:"tested"`
	Leaked         int                   `json:"leaked"`
	// NEXT33: named uncertain accounting (distinct
	// method+URL + per-pair reason rows). Uncertain is
	// never a candidate; it must survive the wrapper into
	// idor-report.json instead of being dropped here.
	Uncertain     int                   `json:"uncertain_distinct,omitempty"`
	UncertainRows []a01.UncertainRecord `json:"uncertain_rows,omitempty"`
	Endpoints     []a01.EndpointResult  `json:"endpoints"`
	// Cookie fix (3 Dec 2026): which flow ran, which expired
	// sessions were skipped (G4), and the one-account record.
	Mode           string                `json:"mode,omitempty"` // two-account|one-account|skipped-no-session
	SkippedExpired []string              `json:"skipped_expired,omitempty"`
	OneAccount     *a01.OneAccountReport `json:"one_account,omitempty"`
}

func newIDORReport(live []sessions.LiveResult, selection string, rep *a01.DeepReport) *idorReport {
	r := &idorReport{Live: live, Selection: selection}
	if rep != nil {
		r.Extracted = rep.Extracted
		r.Tested = rep.Tested
		r.Leaked = rep.Leaked
		r.Uncertain = rep.Uncertain
		r.UncertainRows = rep.UncertainRows
		r.Endpoints = rep.Endpoints
	}
	if r.Endpoints == nil {
		r.Endpoints = []a01.EndpointResult{}
	}
	return r
}

// crossCheckList fetches the /api/idor-candidates list endpoint
// (when the inventory has one) with session A's cookie and
// compares the listed paths with the extracted candidates.
func crossCheckList(c *core.Client, inv discovery.Inventory, extracted []a01.IDORCandidate, a core.Session) *listCrossCheck {
	var listURL string
	for _, ep := range inv.Endpoints {
		if strings.HasSuffix(ep.Path, "/idor-candidates") {
			listURL = ep.URL
			break
		}
	}
	if listURL == "" {
		return nil
	}
	res, err := c.GetWithCookie(listURL, a.HeaderForURL(listURL))
	if err != nil {
		return &listCrossCheck{Present: true, Agree: false}
	}
	var doc struct {
		Candidates []struct {
			Path string `json:"path"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal([]byte(res.Body), &doc); err != nil {
		return &listCrossCheck{Present: true, Agree: false}
	}
	cc := &listCrossCheck{Present: true}
	listedSet := map[string]bool{}
	for _, lc := range doc.Candidates {
		cc.Listed = append(cc.Listed, lc.Path)
		listedSet[lc.Path] = true
	}
	// Compare parameterized object routes only: the list names
	// object routes (path-numeric/path-uuid/query-id). The list
	// endpoint itself (kind "list") and gated non-id routes (kind
	// "gated") are extraction products, not listed objects, so
	// they must not count as disagreement.
	extractedSet := map[string]bool{}
	for _, e := range extracted {
		switch e.Kind {
		case "path-numeric", "path-uuid", "query-id":
			extractedSet[e.Endpoint.Path] = true
		}
	}
	for _, p := range cc.Listed {
		if !extractedSet[p] {
			cc.MissingFromExtract = append(cc.MissingFromExtract, p)
		}
	}
	for p := range extractedSet {
		if !listedSet[p] {
			cc.ExtraInExtract = append(cc.ExtraInExtract, p)
		}
	}
	cc.Agree = len(cc.MissingFromExtract) == 0 && len(cc.ExtraInExtract) == 0
	return cc
}

// cmdIdor runs the user's IDOR flow (plan/56 §1): extract all
// IDOR-candidate endpoints FIRST, live-check every cookie, select
// the pair (rule engine, or AI planner with --ai-select), then
// deep-test every candidate with both cookies. Candidates merge
// into candidates.json; the full run record goes to
// idor-report.json. No sessions → skipped, never faked. An
// expired session stops the run for that cookie with the
// re-prompt instruction.
func cmdIdor(args []string) error {
	// R2 mode (DESIGN.md §4, Gap 10): --run-dir (or any R2
	// flag) dispatches to the two-account authz driver. The
	// Wave-1 flow below runs EXACTLY as before when no R2
	// flag is present — it is covered by existing tests.
	if isR2IdorMode(args) {
		return cmdIdorR2(args)
	}
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	inv, err := discovery.LoadInventory(".")
	if err != nil {
		return fmt.Errorf("run `shikari discover` first: %w", err)
	}
	c := core.NewClient(s)
	rawAll, err := loadStoredSessions("config/sessions.json")
	if err != nil {
		return err
	}
	// P0-3: only THIS scope target's sessions (exact binding,
	// legacy unbound fallback) are live-checked/replayed.
	// Another target's cookies are never sent to this target.
	raw := sessions.ForTarget(rawAll, s.Target)
	if len(rawAll) > len(raw) {
		fmt.Printf("idor: %d stored session(s) belong to other targets — excluded, never sent to %s\n", len(rawAll)-len(raw), sessions.NormalizeTarget(s.Target))
	}
	// Step 1: extract FIRST, before any test.
	// Step 1: extract FIRST, before any test.
	extracted := a01.ExtractCandidates(inv)
	fmt.Printf("idor: extracted %d IDOR-candidate endpoint(s) from the inventory:\n", len(extracted))
	for _, e := range extracted {
		fmt.Printf("  %s %s [%s]%s\n", e.Endpoint.Method, e.Endpoint.Path, e.Kind, noteSuffix(e.Note))
	}
	rep := a01.SkippedReport(extracted, "", "skipped — no session: auth-gated, never faked")
	if len(raw) == 0 {
		fmt.Println("idor skipped — no session: auth-gated classes recorded as skipped — no session (add sessions with `shikari auth add --role <role> --paste`)")
		return writeJSON("idor-report.json", newIDORReport(nil, "", rep))
	}
	// Step 2: live-check every cookie (inventory-derived probe
	// routes + host fallback, G6).
	base := probeBaseFromInv(inv, s)
	live, results, _ := liveCheckSessionsWithRoutes(c, base, raw, true, LiveProbeRoutes(inv, base))
	// G4 (3 Dec 2026): one expired session no longer aborts
	// the whole run — it is skipped with its reason and the run
	// continues with the live sessions. A dead session is never
	// used; the skip is recorded in the report.
	expired := sessions.ExpiredRoles(results)
	if len(expired) > 0 {
		fmt.Printf("idor: skipped expired session(s) %s — re-add fresh cookies; continuing with %d live session(s)\n", strings.Join(expired, ", "), len(live))
	}
	if len(live) == 0 {
		fmt.Println("idor skipped — no session: no live sessions after live-check; auth-gated classes recorded as skipped — no session")
		rep := newIDORReport(results, "", a01.SkippedReport(extracted, "", "skipped — no session: no live sessions after live-check, never faked"))
		rep.Mode = "skipped-no-session"
		rep.SkippedExpired = expired
		return writeJSON("idor-report.json", rep)
	}
	if len(live) == 1 {
		return cmdIdorOneAccount(c, inv, s, args, results, expired, extracted, live)
	}
	// Step 3: select the pair (rule engine, or AI planner).
	// Drop same-account duplicates and, when two peer accounts
	// exist, the admin arm from the peer replay pool
	// (admin->user is not a BOLA proof; admin rides the R2
	// matrix). DeepReplay then only ever sees distinct peers
	// for this target.
	liveStructuredAll, _ := toStructuredSessions(live)
	peerIdx := distinctPeerIndices(liveStructuredAll)
	if len(peerIdx) < len(live) {
		fmt.Printf("idor: replay pool narrowed to %d distinct peer session(s) (same-account/admin arms excluded)\n", len(peerIdx))
		filteredLive := make([]core.Session, 0, len(peerIdx))
		filteredStructured := make([]sessions.Session, 0, len(peerIdx))
		for _, i := range peerIdx {
			filteredLive = append(filteredLive, live[i])
			filteredStructured = append(filteredStructured, liveStructuredAll[i])
		}
		live, liveStructuredAll = filteredLive, filteredStructured
	}
	if len(live) == 1 {
		return cmdIdorOneAccount(c, inv, s, args, results, expired, extracted, live)
	}
	liveStructured := liveStructuredAll
	selection := selectPairForRun(args, liveStructured)
	// Step 4: deep-test every candidate with both cookies.
	cands, deep := a01.DeepReplayWithOpts(c, inv, live, selection, a01.DeepReplayOpts{
		ApproveBodyID: approveWithConsent(args, ".", "idor-body"),
		ApproveWrite:  approveWithConsent(args, ".", "idor-write"),
	})
	rep = deep
	// Plan/73: DeepReplay numbers its candidates EV-A01-R001…
	// from a fresh counter, exactly like the hunt's own a01
	// replay — a standalone `idor` after a hunt re-issued
	// R001/R002 for different URLs, and the store (PRIMARY KEY
	// on id) silently overwrote one row with the other. Renumber
	// only the colliding IDs, continuing past the highest
	// EV-A01-R number already in candidates.json.
	if len(cands) > 0 {
		var prior []core.Candidate
		if data, err := os.ReadFile("candidates.json"); err == nil {
			_ = json.Unmarshal(data, &prior)
		}
		reassignCollidingIDs(prior, cands)
	}
	report := newIDORReport(results, selection, rep)
	report.Mode = "two-account"
	report.SkippedExpired = expired
	if len(live) > 0 {
		report.ListCrossCheck = crossCheckList(c, inv, extracted, live[0])
		if cc := report.ListCrossCheck; cc != nil {
			fmt.Printf("idor: list-endpoint cross-check: present=%v agree=%v (listed %d, missing-from-extract %v, extra-in-extract %v)\n",
				cc.Present, cc.Agree, len(cc.Listed), cc.MissingFromExtract, cc.ExtraInExtract)
		}
	}
	if err := writeJSON("idor-report.json", report); err != nil {
		return err
	}
	added := []core.Candidate{}
	if len(cands) > 0 {
		added = mergeCandidates(cands)
	}
	// Plan/73: the merge used to stop at candidates.json — the
	// store kept the pre-idor count while the file grew, so
	// `db status` and the dashboard disagreed with the file.
	// Record exactly the merged-in candidates plus a run row,
	// best-effort like the hunt (a store error never fails an
	// idor run that already wrote its JSON).
	if len(added) > 0 {
		if st := openRunStore("."); st != nil {
			defer st.Close()
			for _, cd := range added {
				_ = st.RecordCandidate(s.Target, cd, currentStoreSource())
			}
			recordStoreRun(st, store.Run{Kind: "idor", Target: s.Target, Status: "done",
				Candidates: len(added), Source: currentStoreSource()})
		}
	}
	fmt.Printf("idor done: %d extracted, %d tested, %d leaked -> idor-report.json (%d candidate(s) merged into candidates.json)\n",
		rep.Extracted, rep.Tested, rep.Leaked, len(cands))
	return nil
}

// cmdIdorOneAccount runs the one-account flow (DESIGN.md §3.2):
// harvest A's object ids, baseline-first reads, and — only
// with --approve — the enumeration variations. Candidates are
// L1 at best with ownership unconfirmed (see
// a01.OneAccountReplay). The expired-session skip (G4) is
// recorded on the report.
func cmdIdorOneAccount(c *core.Client, inv discovery.Inventory, s *core.Scope, args []string, results []sessions.LiveResult, expired []string, extracted []a01.IDORCandidate, live []core.Session) error {
	approved := bareApprove(args, "idor-replay") // --approve or per-run --auto-approve
	sess := live[0]
	fmt.Printf("idor: one live session (%s) — one-account mode: harvest + baseline-first variations (ownership unconfirmed, L1 at best)\n", sess.Role)
	if !approved {
		fmt.Println("idor: enumeration needs --approve — running harvest + baselines only")
	}
	objs := a01.HarvestObjectIDs(c, inv, sess)
	fmt.Printf("idor: harvested %d distinct object id(s) -> objects.jsonl\n", len(objs))
	if err := a01.WriteObjectsFile("objects.jsonl", objs); err != nil {
		fmt.Println("idor: warning — could not write objects.jsonl:", core.Redact(err.Error()))
	}
	rep := a01.OneAccountReplay(c, inv, sess, approved, objs)
	report := &idorReport{Live: results, Mode: "one-account", Selection: "one-account: " + sess.Role + " (no pair — single session)", SkippedExpired: expired, Extracted: len(extracted), Tested: rep.Tested, Leaked: rep.Leaked, OneAccount: rep, Endpoints: []a01.EndpointResult{}}
	if err := writeJSON("idor-report.json", report); err != nil {
		return err
	}
	added := []core.Candidate{}
	if len(rep.Candidates) > 0 {
		var prior []core.Candidate
		if data, err := os.ReadFile("candidates.json"); err == nil {
			_ = json.Unmarshal(data, &prior)
		}
		reassignCollidingIDs(prior, rep.Candidates)
		added = mergeCandidates(rep.Candidates)
	}
	if len(added) > 0 {
		if st := openRunStore("."); st != nil {
			defer st.Close()
			for _, cd := range added {
				_ = st.RecordCandidate(s.Target, cd, currentStoreSource())
			}
			recordStoreRun(st, store.Run{Kind: "idor", Target: s.Target, Status: "done",
				Candidates: len(added), Source: currentStoreSource()})
		}
	}
	fmt.Printf("idor done (one-account): %d extracted, %d harvested, %d tested, %d L1 candidate(s) -> idor-report.json (%d candidate(s) merged into candidates.json)\n",
		len(extracted), len(objs), rep.Tested, rep.Leaked, len(rep.Candidates))
	if rep.Note != "" {
		fmt.Printf("idor: %s\n", rep.Note)
	}
	return nil
}

// --- R2 two-account authorization engine (DESIGN.md §4) ---
//
// R2 mode is triggered by --run-dir (or any R2 flag) and
// reads R1 proxy session files ONLY (Gap 1): the Wave-1
// store (config/sessions.json) is NOT read here. The two
// stores have different identity models (proxy-run account
// labels vs pasted-cookie roles); the mode dispatch keeps
// them cleanly separate. The sanctioned meeting point is
// explicit import: --import-session copies a session INTO
// the run dir's sessions/ (0600), by operator action, never
// implicitly. A missing session file is reported as
// "sessions: 0, authz not run", never faked.
//
// R2 flags (Gap 10), all documented in the idor usage text:
//   --run-dir <dir>        REQUIRED — the R1 proxy run dir
//   --account-a / --account-b / --account-c <name> — account
//     labels; default: session files in <run-dir>/sessions/
//     sorted by name (a, b, then c/admin auto-resolved)
//   --session-a / --session-b <path> — explicit session-file
//     paths; override the sessions/ lookup
//   --admin-account <name> (+ --session-admin <path>) —
//     admin arm, only if supplied; never inferred
//   --objects — harvest-only mode (objects.jsonl + summary,
//     no replays)
//   --import-session --account <name> --from <file> —
//     import mode (requires --run-dir)
//   --think-time-ms <n> — fixed pause between sends,
//     default 1500 (Gap 3); negative rejected, 0 permitted
//   --limit <n> — batch limit, default 0 = replay all
//     (filtered set first, then the rest, by Ts then ID)
//   --approve — bare flag (state-changing replays,
//     enumeration, JWT)

// r2FlagPresent reports whether a flag is present either as
// "--flag value" or "--flag=value".
func r2FlagPresent(args []string, name string) bool {
	if hasFlag(args, name) {
		return true
	}
	return flagVal(args, name, "") != ""
}

// isR2IdorMode reports whether the idor invocation is an R2
// replay invocation (Gap 10).
func isR2IdorMode(args []string) bool {
	for _, name := range []string{"--run-dir", "--objects", "--import-session",
		"--account-a", "--account-b", "--account-c", "--admin-account",
		"--session-a", "--session-b", "--session-c", "--session-admin",
		"--think-time-ms", "--limit"} {
		if r2FlagPresent(args, name) {
			return true
		}
	}
	return false
}

// r2Flags is the parsed R2 invocation (Gap 10).
type r2Flags struct {
	runDir       string
	accountA     string
	accountB     string
	accountC     string
	adminAccount string
	sessionA     string
	sessionB     string
	sessionC     string
	sessionAdmin string
	objects      bool
	importMode   bool
	importAcct   string
	importFrom   string
	thinkTimeMs  int
	limit        int
	approved     bool
	cloneObject  string
}

// parseR2Flags parses the R2 flags (Gap 10). --run-dir is
// REQUIRED for R2 mode; --think-time-ms defaults to 1500
// (Gap 3) and --limit to 0 (no cap). Negative values are
// rejected; 0 is permitted for both.
func parseR2Flags(args []string) (r2Flags, error) {
	var f r2Flags
	f.runDir = flagVal(args, "--run-dir", "")
	if f.runDir == "" {
		return f, fmt.Errorf("idor R2 mode: --run-dir is required (the R1 proxy run dir holding requests.jsonl/responses.jsonl/sessions/)")
	}
	f.accountA = flagVal(args, "--account-a", "")
	f.accountB = flagVal(args, "--account-b", "")
	f.accountC = flagVal(args, "--account-c", "")
	f.adminAccount = flagVal(args, "--admin-account", "")
	f.sessionA = flagVal(args, "--session-a", "")
	f.sessionB = flagVal(args, "--session-b", "")
	f.sessionC = flagVal(args, "--session-c", "")
	f.sessionAdmin = flagVal(args, "--session-admin", "")
	f.objects = hasFlag(args, "--objects")
	f.importMode = hasFlag(args, "--import-session")
	f.importAcct = flagVal(args, "--account", "")
	if f.importAcct == "" {
		f.importAcct = flagVal(args, "--account-a", "")
	}
	f.importFrom = flagVal(args, "--from", "")
	thinkRaw := flagVal(args, "--think-time-ms", "1500")
	think, err := strconv.Atoi(thinkRaw)
	if err != nil {
		return f, fmt.Errorf("idor R2 mode: --think-time-ms %q is not a number", thinkRaw)
	}
	if think < 0 {
		return f, fmt.Errorf("idor R2 mode: --think-time-ms %d is negative (0 permitted, negative rejected)", think)
	}
	f.thinkTimeMs = think
	limitRaw := flagVal(args, "--limit", "0")
	limit, err := strconv.Atoi(limitRaw)
	if err != nil {
		return f, fmt.Errorf("idor R2 mode: --limit %q is not a number", limitRaw)
	}
	if limit < 0 {
		return f, fmt.Errorf("idor R2 mode: --limit %d is negative (0 = replay all)", limit)
	}
	f.limit = limit
	f.approved = bareApprove(args, "idor-replay") // --approve or per-run --auto-approve
	f.cloneObject = flagVal(args, "--clone-object", "")
	return f, nil
}

// bridgeWave1Sessions converts the Wave-1 pasted-cookie store
// (config/sessions.json in the working directory) into R2
// SessionFiles keyed by the scope target host (G5). Only
// cookies scoped to the target (or with no domain recorded)
// are carried over; foreign-domain cookies stay behind. The
// result is in-memory only — the run dir's sessions/ is never
// written. Nil when the store is missing, empty, or
// unreadable, or when no session carries a usable cookie.
func bridgeWave1Sessions(target string) []*intercept.SessionFile {
	raw, err := sessions.NewStore("config/sessions.json").Load()
	if err != nil || len(raw) == 0 {
		return nil
	}
	host := strings.ToLower(strings.TrimSpace(target))
	// Wave8-B: consume THIS target's pair by role (test-a owner,
	// test-b peer, test-c, test-admin), never file order and
	// never another target's sessions; identical peer dropped.
	picked := pickBridgeAccounts(raw, host)
	ordered := make([]sessions.Session, 0, len(picked))
	for _, role := range sessions.CaptureRoles {
		if s, ok := picked[role]; ok {
			ordered = append(ordered, s)
		}
	}
	var out []*intercept.SessionFile
	for _, s := range ordered {
		cookies := map[string]string{}
		for _, c := range s.Cookies {
			if c.Value == "" || c.Name == "" {
				continue
			}
			if c.Domain != "" && !sessions.DomainMatches(host, c.Domain) {
				continue
			}
			if c.HostOnly && c.Domain != "" && sessions.NormalizeTarget(c.Domain) != host {
				continue // host-only cookie: exact host only
			}
			cookies[c.Name] = c.Value
		}
		if len(cookies) == 0 && len(s.Headers) == 0 {
			continue
		}
		out = append(out, &intercept.SessionFile{
			Account:      s.Role,
			SessionID:    "wave1-store",
			CapturedAt:   time.Now(),
			Source:       "wave1-store",
			Hosts:        map[string]intercept.SessionHost{host: {Cookies: cookies, Headers: s.Headers}},
			Markers:      s.Markers,
			IdentityHash: s.IdentityHash,
		})
	}
	return out
}

// cmdIdorR2 runs the R2 driver (Gap 10).
func cmdIdorR2(args []string) error {
	f, err := parseR2Flags(args)
	if err != nil {
		return err
	}
	if f.importMode {
		// Import mode (Gap 1 sanctioned meeting point):
		// copies a session INTO <run-dir>/sessions/ at
		// 0600. Both shapes are accepted (SessionFile-Hosts
		// and EditThisCookie array); see authz.ImportSession.
		dest, err := authz.ImportSession(f.importAcct, f.importFrom, f.runDir)
		if err != nil {
			return err
		}
		fmt.Printf("idor: imported session for account %s -> %s (0600)\n", f.importAcct, dest)
		return nil
	}
	if f.objects {
		sum, err := authz.HarvestOnly(f.runDir)
		if err != nil {
			return err
		}
		fmt.Printf("idor: harvested %d distinct objects from %d recorded requests -> %s/objects.jsonl (no replays, harvest-only mode)\n",
			sum.DistinctObjects, sum.RequestsRecorded, f.runDir)
		return nil
	}
	// Resolve account defaults (Gap 10): the (up to) two
	// session files in <run-dir>/sessions/, sorted by
	// account name (A = first, B = second). Explicit names
	// override.
	if f.accountA == "" || f.accountB == "" {
		accounts, err := authz.ResolveSessionAccounts(f.runDir)
		if err != nil {
			return err
		}
		if f.accountA == "" && len(accounts) > 0 {
			f.accountA = accounts[0]
		}
		if f.accountB == "" && len(accounts) > 1 {
			f.accountB = accounts[1]
		}
		// Wave4-C: third peer + admin auto-resolve from the
		// captured session files (test-c / test-admin by name,
		// else the next unassigned accounts in sorted order).
		assigned := map[string]bool{f.accountA: true, f.accountB: true}
		for _, acct := range accounts {
			if acct == "test-admin" && f.adminAccount == "" {
				f.adminAccount = acct
				assigned[acct] = true
			}
		}
		for _, acct := range accounts {
			if !assigned[acct] && f.accountC == "" {
				f.accountC = acct
				assigned[acct] = true
			}
		}
	}
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	c := core.NewClient(s)
	d := &authz.Driver{
		Client:        c,
		Approved:      f.approved,
		ThinkTime:     time.Duration(f.thinkTimeMs) * time.Millisecond,
		AccountA:      f.accountA,
		AccountB:      f.accountB,
		AccountC:      f.accountC,
		AdminAccount:  f.adminAccount,
		EnumBound:     authz.DefaultEnumBound,
		CloneObjectID: f.cloneObject,
		Limit:         f.limit,
		Emit:          events.Emit,
	}
	if f.sessionA != "" {
		sf, err := authz.LoadSessionFile(f.sessionA)
		if err != nil {
			return err
		}
		d.SessionA = sf
	} else if f.accountA != "" {
		if sf, err := authz.LoadSessionFile(filepath.Join(f.runDir, "sessions", f.accountA+".json")); err == nil {
			d.SessionA = sf
		}
	}
	if f.sessionB != "" {
		sf, err := authz.LoadSessionFile(f.sessionB)
		if err != nil {
			return err
		}
		d.SessionB = sf
	} else if f.accountB != "" {
		if sf, err := authz.LoadSessionFile(filepath.Join(f.runDir, "sessions", f.accountB+".json")); err == nil {
			d.SessionB = sf
		}
	}
	if f.sessionC != "" {
		sf, err := authz.LoadSessionFile(f.sessionC)
		if err != nil {
			return err
		}
		d.SessionC = sf
		if d.AccountC == "" {
			d.AccountC = sf.Account
		}
	}
	if f.sessionAdmin != "" {
		sf, err := authz.LoadSessionFile(f.sessionAdmin)
		if err != nil {
			return err
		}
		d.SessionAdmin = sf
	} else if f.adminAccount != "" {
		if sf, err := authz.LoadSessionFile(filepath.Join(f.runDir, "sessions", f.adminAccount+".json")); err == nil {
			d.SessionAdmin = sf
		}
	}
	// G5 bridge (3 Dec 2026): when the run dir holds no R2
	// proxy sessions at all, fall back to the Wave-1
	// pasted-cookie store (config/sessions.json) — in memory,
	// as SessionFiles keyed by the scope target — so a user
	// who added logins in the TUI does not hit "sessions: 0"
	// with no pointer. Explicit --session-a/b and proxy files
	// always win; nothing is written to the run dir.
	if d.SessionA == nil && d.SessionB == nil && f.sessionA == "" && f.sessionB == "" {
		if bridged := bridgeWave1Sessions(s.Target); len(bridged) > 0 {
			d.SessionA = bridged[0]
			if len(bridged) > 1 {
				d.SessionB = bridged[1]
			}
			for _, sf := range bridged[2:] {
				if sf.Account == "test-admin" && d.SessionAdmin == nil {
					d.SessionAdmin = sf
					d.AdminAccount = sf.Account
				} else if d.SessionC == nil {
					d.SessionC = sf
					d.AccountC = sf.Account
				}
			}
			roles := make([]string, 0, len(bridged))
			for _, sf := range bridged {
				roles = append(roles, sf.Account)
			}
			fmt.Printf("idor R2: no proxy sessions in %s/sessions/ — using %d pasted session(s) from config/sessions.json (Wave-1 store) as accounts %s (in-memory only; nothing written to the run dir)\n", f.runDir, len(bridged), strings.Join(roles, ", "))
		}
	}
	runID := filepath.Base(filepath.Clean(f.runDir))
	if runID == "." || runID == string(filepath.Separator) || runID == "" {
		runID = gate.NewRunID()
	}
	sum, err := d.Run(f.runDir, runID)
	if err != nil {
		return err
	}
	if sum.AuthzNotRun {
		fmt.Printf("idor: %s\n", sum.NotRunReason)
		return nil
	}
	fmt.Printf("idor: authz done: %d recorded, %d replayed (%d skipped by --limit %d), %d bypassed, %d needs-review, %d distinct objects -> %s (replay/authz-%s.json, objects.jsonl, role-matrix.json, authz-candidates.md, summary.json/md)\n",
		sum.RequestsRecorded, sum.RequestsReplayed, sum.RequestsSkippedLimit, sum.Limit,
		sum.DistinctBypassed, sum.DistinctNeedsReview, sum.DistinctObjects, f.runDir, runID)
	return nil
}

func noteSuffix(note string) string {
	if note == "" {
		return ""
	}
	return " — " + note
}

// mergeCandidates appends new candidates to candidates.json,
// deduped by module+URL, preserving any prior candidates. It
// returns the candidates actually appended (the set the store
// must record — plan/73).
func mergeCandidates(newCands []core.Candidate) []core.Candidate {
	var prior []core.Candidate
	if data, err := os.ReadFile("candidates.json"); err == nil {
		_ = json.Unmarshal(data, &prior)
	}
	seen := map[string]bool{}
	for _, cd := range prior {
		seen[cd.Module+"|"+cd.URL] = true
	}
	added := []core.Candidate{}
	for _, cd := range newCands {
		if !seen[cd.Module+"|"+cd.URL] {
			prior = append(prior, cd)
			seen[cd.Module+"|"+cd.URL] = true
			added = append(added, cd)
		}
	}
	if prior == nil {
		prior = []core.Candidate{}
	}
	if err := writeJSON("candidates.json", prior); err != nil {
		fmt.Println("idor: warning — could not merge candidates.json:", core.Redact(err.Error()))
	}
	return added
}

var idorIDRe = regexp.MustCompile(`^EV-A01-R(\d+)$`)

// reassignCollidingIDs renumbers, in place, any new candidate whose
// ID is already used by a prior candidate (or by an earlier new
// one), continuing past the highest EV-A01-R number in use.
// IDs of any other shape are left alone — only the DeepReplay
// EV-A01-R counter can collide, and only colliding rows move, so
// stable IDs never churn (plan/73).
func reassignCollidingIDs(prior, newCands []core.Candidate) {
	used := map[string]bool{}
	maxN := 0
	for _, cd := range prior {
		used[cd.ID] = true
		if m := idorIDRe.FindStringSubmatch(cd.ID); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && n > maxN {
				maxN = n
			}
		}
	}
	for i := range newCands {
		m := idorIDRe.FindStringSubmatch(newCands[i].ID)
		if m == nil {
			used[newCands[i].ID] = true
			continue
		}
		if n, err := strconv.Atoi(m[1]); err == nil && n > maxN {
			maxN = n
		}
		if !used[newCands[i].ID] {
			used[newCands[i].ID] = true
			continue
		}
		maxN++
		newCands[i].ID = fmt.Sprintf("EV-A01-R%03d", maxN)
		used[newCands[i].ID] = true
	}
}
