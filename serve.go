package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"shikari/core"
	"shikari/core/sessions"
	"shikari/core/store"
	"shikari/discovery"
	"shikari/modules/bugclasses"
	"shikari/modules/psw"
)

//go:embed dashboard/index.html
var dashboardHTML []byte

// scanJob is the state of a dashboard-triggered scan. Scans run in
// the background; the dashboard polls /api/scan-status.
type scanJob struct {
	Status  string `json:"status"` // idle | running | done | failed
	Started string `json:"started_at,omitempty"`
	Ended   string `json:"ended_at,omitempty"`
	Message string `json:"message,omitempty"`
	// Target is the normalized host the scan ran (or is running)
	// against; empty means "the scope.yaml target" (old behaviour).
	Target string `json:"target,omitempty"`
}

// hunterStatus is one row of the dashboard's per-hunter table: how
// many candidates a hunter module produced in the last hunt. A
// module with 0 candidates ran and found nothing; a module that was
// skipped (gated) does not appear — its skip reason lives in the
// hunt's stdout, not in candidates.json, and is not faked here.
type hunterStatus struct {
	Module     string `json:"module"`
	Candidates int    `json:"candidates"`
}

// dashServer serves a read-only dashboard over a scan directory.
// The write actions are POST /api/scan, which runs discover +
// hunt --safe and refuses unless scope.yaml exists and
// destructive_tests is false, and the /api/sessions cookie editor
// (plan/56: localhost-only, values accepted on POST, stored 0600,
// never returned — GET lists masked views only).
type dashServer struct {
	dir     string
	mu      sync.Mutex
	job     scanJob
	runScan func(dir, target string) error
	mux     http.Handler
	// store is the shared SQLite store (core/store), opened lazily
	// when <dir>/shikari.db exists. Reads prefer the store (the
	// shared source of truth) and fall back to the JSON files on
	// dirs that only have JSON — the dashboard keeps working there.
	store *store.Store
}

func newDashServer(dir string, runScan func(dir, target string) error) *dashServer {
	s := &dashServer{dir: dir, job: scanJob{Status: "idle"}, runScan: runScan}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/inventory", s.handleFile("inventory.json"))
	mux.HandleFunc("/api/findings", s.handleFile("findings.json"))
	mux.HandleFunc("/api/candidates", s.handleFile("candidates.json"))
	mux.HandleFunc("/api/coverage", s.handleFile("coverage.json"))
	mux.HandleFunc("/api/graph", s.handleFile("graph.json"))
	mux.HandleFunc("/api/auto-summary", s.handleFile("auto-summary.json"))
	mux.HandleFunc("/api/rejected", s.handleFile("rejected.json"))
	mux.HandleFunc("/api/ai-draft", s.handleText("ai-draft.md"))
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/scan-status", s.handleScanStatus)
	// Cookie editor (plan/56): the dashboard's session endpoints.
	// Localhost-only by the serve bind; values are accepted on
	// POST, stored 0600, and NEVER returned — GET lists masked
	// views only (name + truncated hash + expiry + role).
	mux.HandleFunc("/api/sessions", s.handleSessions)
	mux.HandleFunc("/api/sessions/test", s.handleSessionsTest)
	// Guard EVERY route, reads included: a DNS-rebinding page
	// (attacker host resolving to 127.0.0.1) otherwise reads
	// findings/sessions same-origin via GET, which the old
	// write-only guard let through.
	s.mux = guardLocalHandler(mux)
	return s
}

// defaultRunScan runs discover + hunt --safe with the current
// binary, in dir. It is the only scan path the dashboard offers:
// --safe is hardcoded, so the dashboard can never start an unsafe
// hunt, and scope.yaml is enforced by both commands themselves.
// When target is non-empty it is the normalized in-scope host the
// server already checked (handleScan) — it is passed through as
// discover/hunt --target, which re-checks HostAllowed before
// running anything, so a forged request can never smuggle an
// out-of-scope target past the server check.
// The whole scan is bounded by scanTimeout (plan/47): a hung
// discover/hunt used to leave the dashboard job "running" forever
// with no way out except killing the server.
const scanTimeout = 20 * time.Minute

func defaultRunScan(dir, target string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	modules := "a01,a05,h02,h16_clientside,pack-live,pack-inventory,ai-pack"
	if len(bugclasses.All) > 0 {
		modules += ",bugclasses"
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	defer cancel()
	discoverArgs := []string{"discover", "--out", dir}
	huntArgs := []string{"hunt", "--modules", modules, "--safe"}
	if target != "" {
		discoverArgs = append(discoverArgs, "--target", target)
		huntArgs = append(huntArgs, "--target", target)
	}
	for _, args := range [][]string{discoverArgs, huntArgs} {
		cmd := exec.CommandContext(ctx, exe, args...)
		cmd.Dir = dir
		// Dashboard-triggered scans write their store rows with
		// source "web" (core/store, plan/45).
		cmd.Env = append(os.Environ(), "SHIKARI_SOURCE=web")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s failed: %w: %s", args[0], err, core.Redact(string(out)))
		}
	}
	return nil
}

// storeForRead opens (once) and returns the shared store for this
// dashboard dir, or nil when there is no store file yet. A scan
// started after the server can create the file later, so the
// existence check runs on every call; a corrupt/unopenable store
// also yields nil (JSON fallback) rather than an error page.
func (s *dashServer) storeForRead() *store.Store {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store != nil {
		return s.store
	}
	path := store.DefaultPath(s.dir)
	if _, err := os.Stat(path); err != nil {
		return nil
	}
	st, err := store.Open(path)
	if err != nil {
		return nil
	}
	s.store = st
	return st
}

// storeTarget reads the scan target from inventory.json (the store
// holds endpoints/findings per target but no target list, and the
// inventory file is always present when the store is — the store is
// written after the JSON). When inventory.json is absent the store
// itself is the fallback: its most recently seen target (plan/73 —
// hiding the JSON report files must not blank the dashboard when
// the store still holds the data).
func (s *dashServer) storeTarget() string {
	var inv discovery.Inventory
	if s.readJSONFile("inventory.json", &inv) {
		return inv.Target
	}
	if st := s.storeForRead(); st != nil {
		if targets, err := st.Targets(); err == nil && len(targets) > 0 {
			return targets[0]
		}
	}
	return ""
}

func (s *dashServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(dashboardHTML)
}

// handleHealth is the liveness probe (plan/47): no scan state, no
// store read — it answers even when the scan dir is empty, so the
// IDE (extension.js) and any supervisor can tell "server up" from
// "server up but no scan yet". store_ok reports whether the shared
// store file exists in the scan dir.
func (s *dashServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	_, storeErr := os.Stat(store.DefaultPath(s.dir))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":   "ok",
		"version":  version,
		"dir":      s.dir,
		"store_ok": storeErr == nil,
	})
}

// Close releases the lazily opened shared store, if any. Called on
// graceful shutdown so the SQLite file is closed cleanly.
func (s *dashServer) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store != nil {
		_ = s.store.Close()
		s.store = nil
	}
}

func (s *dashServer) readJSONFile(name string, v any) bool {
	data, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return false
	}
	return json.Unmarshal(data, v) == nil
}

func (s *dashServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	var inv discovery.Inventory
	hasInv := s.readJSONFile("inventory.json", &inv)
	var cands []core.Candidate
	var findings []core.Candidate
	// Shared store (core/store, plan/45): when a store exists,
	// candidates/findings come from it (the shared source of
	// truth); otherwise the JSON files. Counts and the JSON shape
	// are identical either way; a store error falls back to files.
	// The target comes from inventory.json when present, else from
	// the store itself (plan/73) — a missing inventory file must
	// not zero the status when the store holds the data.
	fromStore := false
	endpoints := len(inv.Endpoints)
	if target := s.storeTarget(); target != "" {
		if st := s.storeForRead(); st != nil {
			if cc, err := st.CandidatesByTarget(target); err == nil {
				if ff, err := st.FindingsByTarget(target); err == nil {
					cands, findings, fromStore = cc, ff, true
				}
			}
			if !hasInv {
				if eps, err := st.EndpointsByTarget(target); err == nil {
					endpoints = len(eps)
				}
			}
		}
	}
	if !fromStore {
		s.readJSONFile("candidates.json", &cands)
		s.readJSONFile("findings.json", &findings)
	}
	// Plan/81: never report a labelled candidate as confirmed —
	// a stale findings.json or store row holding the withdrawn
	// EV-H16 echoes must not inflate /api/status. Demoted rows
	// count as candidates instead.
	{
		confirmed, demoted := core.SplitConfirmed(findings)
		findings = confirmed
		if len(demoted) > 0 {
			seen := map[string]bool{}
			for _, c := range cands {
				seen[c.ID] = true
			}
			for _, c := range demoted {
				if !seen[c.ID] {
					cands = append(cands, c)
				}
			}
		}
	}
	var cov discovery.Coverage
	hasCov := s.readJSONFile("coverage.json", &cov)
	var graph discovery.Graph
	hasGraph := s.readJSONFile("graph.json", &graph)
	byModule := map[string]int{}
	for _, c := range cands {
		byModule[c.Module]++
	}
	var hunters []hunterStatus
	for _, m := range []string{"a01_access", "a05_config", "h02_bundle", "h16_clientside",
		"h04_nexthunt", "h19_edge", "h25_pwa", "h11_websocket", "h32_dns", "h43_egress",
		"h56_liveuser", "h51_nhi", "ai_draft"} {
		if n, ok := byModule[m]; ok {
			hunters = append(hunters, hunterStatus{Module: m, Candidates: n})
		}
	}
	// Bug-class hunters (plan/38): one row per registered bc_* hunter,
	// built dynamically from bugclasses.All so a new slug needs no
	// dashboard change. A row appears only when that module actually
	// produced candidates — no count is invented for a module that
	// did not run. Plus an aggregate "bugclasses" row.
	bcTotal := 0
	for _, h := range bugclasses.All {
		module := "bc_" + h.Meta().Slug
		if n, ok := byModule[module]; ok {
			bcTotal += n
			hunters = append(hunters, hunterStatus{Module: module, Candidates: n})
		}
	}
	if bcTotal > 0 {
		hunters = append(hunters, hunterStatus{Module: "bugclasses", Candidates: bcTotal})
	}
	// PortSwigger hunters (plan/58): one row per registered psw_*
	// hunter, built dynamically from psw.All, plus an aggregate
	// "psw" row — same shape as bugclasses above.
	pswTotal := 0
	for _, h := range psw.All {
		module := "psw_" + h.Meta().Slug
		if n, ok := byModule[module]; ok {
			pswTotal += n
			hunters = append(hunters, hunterStatus{Module: module, Candidates: n})
		}
	}
	if pswTotal > 0 {
		hunters = append(hunters, hunterStatus{Module: "psw", Candidates: pswTotal})
	}
	if hunters == nil {
		hunters = []hunterStatus{}
	}
	coverage := ""
	if hasCov {
		coverage = cov.Summary()
	}
	status := map[string]any{
		"target":        s.storeTarget(),
		"scope_targets": s.scopeTargets(),
		"has_inventory": hasInv,
		"endpoints":     endpoints,
		"candidates":    len(cands),
		"confirmed":     len(findings),
		"coverage":      coverage,
		"graph_nodes":   len(graph.Nodes),
		"graph_edges":   len(graph.Edges),
		"has_graph":     hasGraph,
		"hunter_status": hunters,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

// handleFile serves one scan-output JSON file from the scan dir.
// findings.json and candidates.json come from the shared store
// when one exists (same JSON shape — arrays of candidates);
// inventory.json is always served from the file, because the store
// has no Generated timestamp and reconstructing it would change
// the shape (plan/45). coverage.json, graph.json, rejected.json
// and ai-draft.md have no store collection and are always served
// from files unchanged.
func (s *dashServer) handleFile(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if (name == "findings.json" || name == "candidates.json") && s.storeForRead() != nil {
			if target := s.storeTarget(); target != "" {
				var rows []core.Candidate
				var err error
				if name == "findings.json" {
					rows, err = s.storeForRead().FindingsByTarget(target)
				} else {
					rows, err = s.storeForRead().CandidatesByTarget(target)
				}
				if err == nil {
					if rows == nil {
						rows = []core.Candidate{}
					}
					// Plan/81: never serve a labelled candidate
					// as a confirmed finding, even from the store.
					if name == "findings.json" {
						rows, _ = core.SplitConfirmed(rows)
						if rows == nil {
							rows = []core.Candidate{}
						}
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(rows)
					return
				}
			}
		}
		data, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `{"error": "%s not found — run a scan first"}`, name)
			return
		}
		// Plan/81: same filter for the file fallback — a stale
		// findings.json holding withdrawn H16 rows must not be
		// served as confirmed findings.
		if name == "findings.json" {
			var rows []core.Candidate
			if err := json.Unmarshal(data, &rows); err == nil {
				rows, _ = core.SplitConfirmed(rows)
				if rows == nil {
					rows = []core.Candidate{}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(rows)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(data)
	}
}

// handleText serves one scan-output text file (e.g. ai-draft.md)
// from the scan dir as text/plain. 404 text when missing.
// ai-draft.md falls back to the shared store (plan/73): `ai
// --plan` records the draft there as well as the file, so hiding
// the file must not blank /api/ai-draft when the store holds it.
func (s *dashServer) handleText(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := os.ReadFile(filepath.Join(s.dir, name))
		if err != nil && name == "ai-draft.md" {
			if st := s.storeForRead(); st != nil {
				if target := s.storeTarget(); target != "" {
					if drafts, derr := st.AIDraftsByTarget(target); derr == nil && len(drafts) > 0 {
						data, err = []byte(drafts[0].Content), nil
					}
				}
			}
		}
		if err != nil {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, "%s not found — run a scan first", name)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(data)
	}
}

// handleScan starts a background safe scan. It refuses when there
// is no scope.yaml, when destructive_tests is true, or when a scan
// is already running. The request may carry an optional JSON body
// {"target": "<host|URL>"} (plan/80): the target is normalized and
// must already be in scope.yaml (target/in_scope, out_of_scope
// excluded) — anything else is a 403 and no scan starts. A
// malformed body is a 400. With no target the old behaviour runs:
// the scope.yaml target. --safe stays hardcoded and the
// destructive_tests refusal is unchanged.
// guardLocalWrite refuses cross-origin / DNS-rebinding access:
// every request must carry a loopback Host and, when an Origin
// is present, a loopback Origin. Without it any website could
// form-POST /api/scan (or plant a session) at 127.0.0.1, and a
// DNS-rebinding host could READ findings/masked sessions via
// GET (the old write-only guard passed GET/HEAD unchecked).
func guardLocalWrite(w http.ResponseWriter, r *http.Request) bool {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host != "localhost" {
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !ip.IsLoopback() {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error": "forbidden host"}`))
			return false
		}
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		oh := strings.TrimPrefix(strings.TrimPrefix(origin, "http://"), "https://")
		if h, _, err := net.SplitHostPort(oh); err == nil {
			oh = h
		}
		oh = strings.Trim(oh, "[]")
		if oh != "localhost" {
			ip := net.ParseIP(oh)
			if ip == nil || !ip.IsLoopback() {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error": "forbidden origin"}`))
				return false
			}
		}
	}
	return true
}

// guardLocalHandler applies guardLocalWrite to every route.
func guardLocalHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !guardLocalWrite(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *dashServer) handleScan(w http.ResponseWriter, r *http.Request) {
	if !guardLocalWrite(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error": "POST only"}`))
		return
	}
	scope, err := core.LoadScope(filepath.Join(s.dir, "config", "scope.yaml"))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error": "config/scope.yaml missing — run 'shikari init' first"}`))
		return
	}
	if err := scope.Validate(); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"error": "config/scope.yaml invalid: %s"}`, core.Redact(err.Error()))
		return
	}
	if scope.DestructiveTests {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error": "destructive_tests is true in scope.yaml — dashboard scans are --safe only"}`))
		return
	}
	// Optional target (plan/80). An empty body means "scope.yaml
	// target" exactly as before; a present-but-malformed body is
	// a 400 and starts nothing.
	target := ""
	var body struct {
		Target string `json:"target"`
	}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil && err != io.EOF {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error": "request body must be JSON {\"target\": \"<host|URL>\"}"}`))
			return
		}
	}
	if body.Target != "" {
		host, err := core.NormalizeTargetInput(body.Target)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"error": "target invalid: %s"}`, core.Redact(err.Error()))
			return
		}
		if !scope.HostAllowed(host) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = fmt.Fprintf(w, `{"error": "target %q is not in scope.yaml — add it to in_scope first"}`, host)
			return
		}
		target = host
	}
	s.mu.Lock()
	if s.job.Status == "running" {
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error": "a scan is already running"}`))
		return
	}
	s.job = scanJob{Status: "running", Started: time.Now().UTC().Format(time.RFC3339), Target: target}
	s.mu.Unlock()
	go func() {
		err := s.runScan(s.dir, target)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.job.Ended = time.Now().UTC().Format(time.RFC3339)
		if err != nil {
			s.job.Status = "failed"
			s.job.Message = core.Redact(err.Error())
		} else {
			s.job.Status = "done"
			s.job.Message = "discover + hunt --safe finished"
		}
	}()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"status": "running"}`))
}

// scopeTargets returns the hosts a dashboard scan may run against
// (plan/80): the scope.yaml target + in_scope, minus out_of_scope.
// Hostnames only — no secrets — so it is safe to expose read-only
// in /api/status for the target dropdown. A missing or invalid
// scope file yields an empty list, never an error page.
func (s *dashServer) scopeTargets() []string {
	scope, err := core.LoadScope(filepath.Join(s.dir, "config", "scope.yaml"))
	if err != nil {
		return []string{}
	}
	if tgts := scope.ScopeTargets(); tgts != nil {
		return tgts
	}
	return []string{}
}

func (s *dashServer) handleScanStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.job)
}

// sessionStore returns the session store for the dashboard dir.
func (s *dashServer) sessionStore() *sessions.Store {
	return sessions.NewStore(sessions.DefaultPath(s.dir))
}

// maskedSessions renders the stored sessions as masked views —
// the only shape the dashboard ever returns.
func (s *dashServer) maskedSessions() ([]sessions.SessionView, error) {
	all, err := s.sessionStore().Load()
	if err != nil {
		return nil, err
	}
	views := make([]sessions.SessionView, 0, len(all))
	for _, sess := range all {
		views = append(views, sess.View())
	}
	return views, nil
}

func writeSessionError(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": core.Redact(err.Error())})
}

// handleSessions is the dashboard cookie editor endpoint:
// GET lists masked sessions; POST adds/replaces one session from
// {"role":..., "input": "<paste or JSON>"}; DELETE ?role= removes
// one. The posted cookie value is parsed, stored 0600, and never
// echoed back — the response carries the masked view only.
func (s *dashServer) handleSessions(w http.ResponseWriter, r *http.Request) {
	if !guardLocalWrite(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		views, err := s.maskedSessions()
		if err != nil {
			writeSessionError(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"sessions": views})
	case http.MethodPost:
		var body struct {
			Role  string `json:"role"`
			Input string `json:"input"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
			writeSessionError(w, http.StatusBadRequest, fmt.Errorf("request must be JSON {\"role\":..., \"input\":...}"))
			return
		}
		sess, err := sessions.ParseSessionInput([]byte(body.Input), body.Role)
		if err != nil {
			writeSessionError(w, http.StatusBadRequest, err)
			return
		}
		if err := s.sessionStore().Add(sess); err != nil {
			writeSessionError(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"session": sess.View()})
	case http.MethodDelete:
		role := r.URL.Query().Get("role")
		if role == "" {
			writeSessionError(w, http.StatusBadRequest, fmt.Errorf("DELETE /api/sessions needs ?role=<role>"))
			return
		}
		found, err := s.sessionStore().Remove(role)
		if err != nil {
			writeSessionError(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"removed": found, "role": role})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error": "GET, POST or DELETE only"}`))
	}
}

// handleSessionsTest live-checks every stored session (POST) with
// the same /api/user/me probe the CLI uses, against the scan dir's
// scope/inventory base. Expired roles are reported with their
// state — the dashboard shows the re-prompt in the modal text,
// it never proceeds with a dead session.
func (s *dashServer) handleSessionsTest(w http.ResponseWriter, r *http.Request) {
	if !guardLocalWrite(w, r) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte(`{"error": "POST only"}`))
		return
	}
	scope, err := core.LoadScope(filepath.Join(s.dir, "config", "scope.yaml"))
	if err != nil {
		writeSessionError(w, http.StatusBadRequest, fmt.Errorf("config/scope.yaml missing — run 'shikari init' first"))
		return
	}
	if err := scope.Validate(); err != nil {
		writeSessionError(w, http.StatusBadRequest, err)
		return
	}
	var inv discovery.Inventory
	_ = s.readJSONFile("inventory.json", &inv)
	raw, err := loadStoredSessions(filepath.Join(s.dir, "config", "sessions.json"))
	if err != nil {
		writeSessionError(w, http.StatusInternalServerError, err)
		return
	}
	if len(raw) == 0 {
		_ = json.NewEncoder(w).Encode(map[string]any{"results": []sessions.LiveResult{}})
		return
	}
	c := core.NewClient(scope)
	base := probeBaseFromInv(inv, scope)
	_, results, _ := liveCheckSessions(c, base, raw, false)
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
}

// cmdServe starts the dashboard server. It binds loopback only:
// a non-loopback --addr (0.0.0.0, ::, empty host) is refused, so
// the dashboard is never accidentally exposed on the network.
// Timeouts bound every request (plan/47); SIGINT/SIGTERM shuts the
// server down gracefully and closes the shared store cleanly.
func cmdServe(args []string) error {
	addr := flagVal(args, "--addr", "127.0.0.1:8765")
	dir := flagVal(args, "--dir", ".")
	// Loopback ONLY, same validator as the MITM proxy: the
	// old check blocked 0.0.0.0/::/empty but let a LAN IP
	// (192.168.x.x) expose the dashboard, scan trigger and
	// session-cookie editor to the network with no auth.
	if err := validateLoopback(addr); err != nil {
		return fmt.Errorf("serve refuses non-loopback bind %q (use 127.0.0.1): %w", addr, err)
	}
	s := newDashServer(dir, defaultRunScan)
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	fmt.Printf("SHIKARI dashboard at http://%s/ (read-only; scans run --safe only, scope.yaml enforced)\n", addr)
	fmt.Println("serve: Ctrl-C stops it (graceful shutdown, store closed)")
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-quit
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
	err := srv.ListenAndServe()
	s.Close()
	if err == http.ErrServerClosed {
		fmt.Println("serve stopped")
		return nil
	}
	return err
}
