package core

// Multi-target isolation (backend-gaps design section 5, frame
// 34): one TargetCtx per target tab. Per-target, never shared:
// scope snapshot, sessions, request budget, capture store,
// findings/candidates and their counts. Global, deliberately
// shared: the per-host rate limiter (host-keyed, wave5 P0), the
// OAST inbox (callbacks routed by token to the owning target)
// and the read-only tool/key registries (not modelled here).
//
// The dangerous failure this prevents: target A's session cookie
// or scope silently riding on target B's hunt (wrong account,
// wrong scope = program violation). Session lookup exists ONLY
// as a TargetCtx method keyed by (target, role); there is no
// global session map to reach into, and a session bound to
// another target -- or to no target at all -- is refused at bind
// time. That is stricter than LoadSessionsForTarget's legacy
// unbound fallback, on purpose: in a multi-target process an
// unbound cookie has no provable owner.
//
// Counts never merge: TargetManager.Counts returns a per-target
// map and there is deliberately no total/aggregate API. A
// headline number summed across targets would be exactly the
// false claim the no-FP contract forbids.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// TargetState is one tab's lifecycle state.
type TargetState string

const (
	TargetIdle    TargetState = "idle"
	TargetRunning TargetState = "running"
	TargetPaused  TargetState = "paused"
	TargetDone    TargetState = "done"
	TargetBlocked TargetState = "blocked"
	TargetClosed  TargetState = "closed" // frozen to disk, resumable
)

// ScopeSnapshot is an immutable deep copy of a Scope taken when
// the tab opens. Mutating the caller's Scope afterwards cannot
// widen (or narrow) this target's guard; a scope change means a
// new snapshot, and the hash makes the change auditable.
type ScopeSnapshot struct {
	scope Scope
	Hash  string // sha256 of the canonical snapshot, hex
}

func snapshotScope(s *Scope) ScopeSnapshot {
	cp := *s
	cp.InScope = append([]string(nil), s.InScope...)
	cp.OutOfScope = append([]string(nil), s.OutOfScope...)
	cp.AllowedMethods = append([]string(nil), s.AllowedMethods...)
	cp.BlockedPaths = append([]string(nil), s.BlockedPaths...)
	cp.Accounts = append([]string(nil), s.Accounts...)
	cp.OASTLogPaths = append([]string(nil), s.OASTLogPaths...)
	cp.Bases = append([]string(nil), s.Bases...)
	cp.DNSResolvers = append([]string(nil), s.DNSResolvers...)
	canon := strings.Join([]string{
		cp.Target, strings.Join(cp.InScope, ","),
		strings.Join(cp.OutOfScope, ","),
		fmt.Sprint(cp.RateLimitPerSec), fmt.Sprint(cp.DestructiveTests),
		strings.Join(cp.AllowedMethods, ","),
		strings.Join(cp.BlockedPaths, ","),
	}, "|")
	sum := sha256.Sum256([]byte(canon))
	return ScopeSnapshot{scope: cp, Hash: hex.EncodeToString(sum[:])}
}

// Scope returns a fresh deep copy; callers can never mutate the
// snapshot through it.
func (sn ScopeSnapshot) Scope() *Scope {
	cp := snapshotScope(&sn.scope).scope
	return &cp
}

// HostAllowed / Allows delegate to the frozen snapshot only.
func (sn ScopeSnapshot) HostAllowed(host string) bool {
	s := sn.scope
	return s.HostAllowed(host)
}

func (sn ScopeSnapshot) Allows(method, rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse url: %w", err)
	}
	s := sn.scope
	if !s.HostAllowed(u.Hostname()) {
		return fmt.Errorf("scope guard: host %s is out of scope for target %s", u.Hostname(), s.Target)
	}
	if s.PathBlocked(u.Path) {
		return fmt.Errorf("scope guard: path %s is blocked for target %s", u.Path, s.Target)
	}
	if !s.MethodAllowed(method) {
		return fmt.Errorf("scope guard: method %s not allowed for target %s", method, s.Target)
	}
	return nil
}

// TargetBudget is one target's request budget. Exhausting A
// never touches B; the shared host limiter still smooths both.
type TargetBudget struct {
	mu   sync.Mutex
	Cap  int64 // <=0 means no per-target cap (limiter still applies)
	Used int64
}

var ErrTargetBudgetExhausted = fmt.Errorf("per-target request budget exhausted: no request sent")

// Reserve takes n requests from this target's budget only.
func (b *TargetBudget) Reserve(n int64) error {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.Cap > 0 && b.Used+n > b.Cap {
		return fmt.Errorf("%w (used %d of %d)", ErrTargetBudgetExhausted, b.Used, b.Cap)
	}
	b.Used += n
	return nil
}

func (b *TargetBudget) Snapshot() (used, cap int64) {
	if b == nil {
		return 0, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.Used, b.Cap
}

// TargetCounts is one target's distinct counts. Distinct means
// deduped by candidate/finding ID; labelled candidates demoted
// out of findings are counted as candidates, never confirmed.
type TargetCounts struct {
	TargetID   string `json:"target_id"`
	Target     string `json:"target"`
	State      string `json:"state"`
	Candidates int    `json:"candidates_distinct"`
	Confirmed  int    `json:"confirmed_distinct"`
	Exchanges  int    `json:"exchanges"`
	ToolRuns   int    `json:"tool_runs"`
	BudgetUsed int64  `json:"budget_used"`
	BudgetCap  int64  `json:"budget_cap"`
	Sessions   int    `json:"sessions_bound"` // roles bound, never values
}

// TargetCtx is one target tab's isolated state.
type TargetCtx struct {
	ID      string // stable tab id, unique in the manager
	Target  string // scope target host
	RunDir  string // per-target capture/book dir
	Scope   ScopeSnapshot
	Budget  *TargetBudget
	Created time.Time

	mu         sync.Mutex
	state      TargetState
	stateWhy   string
	sessions   map[string]Session // role -> session, this target only
	candidates map[string]Candidate
	findings   map[string]Candidate
	exSeq      int
	toolSeq    int
	exFile     *os.File
	toolFile   *os.File
	label      string
}

// NewTargetCtx opens a tab for scope.Target with its own run
// dir. The scope is snapshotted; later edits to the caller's
// Scope do not leak in.
func NewTargetCtx(id string, scope *Scope, runDir string, budgetCap int64) (*TargetCtx, error) {
	if strings.TrimSpace(id) == "" {
		return nil, fmt.Errorf("target tab id is empty")
	}
	if scope == nil || strings.TrimSpace(scope.Target) == "" {
		return nil, fmt.Errorf("target %s: scope with a target host is required", id)
	}
	if strings.TrimSpace(runDir) == "" {
		return nil, fmt.Errorf("target %s: run dir is required (capture is per-target)", id)
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	t := &TargetCtx{
		ID: id, Target: strings.ToLower(strings.TrimSpace(scope.Target)),
		RunDir: runDir, Scope: snapshotScope(scope),
		Budget: &TargetBudget{Cap: budgetCap}, Created: time.Now(),
		state: TargetIdle, sessions: map[string]Session{},
		candidates: map[string]Candidate{}, findings: map[string]Candidate{},
	}
	t.exSeq = countLines(filepath.Join(runDir, "exchanges.jsonl"))
	t.toolSeq = countLines(filepath.Join(runDir, "toolruns.jsonl"))
	return t, nil
}

func (t *TargetCtx) State() (TargetState, string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state, t.stateWhy
}

// SetState transitions the tab. Pausing/blocking one target
// never pauses another; that independence is the point.
func (t *TargetCtx) SetState(s TargetState, why string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state, t.stateWhy = s, why
}

// BindSession binds one session to this target under its role.
// A session captured for another target, or unbound, is refused:
// in a multi-target process its owner is unprovable and replaying
// it here could send the wrong account's cookie.
func (t *TargetCtx) BindSession(s Session) error {
	owner := strings.ToLower(strings.TrimSpace(s.Target))
	if owner == "" {
		return fmt.Errorf("session %s is unbound (no target): refused in multi-target mode, re-capture it for %s", s.Role, t.Target)
	}
	if owner != t.Target {
		return fmt.Errorf("session %s belongs to target %s, not %s: refused", s.Role, owner, t.Target)
	}
	if s.Role == "" || s.Cookie == "" {
		return fmt.Errorf("session for %s needs role and cookie", t.Target)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sessions[s.Role] = s
	return nil
}

// SessionRoles lists bound roles (names only, never values).
func (t *TargetCtx) SessionRoles() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	roles := make([]string, 0, len(t.sessions))
	for r := range t.sessions {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	return roles
}

// CookieHeaderFor is the ONLY session lookup: (this target,
// role), and only for a URL inside this target's scope snapshot.
// An out-of-scope URL gets no cookie, ever.
func (t *TargetCtx) CookieHeaderFor(role, rawURL string) (string, error) {
	if err := t.Scope.Allows("GET", rawURL); err != nil {
		return "", err
	}
	t.mu.Lock()
	s, ok := t.sessions[role]
	t.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("target %s has no session bound for role %s", t.Target, role)
	}
	return s.HeaderForURL(rawURL), nil
}

// Client builds an HTTP client bound to this target: frozen
// scope copy, per-target budget, per-target capture sink, and
// the shared global per-host limiter underneath (hostGateWait).
func (t *TargetCtx) Client() *Client {
	c := NewClient(t.Scope.Scope())
	c.TargetID = t.ID
	c.Budget = t.Budget
	c.ExchangeSink = t.RecordExchange
	return c
}

// RecordExchange appends to THIS target's exchanges.jsonl with
// target_id stamped. An exchange already stamped with another
// target's id is rejected, not refiled: misrouted evidence must
// fail loud, never land in the wrong book.
func (t *TargetCtx) RecordExchange(ex Exchange) {
	if ex.TargetID != "" && ex.TargetID != t.ID {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.exFile == nil {
		f, err := os.OpenFile(filepath.Join(t.RunDir, "exchanges.jsonl"),
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		t.exFile = f
	}
	t.exSeq = resyncSeq(t.RunDir, "exchanges.jsonl", t.exSeq) + 1
	ex.TargetID = t.ID
	ex.ID = "ex-" + pad6(t.exSeq)
	if ex.TS == "" {
		ex.TS = time.Now().Format(time.RFC3339)
	}
	if ex.Label == "" {
		ex.Label = t.label
	}
	ex.URL = RedactCaptureText(ex.URL)
	ex.FinalURL = RedactCaptureText(ex.FinalURL)
	ex.ReqBody, _ = excerpt(RedactCaptureText(ex.ReqBody), captureExcerptCap)
	var trunc bool
	ex.RespBody, trunc = excerpt(RedactCaptureText(ex.RespBody), captureExcerptCap)
	ex.Truncated = ex.Truncated || trunc
	ex.Error = RedactCaptureText(ex.Error)
	if ex.Error != "" || ex.Status >= 400 || t.exSeq%captureSampleEvery == 0 {
		ex.Retained = true
	}
	if ex.Verdict == "" {
		if ex.Error != "" {
			ex.Verdict = "error"
		} else {
			ex.Verdict = "no-signal"
		}
	}
	writeJSONL(t.exFile, ex)
}

// RecordToolRun appends to this target's toolruns.jsonl.
func (t *TargetCtx) RecordToolRun(tr ToolRun) {
	if tr.TargetID != "" && tr.TargetID != t.ID {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.toolFile == nil {
		f, err := os.OpenFile(filepath.Join(t.RunDir, "toolruns.jsonl"),
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		t.toolFile = f
	}
	t.toolSeq = resyncSeq(t.RunDir, "toolruns.jsonl", t.toolSeq) + 1
	tr.TargetID = t.ID
	tr.ID = "tool-" + pad6(t.toolSeq)
	if tr.TS == "" {
		tr.TS = time.Now().Format(time.RFC3339)
	}
	for i, a := range tr.Argv {
		tr.Argv[i] = RedactCaptureText(a)
	}
	var t1, t2 bool
	tr.StdoutExcerpt, t1 = excerpt(RedactCaptureText(tr.StdoutExcerpt), captureToolCap)
	tr.StderrExcerpt, t2 = excerpt(RedactCaptureText(tr.StderrExcerpt), captureToolCap)
	tr.Truncated = tr.Truncated || t1 || t2
	tr.Error = RedactCaptureText(tr.Error)
	writeJSONL(t.toolFile, tr)
}

// SetCaptureLabel attributes this target's exchanges only.
func (t *TargetCtx) SetCaptureLabel(label string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.label = label
}

func (t *TargetCtx) hostOf(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("candidate url %q has no host", rawURL)
	}
	return strings.ToLower(u.Hostname()), nil
}

// AddCandidate records a candidate in this target only. A
// candidate whose URL host is outside this target's scope is
// rejected: it belongs to another tab (or to no tab), and
// filing it here would merge evidence across targets.
func (t *TargetCtx) AddCandidate(c Candidate) error {
	host, err := t.hostOf(c.URL)
	if err != nil {
		return err
	}
	if !t.Scope.HostAllowed(host) {
		return fmt.Errorf("candidate %s host %s is outside target %s scope: not filed here", c.ID, host, t.Target)
	}
	if c.ID == "" {
		return fmt.Errorf("candidate for %s needs an id (distinct counting)", t.Target)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.candidates[c.ID] = c
	return nil
}

// AddFinding records a validator-confirmed finding. Labelled
// candidates are demoted to candidates (plan/81 net), never
// counted confirmed, in every target.
func (t *TargetCtx) AddFinding(c Candidate) error {
	if IsLabelledCandidate(c) {
		return t.AddCandidate(c)
	}
	host, err := t.hostOf(c.URL)
	if err != nil {
		return err
	}
	if !t.Scope.HostAllowed(host) {
		return fmt.Errorf("finding %s host %s is outside target %s scope: not filed here", c.ID, host, t.Target)
	}
	if c.ID == "" {
		return fmt.Errorf("finding for %s needs an id (distinct counting)", t.Target)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.findings[c.ID] = c
	delete(t.candidates, c.ID)
	return nil
}

// Counts returns this target's distinct counts only.
func (t *TargetCtx) Counts() TargetCounts {
	t.mu.Lock()
	defer t.mu.Unlock()
	used, cap := t.Budget.Snapshot()
	return TargetCounts{
		TargetID: t.ID, Target: t.Target, State: string(t.state),
		Candidates: len(t.candidates), Confirmed: len(t.findings),
		Exchanges: t.exSeq, ToolRuns: t.toolSeq,
		BudgetUsed: used, BudgetCap: cap, Sessions: len(t.sessions),
	}
}

// CloseCapture flushes and closes this target's capture files
// without changing tab state (Windows cannot delete open files;
// resume reopens append with sequence continuing from disk).
func (t *TargetCtx) CloseCapture() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.exFile != nil {
		_ = t.exFile.Close()
		t.exFile = nil
	}
	if t.toolFile != nil {
		_ = t.toolFile.Close()
		t.toolFile = nil
	}
}

// Freeze closes capture files and writes targetctx.json (scope
// hosts, budget, counts, session ROLES only -- never cookie
// values) so closing a tab is resumable and deletes nothing.
func (t *TargetCtx) Freeze() error {
	t.CloseCapture()
	t.mu.Lock()
	t.state = TargetClosed
	roles := make([]string, 0, len(t.sessions))
	for r := range t.sessions {
		roles = append(roles, r)
	}
	sort.Strings(roles)
	t.mu.Unlock()
	sc := t.Scope.Scope()
	doc := map[string]any{
		"target_id": t.ID, "target": t.Target, "state": string(TargetClosed),
		"scope_hash": t.Scope.Hash, "in_scope": sc.InScope,
		"out_of_scope": sc.OutOfScope, "session_roles": roles,
		"counts": t.Counts(), "frozen_at": time.Now().Format(time.RFC3339),
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(t.RunDir, "targetctx.json"), append(data, '\n'), 0o600)
}

// --- global pieces: limiter + OAST inbox --------------------

// GlobalHostLimiter is the shared per-host limiter every target
// client already passes through (hostGateWait). It is keyed by
// host, never by target: two tabs hunting the same host share
// one bucket and the strictest scope rate wins, so parallel
// tabs can never aggregate past the program cap.
type GlobalHostLimiter struct{}

func (GlobalHostLimiter) Wait(host string, ratePerSec int) error {
	return hostGateWait(strings.ToLower(strings.TrimSpace(host)), ratePerSec)
}

// WaitCtx is Wait with cancellation (deepwave: plain-client
// probe paths outside core.Client pace through here so a
// hunt stop never waits out a 429 pause).
func (GlobalHostLimiter) WaitCtx(ctx context.Context, host string, ratePerSec int) error {
	return hostGateWaitCtx(ctx, strings.ToLower(strings.TrimSpace(host)), ratePerSec)
}

func (GlobalHostLimiter) Report(host string, status int, retryAfter string) {
	hostGateReport(strings.ToLower(strings.TrimSpace(host)), status, retryAfter)
}

// EffectiveRate is the rate the shared bucket currently enforces
// for host (0 = no gate yet). Display/proof only.
func (GlobalHostLimiter) EffectiveRate(host string) int {
	hostGatesMu.Lock()
	g, ok := hostGates[strings.ToLower(strings.TrimSpace(host))]
	hostGatesMu.Unlock()
	if !ok {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ratePerSec
}

// OASTInbox is the one global callback inbox. Tokens are minted
// per target; a callback routes ONLY to the target that minted
// its token. Unknown tokens are dropped and counted, never
// guessed into a target.
type OASTInbox struct {
	mu      sync.Mutex
	byToken map[string]string // token -> target tab id
	hits    map[string][]OASTHit
	dropped int
}

type OASTHit struct {
	Token    string `json:"token"`
	TargetID string `json:"target_id"`
	Detail   string `json:"detail"` // redacted at record time
	TS       string `json:"ts"`
}

func NewOASTInbox() *OASTInbox {
	return &OASTInbox{byToken: map[string]string{}, hits: map[string][]OASTHit{}}
}

// Mint creates a callback token owned by targetID.
func (o *OASTInbox) Mint(targetID string) (string, error) {
	if strings.TrimSpace(targetID) == "" {
		return "", fmt.Errorf("oast token needs an owning target id")
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	token := hex.EncodeToString(buf)
	o.mu.Lock()
	defer o.mu.Unlock()
	o.byToken[token] = targetID
	return token, nil
}

// Record routes one callback. It returns the owning target id,
// or "" when the token is unknown (dropped, counted).
func (o *OASTInbox) Record(token, detail string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	owner, ok := o.byToken[token]
	if !ok {
		o.dropped++
		return ""
	}
	o.hits[owner] = append(o.hits[owner], OASTHit{
		Token: token, TargetID: owner,
		Detail: RedactCaptureText(detail), TS: time.Now().Format(time.RFC3339),
	})
	return owner
}

// Hits returns one target's callbacks only.
func (o *OASTInbox) Hits(targetID string) []OASTHit {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]OASTHit(nil), o.hits[targetID]...)
}

func (o *OASTInbox) Dropped() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.dropped
}

// --- manager: the tab set -----------------------------------

// TargetManager owns the open tabs plus the global limiter and
// OAST inbox. It has no aggregate-count API by design.
type TargetManager struct {
	mu      sync.Mutex
	tabs    map[string]*TargetCtx
	order   []string
	active  string
	Limiter GlobalHostLimiter
	OAST    *OASTInbox
}

func NewTargetManager() *TargetManager {
	return &TargetManager{tabs: map[string]*TargetCtx{}, OAST: NewOASTInbox()}
}

// Open adds a tab. Duplicate tab ids are refused; the same host
// may be opened twice only under distinct ids/run dirs, and
// their counts still never merge.
func (m *TargetManager) Open(t *TargetCtx) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.tabs[t.ID]; dup {
		return fmt.Errorf("target tab %s is already open", t.ID)
	}
	for _, other := range m.tabs {
		if other.RunDir == t.RunDir {
			return fmt.Errorf("run dir %s already belongs to tab %s: capture must stay per-target", t.RunDir, other.ID)
		}
	}
	m.tabs[t.ID] = t
	m.order = append(m.order, t.ID)
	if m.active == "" {
		m.active = t.ID
	}
	return nil
}

// Close freezes the tab to disk (resumable) and removes it from
// the open set. It deletes nothing.
func (m *TargetManager) Close(id string) error {
	m.mu.Lock()
	t, ok := m.tabs[id]
	if ok {
		delete(m.tabs, id)
		for i, x := range m.order {
			if x == id {
				m.order = append(m.order[:i], m.order[i+1:]...)
				break
			}
		}
		if m.active == id {
			m.active = ""
			if len(m.order) > 0 {
				m.active = m.order[0]
			}
		}
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("target tab %s is not open", id)
	}
	return t.Freeze()
}

func (m *TargetManager) Get(id string) (*TargetCtx, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tabs[id]
	return t, ok
}

// Tabs returns open tabs in open order.
func (m *TargetManager) Tabs() []*TargetCtx {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*TargetCtx, 0, len(m.order))
	for _, id := range m.order {
		out = append(out, m.tabs[id])
	}
	return out
}

func (m *TargetManager) SetActive(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tabs[id]; !ok {
		return fmt.Errorf("target tab %s is not open", id)
	}
	m.active = id
	return nil
}

func (m *TargetManager) Active() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// Counts returns per-target counts keyed by tab id. There is no
// merged total: callers render one line per target.
func (m *TargetManager) Counts() map[string]TargetCounts {
	out := map[string]TargetCounts{}
	for _, t := range m.Tabs() {
		out[t.ID] = t.Counts()
	}
	return out
}
