// Provisioner: checks and provisions the environment one bug class
// needs, in a run directory, before any probing happens.
//
// Order of checks (fail fast, first failure wins, always with a
// reason): scope guard (loaded, destructive OFF, rate <= 5/sec) ->
// per-requirement provisioning in spec order. A missing requirement
// returns a *SkipError — "skipped — environment missing: <reason>"
// — and a partial ProvisionResult. Nothing is ever silently skipped
// and nothing is ever reported ready when it is not.
package env

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/payloads"
	"shikari/discovery"
	"shikari/tools"
	"shikari/twin"
)

// lookPath is tools.Resolve behind a variable so tests can stub
// it. Resolution checks the bundled dir FIRST (shikari/tools —
// the fresh-dir fix), then $SHIKARI_TOOLS_DIR, ~/workspace/bin,
// ~/bin, the exe dir, then PATH.
var lookPath = func(name string) (string, error) {
	if p, _, ok := tools.Resolve(name); ok {
		return p, nil
	}
	return "", os.ErrNotExist
}

// toolNotFoundReason names every place a tool was looked for, so
// the fix (usually `shikari tools install <name>`) is obvious.
func toolNotFoundReason(name string) string {
	return fmt.Sprintf("external tool %q not found (checked bundled dir %s, PATH, $SHIKARI_TOOLS_DIR, ~/workspace/bin, ~/bin, next to the shikari binary)", name, tools.BundledDir())
}

// ReadinessState is what Readiness reports for a class.
type ReadinessState string

const (
	// StateReady: every requirement is satisfiable here.
	StateReady ReadinessState = "ready"
	// StateNeedsSession: a test-account session is missing.
	StateNeedsSession ReadinessState = "needs session"
	// StateNeedsTool: an external tool binary is missing.
	StateNeedsTool ReadinessState = "needs tool"
	// StateNeedsConfig: a config file / OAST collaborator / twin
	// inventory is missing.
	StateNeedsConfig ReadinessState = "needs config"
	// StateNeedsPayloads: the vendored payload tree (or one mapped
	// set) cannot be loaded.
	StateNeedsPayloads ReadinessState = "needs payloads"
	// StateIdentificationOnly: the class can only ever be
	// identified, never live-probed — no environment to provision.
	StateIdentificationOnly ReadinessState = "identification-only"
	// StateUnknown: no spec exists for the key.
	StateUnknown ReadinessState = "unknown class"
)

// SkipError is the structured "cannot set up" outcome. Callers
// (hunt/auto hooks) record it as a skip with its reason — never as
// a pass, never silent.
type SkipError struct {
	Key    string // class key that could not be set up
	Reason string // what is missing, and how to fix it
}

func (e *SkipError) Error() string {
	return fmt.Sprintf("skipped — environment missing: %s (class %s)", e.Reason, e.Key)
}

// ProvisionResult is what provisioning did (or did not do).
type ProvisionResult struct {
	Key     string
	Name    string
	Ready   bool   // true only when every requirement was satisfied
	Skipped bool   // true when the environment could not be set up
	Reason  string // skip reason ("" when Ready)
	// Loaded names the payload sets loaded (counts only — payload
	// text never leaves memory). Seeded names the twin routes
	// added to the inventory. Checked names the verifications that
	// passed (sessions, tools, config files, OAST, approvals).
	Loaded  []string
	Seeded  []string
	Checked []string
}

// Provisioner provisions environments in one run directory.
type Provisioner struct {
	Dir        string // run dir: config/, inventory.json, sbom.json live here
	VendorRoot string // vendored payload tree (payloads.DefaultVendorRoot)
	Scope      *core.Scope
	IsTwin     bool // target is the localhost Digital Twin
	TwinPort   int  // twin port (twin.DefaultPort when <= 0)
	// OAST is the user's own collaborator base URL for SSRF (H07).
	// Empty means "not configured": resolved from SHIKARI_OAST_URL
	// or config/oast.yaml at provision time, never invented.
	OAST string
}

// NewProvisioner builds a provisioner for a run directory.
func NewProvisioner(dir, vendorRoot string, scope *core.Scope, isTwin bool, twinPort int) *Provisioner {
	if twinPort <= 0 {
		twinPort = twin.DefaultPort
	}
	return &Provisioner{Dir: dir, VendorRoot: vendorRoot, Scope: scope, IsTwin: isTwin, TwinPort: twinPort}
}

// ReadinessRow is one row of `shikari env list`.
type ReadinessRow struct {
	Key    string
	Name   string
	State  ReadinessState
	Reason string
}

// ReadinessAll reports readiness for every known spec, in spec
// order (BC01..BC46, H01..H60, sqli, ssti, ldap, nosql, ssi).
func (p *Provisioner) ReadinessAll() []ReadinessRow {
	rows := make([]ReadinessRow, 0, len(Specs()))
	for _, s := range Specs() {
		st, reason := p.Readiness(s.Key)
		rows = append(rows, ReadinessRow{Key: s.Key, Name: s.Name, State: st, Reason: reason})
	}
	return rows
}

// Readiness evaluates a class WITHOUT side effects: no payload is
// loaded, no twin route is seeded, nothing is written. It answers
// "could Provision succeed here, and if not, what is missing?"
func (p *Provisioner) Readiness(key string) (ReadinessState, string) {
	spec := ByKey(key)
	if spec == nil {
		return StateUnknown, fmt.Sprintf("unknown class %q — no environment spec exists", key)
	}
	if spec.IdentificationOnly() {
		return StateIdentificationOnly, "identification-only: " + firstIdentDetail(spec)
	}
	if err := p.checkScope(); err != nil {
		return StateNeedsConfig, err.Reason
	}
	sessions, sessErr := p.loadSessions()
	for _, r := range spec.Requirements {
		st, reason, ok := p.requirementReady(spec, r, sessions, sessErr)
		if !ok {
			return st, reason
		}
	}
	return StateReady, "all requirements satisfiable"
}

// Provision provisions one class. On success it returns a Ready
// result; on failure it returns the partial result plus a
// *SkipError. The caller must treat the error as a skip, never as
// a reason to probe anyway.
func (p *Provisioner) Provision(key string) (*ProvisionResult, error) {
	spec := ByKey(key)
	if spec == nil {
		res := &ProvisionResult{Key: key, Skipped: true, Reason: fmt.Sprintf("unknown class %q — no environment spec exists", key)}
		return res, &SkipError{Key: key, Reason: res.Reason}
	}
	res := &ProvisionResult{Key: spec.Key, Name: spec.Name}
	if err := p.checkScope(); err != nil {
		res.Skipped, res.Reason = true, err.Reason
		return res, err
	}
	sessions, sessErr := p.loadSessions()
	for _, r := range spec.Requirements {
		if err := p.provisionRequirement(spec, r, res, sessions, sessErr); err != nil {
			if sk, ok := err.(*SkipError); ok {
				res.Skipped, res.Reason = true, sk.Reason
				return res, sk
			}
			return res, err
		}
	}
	res.Ready = true
	return res, nil
}

// checkScope enforces the scope guard before any provisioning:
// a scope must be loaded, destructive tests must be OFF, and the
// rate must not exceed the target's cap (5/sec external; an
// explicitly configured higher rate is allowed only for a
// loopback twin/lab target — same rule as Scope.Validate and
// the per-host gate, or a fast loopback hunt would provision
// nothing and silently degrade every env-fatal module).
func (p *Provisioner) checkScope() *SkipError {
	if p.Scope == nil {
		return &SkipError{Reason: "no scope loaded — run `shikari init` / `shikari auto` first (config/scope.yaml)"}
	}
	if p.Scope.Target == "" {
		return &SkipError{Reason: "scope has no target — config/scope.yaml is incomplete"}
	}
	if p.Scope.DestructiveTests {
		return &SkipError{Reason: "destructive_tests=true in scope — refusing to provision anything"}
	}
	if maxRate := core.MaxRatePerSecForHost(p.Scope.Target); p.Scope.RateLimitPerSec > maxRate {
		return &SkipError{Reason: fmt.Sprintf("rate limit %d/sec exceeds the %d/sec cap — lower rate_limit in scope.yaml", p.Scope.RateLimitPerSec, maxRate)}
	}
	return nil
}

// loadSessions reads the run dir's sessions through
// core.LoadSessions (missing file = no sessions, not an error;
// wrong mode / bad JSON = an error). Sessions are never logged.
func (p *Provisioner) loadSessions() ([]core.Session, error) {
	return core.LoadSessions(filepath.Join(p.Dir, "config", "sessions.json"))
}

// roleMatches reports whether a session with role `have` satisfies
// a required role `want`. Twin aliases apply: the twin seeds
// "test-a"/"test-b" where the real site uses "usera"/"userb".
func roleMatches(have, want string) bool {
	h, w := strings.ToLower(strings.TrimSpace(have)), strings.ToLower(strings.TrimSpace(want))
	if h == w {
		return true
	}
	aliases := map[string][]string{
		"usera": {"test-a", "a", "testa"}, "test-a": {"usera", "a", "testa"},
		"userb": {"test-b", "b", "testb"}, "test-b": {"userb", "b", "testb"},
		"test-admin": {"admin"}, "admin": {"test-admin"},
	}
	for _, a := range aliases[w] {
		if h == a {
			return true
		}
	}
	return false
}

// requirementReady is the side-effect-free check of one
// requirement. ok=false means Readiness must report (st, reason).
func (p *Provisioner) requirementReady(spec *EnvSpec, r Requirement, sessions []core.Session, sessErr error) (ReadinessState, string, bool) {
	switch r.Kind {
	case KindIdentificationOnly, KindApproval:
		return "", "", true
	case KindPayloadSet:
		if IsExcludedPayloadSet(r.Name) {
			return StateNeedsPayloads, fmt.Sprintf("payload set %q is in the excluded categories — never loaded", r.Name), false
		}
		if !payloads.VendorAvailable(p.VendorRoot) {
			return StateNeedsPayloads, fmt.Sprintf("payload vendor tree missing at %q", p.VendorRoot), false
		}
		return "", "", true
	case KindTwinRoute:
		if !p.IsTwin {
			return "", "", true // live target: route is not seeded, hunter probes live
		}
		if !IsTwinRoute(r.Name) {
			return StateNeedsConfig, fmt.Sprintf("twin route %q is not served by the twin — spec bug", r.Name), false
		}
		if _, err := os.Stat(filepath.Join(p.Dir, "inventory.json")); err != nil {
			return StateNeedsConfig, "twin inventory missing — run `shikari twin setup` first", false
		}
		return "", "", true // present or seedable by Provision
	case KindSession:
		if sessErr != nil {
			return StateNeedsSession, fmt.Sprintf("sessions file unusable: %s", core.Redact(sessErr.Error())), false
		}
		for _, s := range sessions {
			if roleMatches(s.Role, r.Name) {
				return "", "", true
			}
		}
		return StateNeedsSession, fmt.Sprintf("no session for role %q in config/sessions.json — add a test-account session (0600)", r.Name), false
	case KindExternalTool:
		if _, err := lookPath(r.Name); err != nil {
			if r.Optional {
				return "", "", true
			}
			return StateNeedsTool, toolNotFoundReason(r.Name), false
		}
		return "", "", true
	case KindConfigFile:
		if _, err := os.Stat(filepath.Join(p.Dir, r.Name)); err != nil {
			if r.Optional {
				return "", "", true
			}
			return StateNeedsConfig, fmt.Sprintf("config file %q missing in %s", r.Name, p.Dir), false
		}
		return "", "", true
	case KindOAST:
		if _, err := p.resolveOAST(); err != nil {
			return StateNeedsConfig, err.Error(), false
		}
		return "", "", true
	}
	return StateUnknown, fmt.Sprintf("unknown requirement kind %q", r.Kind), false
}

// provisionRequirement provisions one requirement, recording what
// it did in res. A missing non-optional requirement returns a
// *SkipError; a missing optional one is recorded and skipped.
func (p *Provisioner) provisionRequirement(spec *EnvSpec, r Requirement, res *ProvisionResult, sessions []core.Session, sessErr error) error {
	switch r.Kind {
	case KindIdentificationOnly:
		res.Checked = append(res.Checked, fmt.Sprintf("identification-only: %s", r.Detail))
		return nil
	case KindApproval:
		res.Checked = append(res.Checked, fmt.Sprintf("approval required at hunt time: --approve %s (%s)", r.Name, r.Detail))
		return nil
	case KindPayloadSet:
		return p.provisionPayloadSet(spec, r, res)
	case KindTwinRoute:
		return p.provisionTwinRoute(spec, r, res)
	case KindSession:
		if sessErr != nil {
			return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("sessions file unusable: %s", core.Redact(sessErr.Error()))}
		}
		for _, s := range sessions {
			if roleMatches(s.Role, r.Name) {
				res.Checked = append(res.Checked, fmt.Sprintf("session for role %q present in config/sessions.json", r.Name))
				return nil
			}
		}
		return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("no session for role %q in config/sessions.json — add a test-account session (0600)", r.Name)}
	case KindExternalTool:
		if _, err := lookPath(r.Name); err != nil {
			if r.Optional {
				res.Checked = append(res.Checked, fmt.Sprintf("optional tool %q unavailable — continuing without it", r.Name))
				return nil
			}
			return &SkipError{Key: spec.Key, Reason: toolNotFoundReason(r.Name)}
		}
		res.Checked = append(res.Checked, fmt.Sprintf("external tool %q found on PATH", r.Name))
		return nil
	case KindConfigFile:
		if _, err := os.Stat(filepath.Join(p.Dir, r.Name)); err != nil {
			if r.Optional {
				res.Checked = append(res.Checked, fmt.Sprintf("optional config file %q missing — continuing without it", r.Name))
				return nil
			}
			return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("config file %q missing in %s", r.Name, p.Dir)}
		}
		res.Checked = append(res.Checked, fmt.Sprintf("config file %q present", r.Name))
		return nil
	case KindOAST:
		host, err := p.resolveOAST()
		if err != nil {
			return &SkipError{Key: spec.Key, Reason: err.Error()}
		}
		res.Checked = append(res.Checked, fmt.Sprintf("OAST collaborator %s (user's own) configured — marker only, no internal hosts", host))
		return nil
	}
	return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("unknown requirement kind %q", r.Kind)}
}

// isInjectionClass reports whether key is one of the five A05
// injection classes with a payload mapping in core/payloads
// (InjectionMapped): sqli, ssti, ldap, nosql, ssi. Those load via
// payloads.LoadClass; every other loader key is a hunter id and
// loads via payloads.Load.
func isInjectionClass(key string) bool {
	switch key {
	case "sqli", "ssti", "ldap", "nosql", "ssi":
		return true
	}
	return false
}

// provisionPayloadSet loads one safe-filtered payload set through
// core/payloads (mapped sets) or checks the vendor tree exists
// (unmapped sets). Payload text is never recorded — only the count.
func (p *Provisioner) provisionPayloadSet(spec *EnvSpec, r Requirement, res *ProvisionResult) error {
	if IsExcludedPayloadSet(r.Name) {
		return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("payload set %q is in the excluded categories — never loaded", r.Name)}
	}
	if !payloads.VendorAvailable(p.VendorRoot) {
		return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("payload vendor tree missing at %q — payloads unavailable", p.VendorRoot)}
	}
	if r.LoaderKey == "" {
		res.Loaded = append(res.Loaded, fmt.Sprintf("payload set %q present in vendor tree (unmapped — built-in inert probes only)", r.Name))
		return nil
	}
	var n int
	var err error
	var st payloads.Stats
	if isInjectionClass(r.LoaderKey) {
		var got []payloads.Payload
		got, st, err = payloads.LoadClass(r.LoaderKey, p.VendorRoot)
		n = len(got)
	} else {
		var got []payloads.Payload
		got, st, err = payloads.Load(r.LoaderKey, p.VendorRoot)
		n = len(got)
	}
	if err != nil {
		return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("payload set %q unloadable: %s", r.Name, core.Redact(err.Error()))}
	}
	// A mapped set whose files are ALL missing means the vendor
	// root is wrong (plan/47: hunt passed the third_party parent
	// as the root, and the loader's "files missing" path returns
	// nil — so provisions recorded "0 safe lines loaded" as
	// ready). Refuse instead of faking readiness.
	if st.FilesRequested > 0 && st.FilesMissing == st.FilesRequested {
		return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("payload set %q unloadable: all %d mapped file(s) missing under vendor root %q", r.Name, st.FilesRequested, p.VendorRoot)}
	}
	res.Loaded = append(res.Loaded, fmt.Sprintf("payload set %q: %d safe lines loaded (loader %s)", r.Name, n, r.LoaderKey))
	return nil
}

// provisionTwinRoute seeds a twin route into the run dir's
// inventory when the target is the twin. On a live target the
// route is not seeded — the hunter probes the real inventory.
// twinInventoryPort reports whether dir's inventory is a real
// twin inventory (it carries source=twin endpoints, as written by
// `shikari twin setup`) and the port those endpoints use.
// Wave2-R: target==127.0.0.1 alone does NOT make a run the twin --
// a loopback lab on any other port got 16 twin routes seeded into
// its inventory and then probed 127.0.0.1:12777, a foreign local
// port outside the lab's scope. Only a twin inventory seeds.
func twinInventoryPort(dir string) (port int, isTwin bool, err error) {
	inv, err := discovery.LoadInventory(dir)
	if err != nil {
		return 0, false, err
	}
	for _, ep := range inv.Endpoints {
		if ep.Source != "twin" {
			continue
		}
		isTwin = true
		if u, perr := url.Parse(ep.URL); perr == nil && u.Port() != "" {
			if n, cerr := strconv.Atoi(u.Port()); cerr == nil && n > 0 {
				port = n
			}
		}
		if port > 0 {
			break
		}
	}
	return port, isTwin, nil
}

func (p *Provisioner) provisionTwinRoute(spec *EnvSpec, r Requirement, res *ProvisionResult) error {
	if !p.IsTwin {
		res.Checked = append(res.Checked, fmt.Sprintf("twin route %q not applicable — live target, hunter probes the real inventory", r.Name))
		return nil
	}
	if !IsTwinRoute(r.Name) {
		return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("twin route %q is not served by the twin — spec bug, refusing to seed an unknown route", r.Name)}
	}
	twinPort, isTwinInv, invErr := twinInventoryPort(p.Dir)
	if invErr != nil {
		return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("twin seeding failed: twin inventory missing -- run `shikari twin setup` first: %s", core.Redact(invErr.Error()))}
	}
	if !isTwinInv {
		res.Checked = append(res.Checked, fmt.Sprintf("twin route %q not seeded -- loopback target is not the twin (no source=twin endpoints in inventory); hunter probes the real inventory", r.Name))
		return nil
	}
	if twinPort <= 0 {
		twinPort = p.TwinPort
	}
	seeded, err := seedTwinRoute(p.Dir, r.Name, twinPort)
	if err != nil {
		return &SkipError{Key: spec.Key, Reason: fmt.Sprintf("twin seeding failed: %s", core.Redact(err.Error()))}
	}
	if seeded {
		res.Seeded = append(res.Seeded, fmt.Sprintf("twin route %q seeded into inventory.json", r.Name))
	} else {
		res.Checked = append(res.Checked, fmt.Sprintf("twin route %q already in inventory.json", r.Name))
	}
	return nil
}

// seedTwinRoute appends route to the inventory in dir when absent.
// It touches only the local twin inventory (127.0.0.1) and writes
// nothing else. Returns (seeded, error).
func seedTwinRoute(dir, route string, port int) (bool, error) {
	inv, err := discovery.LoadInventory(dir)
	if err != nil {
		return false, fmt.Errorf("twin inventory missing — run `shikari twin setup` first: %w", err)
	}
	for _, ep := range inv.Endpoints {
		if ep.Path == route {
			return false, nil
		}
	}
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
		Subdomain: "127.0.0.1", Method: "GET", Path: route,
		URL: base + route, Protocol: "rest", Source: "twin",
	})
	return true, discovery.WriteInventory(dir, inv)
}

// resolveOAST finds the user's own collaborator: the provisioner's
// OAST field, else SHIKARI_OAST_URL, else the first non-comment
// line of config/oast.yaml in the run dir. The host is validated
// against internal/metadata hosts and returned (host only — the
// full URL, which may carry a token, is never recorded).
func (p *Provisioner) resolveOAST() (string, error) {
	raw := strings.TrimSpace(p.OAST)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("SHIKARI_OAST_URL"))
	}
	if raw == "" {
		raw = core.ReadOASTYAML(p.Dir)
	}
	if raw == "" {
		return "", fmt.Errorf("no OAST collaborator configured — set SHIKARI_OAST_URL or config/oast.yaml to YOUR OWN collaborator (SSRF is never probed without one)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("OAST collaborator %q is not a valid URL", core.Redact(raw))
	}
	if isInternalHost(u.Hostname()) {
		return "", fmt.Errorf("OAST collaborator host %q is internal — refused (markers go to your own external collaborator only)", u.Hostname())
	}
	return u.Hostname(), nil
}

// isInternalHost reports whether a host is loopback, RFC-1918, or
// a cloud-metadata host. Such a host must never receive an SSRF
// marker.
func isInternalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	switch h {
	case "localhost", "metadata.google.internal":
		return true
	}
	if strings.HasPrefix(h, "127.") || h == "::1" || h == "0.0.0.0" {
		return true
	}
	if strings.HasPrefix(h, "10.") || strings.HasPrefix(h, "192.168.") || h == "169.254.169.254" {
		return true
	}
	if strings.HasPrefix(h, "172.") {
		var second int
		if _, err := fmt.Sscanf(h, "172.%d.", &second); err == nil && second >= 16 && second <= 31 {
			return true
		}
	}
	return false
}

func firstIdentDetail(spec *EnvSpec) string {
	for _, r := range spec.Requirements {
		if r.Kind == KindIdentificationOnly {
			return r.Detail
		}
	}
	return "no live probe"
}
