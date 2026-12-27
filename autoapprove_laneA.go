package main

// Lane A (22 Dec 2026): --auto-approve, the user's explicit
// per-run opt-in that auto-approves every approve-gated gate
// in that one run.
//
// Design (pakka):
//   - Default OFF. Only the exact --auto-approve argv flag or
//     the TUI per-run toggle (which threads the same flag
//     into the run argv) turns it on. No env var, no config
//     key, no scope-file key (LoadScope refuses
//     auto_approve: true), and it is NEVER written to the
//     saved-consent store (noskip.NeverSaveable) — per-run
//     only, every run asks again by construction.
//   - ON = every approve gate class in the run is approved:
//     capability gates (approveHas: payloads, graphql, race,
//     osint, smtp, zap, sqlmap-deep,
//     sqlmap-exploit, xsser-exploit, crack, bruteforce,
//     commix, msf-scan, msf-auth, msf-exploit,
//     ...), saved-consent gates (approveWithConsent, via
//     approveHas), bare --approve commands (api, diff/detect,
//     flow, proxy, browse, idor/sessions, --approve-graphql),
//     the confirmation gate (core/gate Options.AutoApprove),
//     strategy-engine approvals and flow-routing approvals.
//   - Scope guard barkarar: auto-approve answers the
//     APPROVAL layer only. Scope/OOS checks, the
//     destructive/Banned ban and the per-host rate cap are
//     enforced downstream exactly as before — the
//     confirmation gate still denies out-of-scope cards,
//     hunt still refuses a stale/OOS inventory, and
//     --destructive is still refused.
//   - Audit: the first consultation of each distinct gate
//     class in an auto-approved run appends one record
//     (gate, tool/flow, target, timestamp,
//     source=auto-approve) to auto-approve-audit.jsonl in
//     the run dir, and the run manifest + gate summary +
//     report carry the auto-approved section/count. The
//     confirmation gate additionally audits every individual
//     Read/write operation it auto-approves
//     (runs/<run-id>/allow-audit.jsonl, source=auto-approve).
//   - Without the flag, behaviour is byte-for-byte the old
//     behaviour: approve-gated work stays blocked/named.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// autoApproveGateClasses is the union of every approve-gate
// class name used anywhere in the tree (capability gates,
// strategy KnownApproveValues, flow-routing approve:<class>,
// contract approve_gate values, consent gates). It feeds the
// approvals maps (strategy engine, flow routing, gate
// approveSet) so no gate class is missed when auto-approve
// is on. approveHas itself does not consult this list — it
// approves whatever class a call site asks about — so a
// future gate class is covered by construction; this list
// only has to name classes for the map-shaped consumers.
var autoApproveGateClasses = []string{
	"payloads", "payload", "graphql", "race", "osint",
	"enum", "snmp", "smtp", "poison", "zap", "relay",
	"sqlmap-deep", "sqlmap-exploit", "sqli-exploit",
	"xsser-exploit", "commix", "webshell",
	"msf-scan", "msf-auth", "msf-exploit",
	"crack", "offline", "offline-crack",
	"bruteforce", "brute", "bruteforce-detect",
	"dns", "portscan", "replay", "exploit", "verify-secret",
	"cloud", "network", "proxy", "notify", "install",
	"device", "credential", "zmap",
	// Flow gate classes (approve:<class>, 12 distinct in
	// the seeded registry post delete-catalog) + hunter/
	// alternate classes. Deleted-tool classes (enum/snmp/
	// poison/webshell/extract/offline/credential) list me
	// bache hain taaki koi purana gate naam chup-chaap
	// unapproved na rahe; registry me wo flows ab nahi.
	"network-enum", "mail-send", "secret-validation",
	"cloud-write", "extract", "detect", "write", "capture",
	// NEXT31 H61: share-write write-probe gate (approveHas
	// covered it by construction; map consumers now name it).
	"share-write",
}

// autoApproveOn reports whether this run explicitly opted
// into auto-approve. Exact flag only: "--auto-approve=false"
// / "=true" spellings never turn it on (checkAutoApproveFlags
// refuses them loudly), and no environment variable is read.
func autoApproveOn(args []string) bool {
	return hasFlag(args, "--auto-approve")
}

// checkAutoApproveFlags validates the approval flags on a
// command line. NEXT5: --yes EXISTS but means install consent
// only (hunt-start missing-tool install, install_consent_
// next5.go) — it grants no approve gate and is never read by
// autoApproveOn. --auto-approve remains the one explicit
// per-run gate opt-in, accepted only in its exact spelling.
func checkAutoApproveFlags(args []string) error {
	if hasFlag(args, "--yes") && hasFlag(args, "--no-install") {
		return fmt.Errorf("--yes (install consent) and --no-install contradict each other - pass exactly one")
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--auto-approve=") {
			return fmt.Errorf("--auto-approve takes no value: pass the exact flag --auto-approve to auto-approve every gate for this run only")
		}
	}
	return nil
}

// autoApproveRecord is one auto-approved gate audit record.
type autoApproveRecord struct {
	TS     string `json:"ts"`
	Gate   string `json:"gate"`
	Tool   string `json:"tool"`
	Target string `json:"target"`
	Source string `json:"source"`
}

// autoApproveRegistry is the per-process (per-run) audit
// registry: one record per distinct gate class consulted
// under auto-approve, appended to auto-approve-audit.jsonl
// once the run dir is known (records made before that are
// flushed when the dir is set).
type autoApproveRegistry struct {
	mu      sync.Mutex
	seen    map[string]bool
	records []autoApproveRecord
	target  string
	dir     string
	flushed int
}

var autoApproveReg = &autoApproveRegistry{seen: map[string]bool{}}

// resetAutoApproveRegistry clears the registry (tests, and
// multi-target auto runs between targets).
func resetAutoApproveRegistry() {
	autoApproveReg.mu.Lock()
	defer autoApproveReg.mu.Unlock()
	autoApproveReg.seen = map[string]bool{}
	autoApproveReg.records = nil
	autoApproveReg.target = ""
	autoApproveReg.dir = ""
	autoApproveReg.flushed = 0
}

// setAutoApproveTarget names the run target for audit
// records (the scope target, set at banner time).
func setAutoApproveTarget(target string) {
	if target == "" {
		return
	}
	autoApproveReg.mu.Lock()
	autoApproveReg.target = target
	autoApproveReg.mu.Unlock()
}

// setAutoApproveAuditDir points the registry at the run dir
// and flushes any records made before it was known.
func setAutoApproveAuditDir(dir string) {
	if dir == "" {
		return
	}
	autoApproveReg.mu.Lock()
	autoApproveReg.dir = dir
	autoApproveReg.flushLocked()
	autoApproveReg.mu.Unlock()
}

func (r *autoApproveRegistry) flushLocked() {
	if r.dir == "" || r.flushed >= len(r.records) {
		return
	}
	path := filepath.Join(r.dir, "auto-approve-audit.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return // audit is best-effort here; the gate audit still records operations
	}
	defer f.Close()
	for ; r.flushed < len(r.records); r.flushed++ {
		data, err := json.Marshal(r.records[r.flushed])
		if err != nil {
			continue
		}
		_, _ = f.Write(append(data, '\n'))
	}
}

// recordAutoApprovedGate audits the first consultation of a
// gate class under auto-approve. Repeat consultations of
// the same class in the same run are the same approval and
// do not duplicate the record (the confirmation gate audits
// every individual operation separately).
func recordAutoApprovedGate(gate, tool string, args []string) {
	gate = strings.ToLower(strings.TrimSpace(gate))
	if gate == "" {
		return
	}
	if tool == "" {
		tool = gate
	}
	autoApproveReg.mu.Lock()
	defer autoApproveReg.mu.Unlock()
	if autoApproveReg.seen[gate] {
		return
	}
	autoApproveReg.seen[gate] = true
	target := autoApproveReg.target
	if target == "" {
		target = flagVal(args, "--target", "")
	}
	autoApproveReg.records = append(autoApproveReg.records, autoApproveRecord{
		TS:     time.Now().UTC().Format(time.RFC3339),
		Gate:   gate,
		Tool:   tool,
		Target: target,
		Source: "auto-approve",
	})
	autoApproveReg.flushLocked()
}

// autoApprovedGates returns the distinct gate classes
// auto-approved so far this run, sorted.
func autoApprovedGates() []string {
	autoApproveReg.mu.Lock()
	defer autoApproveReg.mu.Unlock()
	out := make([]string, 0, len(autoApproveReg.records))
	for _, r := range autoApproveReg.records {
		out = append(out, r.Gate)
	}
	sort.Strings(out)
	return out
}

// autoApprovedCount is the distinct auto-approved gate
// class count for the manifest/report section.
func autoApprovedCount() int {
	autoApproveReg.mu.Lock()
	defer autoApproveReg.mu.Unlock()
	return len(autoApproveReg.records)
}

// bareApprove is the bare --approve check for commands whose
// gate is the flag itself (api, diff/detect, flow, proxy,
// browse, idor/sessions): the explicit bare flag, or the
// per-run --auto-approve opt-in (audited under gateName).
func bareApprove(args []string, gateName string) bool {
	if hasFlag(args, "--approve") {
		return true
	}
	if autoApproveOn(args) {
		recordAutoApprovedGate(gateName, gateName, args)
		return true
	}
	return false
}

// printAutoApproveBanner prints the loud run-start banner
// when auto-approve is on, and names the scope/rate/
// destructive guards that stay in force. No-op when off.
func printAutoApproveBanner(command, target string, args []string) {
	if !autoApproveOn(args) {
		return
	}
	setAutoApproveTarget(target)
	fmt.Println("==================================================================")
	fmt.Printf("AUTO-APPROVE ON (%s, target=%s): every approve-gated gate in THIS run is auto-approved\n", command, target)
	fmt.Println("  payload mode ARMED (no separate --payloads needed); payloads/graphql/race/exploit/write/replay gates: auto-approved (audited, source=auto-approve)")
	fmt.Println("  scope/OOS guard, destructive ban and rate cap: UNCHANGED - out-of-scope still blocked")
	fmt.Println("  per-run only: never saved to consent store, next run is OFF unless --auto-approve is passed again")
	fmt.Println("==================================================================")
}

// autoApproveSummaryLines renders the auto-approved section
// for the run summary / report.
func autoApproveSummaryLines() []string {
	gates := autoApprovedGates()
	if len(gates) == 0 {
		return nil
	}
	return []string{
		fmt.Sprintf("auto-approved gates: %d distinct gate class(es) [%s] (source=auto-approve, this run only; audit auto-approve-audit.jsonl)", len(gates), strings.Join(gates, ", ")),
	}
}

// autoApproveArgs appends --auto-approve to a child argv
// when the parent run opted in (auto mode phases), so the
// one explicit opt-in covers the whole run and no phase
// silently drops it.
func autoApproveArgs(parent []string, child ...string) []string {
	return autoApproveArgsBool(autoApproveOn(parent), child...)
}

// autoApproveArgsBool is autoApproveArgs for callers that
// already resolved the opt-in to a bool (auto target runner).
func autoApproveArgsBool(autoApprove bool, child ...string) []string {
	out := append([]string{}, child...)
	if autoApprove {
		out = append(out, "--auto-approve")
	}
	return out
}

// payloadApprovalText is the recorded payload approval line
// for payload-stats.json: auto-approve runs say so plainly
// instead of claiming a --approve payloads that never
// happened.
func payloadApprovalText(modeOn bool) string {
	if !modeOn {
		return "no payload approval recorded for this run"
	}
	for _, g := range autoApprovedGates() {
		if g == "payloads" {
			return "payloads auto-approved for this run (--auto-approve; payload mode armed by the same opt-in, audited source=auto-approve)"
		}
	}
	return "payloads approved for this run (--payloads --approve payloads); exploitation stays gated"
}
