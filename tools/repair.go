// Auto-repair (plan/71): after a VM replacement the system apt
// layer is gone, but the manifest (home dir) still knows what
// was installed and from where. Repair checks every manifest
// entry's binary with a fast stat, and reinstalls whatever is
// missing from its recorded source — bounded (max repairs +
// deadline) and logged (every outcome in the report, never
// silent). Two modes:
//
//   - Full (tools status / tools repair): any method may
//     reinstall, including network downloads.
//   - Fast (discover / auto / flow preflight): only repairs
//     that need no network — apt re-extracts from the cached
//     .debs. Anything else is DEFERRED with a named reason
//     ("needs network — run `shikari tools repair`"), never
//     silently skipped and never a slow surprise inside a scan.
//
// A manifest entry whose tool vanished from the catalog is
// reported as failed (never silently dropped); a tool present
// on disk but missing from the manifest is recorded on the next
// ScanDisk merge, never trusted without a source.
package tools

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// RepairOptions bounds one repair pass.
type RepairOptions struct {
	// FastOnly restricts repairs to ones needing no network
	// (apt re-extract from cached .debs). Everything else is
	// deferred with a reason.
	FastOnly bool
	// MaxRepairs caps attempted reinstalls in this pass (0 =
	// DefaultMaxRepairs).
	MaxRepairs int
	// Timeout caps the whole pass (0 = DefaultRepairTimeout).
	Timeout time.Duration
	// InstallFunc reinstalls one tool by name; nil means Install.
	// Tests inject a stub.
	InstallFunc func(string) (*InstallResult, error)
}

// DefaultMaxRepairs / DefaultRepairTimeout bound a full repair
// pass (tools status / tools repair). The timeout must contain
// one worst-case legitimate cold `go install` plus headroom:
// the go cap is 15 minutes because cold builds were proven to
// need it (cloudfox 7+ minutes, afrog 178s warm — see
// goInstallTimeout), so the old 6-minute pass budget strangled
// exactly the installs the 15-minute cap exists to allow: a
// cold go tool inside `tools status`/repair timed out at 6m
// and deferred on every pass, forever. The pass is therefore
// one go cap + 5 minutes for the remaining small repairs
// (pip/github-release cap at 3m each) and manifest probes.
// This supersedes the old "whole status fits 10 minutes"
// rationale, which is arithmetically incompatible with a
// proven 7+-minute build; status/repair is an explicit user
// command and stays bounded (20m repair + verify probes),
// while the scan preflight keeps its separate 2-minute
// FastRepairTimeout and never does network repairs at all.
// Deferred repairs still retry on the next pass.
const (
	DefaultMaxRepairs    = 10
	DefaultRepairTimeout = goInstallTimeout + 5*time.Minute
)

// FastMaxRepairs / FastRepairTimeout bound the preflight fast
// repair (discover / auto / flow): it must never stall a scan.
const (
	FastMaxRepairs    = 3
	FastRepairTimeout = 2 * time.Minute
)

// DefaultRepairOptions is the full repair pass.
func DefaultRepairOptions() RepairOptions {
	return RepairOptions{MaxRepairs: DefaultMaxRepairs, Timeout: DefaultRepairTimeout}
}

// repairInstallTimeout bounds one reinstall inside a repair
// pass: the method's own install cap (go 15m, pip/github 3m)
// or the remaining pass budget, whichever is sooner. ok=false
// means do not start: under 30s left cannot finish any
// install and would only burn the deadline, so the tool is
// deferred to the next pass instead of failing mid-build.
func repairInstallTimeout(remaining time.Duration, method string) (timeout time.Duration, ok bool) {
	if remaining < 30*time.Second {
		return 0, false
	}
	if cap := installTimeoutForMethod(method); remaining > cap {
		return cap, true
	}
	return remaining, true
}

// FastRepairOptions is the preflight repair pass.
func FastRepairOptions() RepairOptions {
	return RepairOptions{FastOnly: true, MaxRepairs: FastMaxRepairs, Timeout: FastRepairTimeout}
}

// RepairOutcome is one repair attempt (or deferral).
type RepairOutcome struct {
	Name   string // catalog tool name
	Method string
	Action string // "repaired" | "failed" | "deferred"
	Detail string // new path, failure reason, or deferral reason
}

// RepairReport is one repair pass.
type RepairReport struct {
	Checked      int // manifest entries checked
	Missing      int // entries whose binary was gone
	Repaired     int
	Failed       int
	Deferred     int
	Outcomes     []RepairOutcome
	Bootstrapped bool // no manifest existed; one was built from disk
}

// FastRepair runs the preflight repair pass. It returns
// (nil, nil) when no manifest exists yet — nothing to repair,
// and a scan must not bootstrap one.
func FastRepair() (*RepairReport, error) {
	if _, ok, err := LoadManifest(); err != nil {
		return nil, err
	} else if !ok {
		return nil, nil
	}
	return Repair(FastRepairOptions())
}

// RepairLine renders a one-line summary for CLI output.
func RepairLine(r *RepairReport) string {
	if r == nil {
		return ""
	}
	if r.Bootstrapped {
		return fmt.Sprintf("tools repair: manifest bootstrapped from disk (%d installed tools recorded)", r.Checked)
	}
	if r.Missing == 0 {
		return fmt.Sprintf("tools repair: %d checked, none missing", r.Checked)
	}
	return fmt.Sprintf("tools repair: %d checked, %d missing — %d repaired, %d failed, %d deferred",
		r.Checked, r.Missing, r.Repaired, r.Failed, r.Deferred)
}

// aptDebsCached reports whether every .deb recorded for an apt
// entry is present in the persistent cache.
func aptDebsCached(entry *ManifestEntry) bool {
	if len(entry.Debs) == 0 {
		return false
	}
	for _, d := range entry.Debs {
		if _, err := os.Stat(filepath.Join(AptCacheDir(), d.File)); err != nil {
			return false
		}
	}
	return true
}

// needsNetwork reports whether repairing this entry needs a
// network download. Go/pip/github-release always do; apt does
// only when its .debs are not all cached.
func needsNetwork(entry *ManifestEntry) bool {
	switch entry.Method {
	case "apt":
		return !aptDebsCached(entry)
	default:
		return true
	}
}

// Repair runs one repair pass. It never deletes anything and
// never invents an install: every outcome names the tool, the
// action and the reason.
func Repair(opts RepairOptions) (*RepairReport, error) {
	if opts.MaxRepairs <= 0 {
		opts.MaxRepairs = DefaultMaxRepairs
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultRepairTimeout
	}
	install := opts.InstallFunc
	deadline := time.Now().Add(opts.Timeout)
	rep := &RepairReport{}
	// Lane C: heal a broken pylibs ACL (elevated pip left
	// package subdirs unreadable to the normal user --
	// shodan/arjun/uro PermissionError class) on every
	// repair pass, named as its own outcome. Scoped to the
	// pylibs subtree only (tools/pylibs_acl.go).
	if detail, aerr := RepairPylibsACL(); aerr != nil {
		rep.Failed++
		rep.Outcomes = append(rep.Outcomes, RepairOutcome{
			Name: "pylibs", Method: "pip", Action: "failed", Detail: truncateErr(aerr)})
	} else if !strings.Contains(detail, "nothing to repair") {
		rep.Repaired++
		rep.Outcomes = append(rep.Outcomes, RepairOutcome{
			Name: "pylibs", Method: "pip", Action: "repaired", Detail: detail})
	}

	// Lane F1: refresh stale pip launchers. A launcher written
	// before console-script precedence (uro: file-mode
	// `python pylibs\uro\uro.py`, which shadows the uro package
	// and dies ModuleNotFoundError) stays broken forever because
	// repair only reinstalls MISSING binaries. Rewrite any pip
	// launcher that is file-mode while a declared console
	// script exists; named per tool, no reinstall, no network.
	for _, name := range RefreshStalePipLaunchers() {
		rep.Repaired++
		rep.Outcomes = append(rep.Outcomes, RepairOutcome{
			Name: name, Method: "pip", Action: "repaired",
			Detail: "stale file-mode pip launcher rewritten to declared console-script entry point (uro class)"})
	}

	m, ok, err := LoadManifest()
	if err != nil {
		return nil, err
	}
	if !ok {
		scanned, err := ScanDisk()
		if err != nil {
			return nil, fmt.Errorf("repair: no manifest and disk scan failed: %w", err)
		}
		if err := SaveManifest(scanned); err != nil {
			return nil, fmt.Errorf("repair: cannot bootstrap manifest: %w", err)
		}
		rep.Bootstrapped = true
		rep.Checked = len(scanned.Tools)
		return rep, nil
	}
	rep.Checked = len(m.Tools)
	// Keep the record current: tools installed on disk (by
	// another agent, a parallel install, a hand install) but
	// missing from the manifest get recorded now — the
	// manifest is the repair source of truth, so a gap here
	// would make the next wipe invisible for those tools.
	// Recorded tools that no longer resolve are KEPT (the
	// merge does that): they are exactly what repair must
	// reinstall.
	if scanned, serr := ScanDisk(); serr == nil {
		merged := MergeManifest(m, scanned)
		if len(merged.Tools) != len(m.Tools) {
			m = merged
			rep.Checked = len(m.Tools)
			_ = SaveManifest(m)
		} else {
			// Same count, but paths may have moved (a tool
			// reinstalled elsewhere). Merge anyway when any
			// recorded path changed.
			changed := false
			for _, e := range merged.Tools {
				if old := m.ByName(e.Name); old != nil && old.Path != e.Path {
					changed = true
					break
				}
			}
			if changed {
				m = merged
				_ = SaveManifest(m)
			}
		}
	}
	attempted := 0
	for i := range m.Tools {
		e := &m.Tools[i]
		if isExecutableBinary(e.Path) {
			continue
		}
		rep.Missing++
		// A linux-only catalog entry recorded as apt/native
		// whose copy vanished cannot be repaired on this OS:
		// Install would refuse at the platform gate and every
		// status run would report a fresh "failed" forever.
		// Defer honestly with guidance. A go/pip/github-release
		// recorded entry still has a recipe: attempt repair.
		if e.Method == "apt" || e.Method == "" {
			if cat, cerr := DefaultCatalog(); cerr == nil {
				if entry := cat.Lookup(e.Name); entry != nil && !entry.SupportsCurrentOS() {
					rep.Deferred++
					rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "deferred", Detail: "linux-only catalog entry; native " + runtime.GOOS + " copy is gone and SHIKARI cannot install it here — reinstall the native build, or install WSL/Linux (see `shikari tools list`)"})
					continue
				}
			}
		}
		if time.Now().After(deadline) {
			rep.Deferred++
			rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "deferred", Detail: "repair deadline reached — run `shikari tools repair`"})
			continue
		}
		if attempted >= opts.MaxRepairs {
			rep.Deferred++
			rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "deferred", Detail: fmt.Sprintf("repair budget exhausted (%d/pass) — run `shikari tools repair`", opts.MaxRepairs)})
			continue
		}
		if opts.FastOnly && needsNetwork(e) {
			rep.Deferred++
			rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "deferred", Detail: "needs network download — run `shikari tools repair`"})
			continue
		}
		attempted++
		// Apt with cached .debs repairs by re-extract — no
		// download, no catalog lookup, works offline.
		if e.Method == "apt" && aptDebsCached(e) {
			dest, rerr := repairAptFromCache(e)
			if rerr != nil {
				rep.Failed++
				rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "failed", Detail: truncateErr(rerr)})
				continue
			}
			e.Path = dest
			e.Persistent = true
			e.InstalledAt = time.Now().UTC()
			rep.Repaired++
			rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "repaired", Detail: dest + " (re-extracted from cached .debs)"})
			_ = SaveManifest(m)
			continue
		}
		var res *InstallResult
		var ierr error
		if install != nil {
			res, ierr = install(e.Name)
		} else {
			// The real installer is bounded by the sooner
			// of its method cap and the remaining pass
			// budget (plan/82): a slow install must not
			// eat the whole pass, and the pass budget is
			// sized to contain one worst-case cold go
			// install (DefaultRepairTimeout) so the cap
			// that wins for a legitimate build is the
			// method's own, not the pass's. Never start
			// an install with <30s left — it cannot finish
			// and would only burn the deadline.
			timeout, ok := repairInstallTimeout(time.Until(deadline), e.Method)
			if !ok {
				rep.Deferred++
				rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "deferred", Detail: "repair deadline nearly reached — run `shikari tools repair`"})
				continue
			}
			ictx, cancel := context.WithTimeout(context.Background(), timeout)
			res, ierr = InstallContext(ictx, e.Name)
			cancel()
		}
		if ierr != nil {
			rep.Failed++
			rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "failed", Detail: truncateErr(ierr)})
			continue
		}
		e.Path = res.Path
		e.Persistent = isPersistentPath(res.Path)
		e.InstalledAt = time.Now().UTC()
		if len(res.Debs) > 0 {
			e.Debs = res.Debs
		}
		rep.Repaired++
		rep.Outcomes = append(rep.Outcomes, RepairOutcome{Name: e.Name, Method: e.Method, Action: "repaired", Detail: res.Path})
		_ = SaveManifest(m)
	}
	return rep, nil
}

// truncateErr keeps a failure reason to one readable line.
func truncateErr(err error) string {
	s := strings.TrimSpace(err.Error())
	if i := strings.Index(s, "\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > 300 {
		s = s[:300] + "…"
	}
	return s
}
