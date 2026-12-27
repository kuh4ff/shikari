package tools

import (
	"os"
	"path/filepath"
	"sync"
)

// StatusReport is the `tools status` summary.
type StatusReport struct {
	Total     int // catalog entries
	Installed int // tools that resolve AND verify (plan/82 §10a)
	Missing   int // Total - Installed - Broken - Unsupported
	// Broken counts tools that resolve but FAIL verification
	// (plan/82 §10a): the binary is present on disk yet does not
	// answer --version/--help — kxss hangs / prints nothing,
	// enum4linux-ng dies on its hardcoded /usr/share path. A broken
	// tool is NOT "installed": counting it so faked the gap
	// (both were recorded installed in the manifest). The
	// failing tools and their reasons ride in BrokenTools, and
	// Status removes their stale manifest entries (Pruned) —
	// except probe timeouts (BrokenTool.TimedOut): a binary
	// too slow to answer under load is not proven broken, so
	// its manifest entry is kept.
	Broken      int
	BrokenTools []BrokenTool
	// Pruned names the manifest entries Status removed as stale
	// (present-but-broken); PruneErr names a prune failure
	// (counts still print).
	Pruned   []string
	PruneErr string
	// Reconciled names present+verified tools status newly
	// registered into installed.json (present-but-
	// unregistered self-heal, NEXT32). ReconcileErr names a
	// registration failure; counts still print.
	Reconciled   []string
	ReconcileErr string
	// Unsupported counts catalog entries whose Platforms list
	// excludes this OS (plan/81): on Windows these are the
	// linux-only entries (Linux ELF/.deb binaries cannot run
	// there). They are NOT "missing" — no install can ever
	// satisfy them on this OS, and counting them as missing
	// would fake the gap. Total == Installed + Broken + Missing +
	// Unsupported, always.
	Unsupported int
	// NativeUnsupported counts linux-only entries that resolve
	// AND verify natively on this OS (nmap.exe etc.): runnable
	// today, but not catalog-installed and not repairable here.
	// A subset of Unsupported, reported so the linux-only count
	// does not read as "all unusable".
	NativeUnsupported int
	// CatalogWarning is CatalogStalenessWarning at status time.
	CatalogWarning string
	// Per-category installed/missing counts, in first-seen order.
	Categories []CategoryStatus
	// BundledDir is the bundled dir in effect; FreeBytes is the
	// free space on its filesystem (FreeErr names the failure
	// when the disk check could not run).
	BundledDir string
	FreeBytes  uint64
	FreeErr    string
	// Repair is the auto-repair pass Status ran first (plan/71):
	// a VM replacement wipes the system apt layer, so status
	// repairs what the manifest says should be there before it
	// counts. RepairErr names a repair-pass failure (counts
	// still print).
	Repair    *RepairReport
	RepairErr string
}

// BrokenTool is one tool that resolves but fails verification,
// with the reason `tools status` prints.
type BrokenTool struct {
	Name   string // catalog tool name
	Binary string // binary that was probed
	Reason string // VerifyTool's failure reason
	// TimedOut marks a probe timeout (both windows) rather
	// than proven breakage: Reason says so, and Status does
	// not prune the tool's manifest entry.
	TimedOut bool
	// Inconclusive mirrors VerifyResult.Inconclusive: exec
	// refused by OS, not proven broken, never pruned.
	Inconclusive bool
}

// pruneNames returns the broken tools whose manifest entries
// Status may remove: proven-broken ones only. A probe timeout
// under load must never delete the record of a healthy tool
// (13 false-broken verdicts, 3-5 Dec 2026).
func pruneNames(broken []BrokenTool) []string {
	var names []string
	for _, b := range broken {
		if !b.TimedOut && !b.Inconclusive {
			names = append(names, b.Name)
		}
	}
	return names
}

// CategoryStatus is one category's installed/missing/broken counts.
type CategoryStatus struct {
	Category  string
	Installed int
	Missing   int
	Broken    int
}

// Preflight returns the bundled dir and how many of names
// resolve (bundled dir first) — the start-of-run log line for
// discover/auto: "tools: bundled dir <path>, resolved N/M".
// It runs the FAST repair first (plan/71): apt re-extracts from
// cached .debs only, bounded, never stalling a scan. The repair
// report is returned so callers can print one line about it;
// it is nil when no manifest exists yet (nothing to repair).
func Preflight(names []string) (bundledDir string, resolved, total int, repair *RepairReport) {
	bundledDir = BundledDir()
	if rep, err := FastRepair(); err == nil {
		repair = rep
	}
	total = len(names)
	for _, n := range names {
		if _, _, ok := Resolve(n); ok {
			resolved++
		}
	}
	return bundledDir, resolved, total, repair
}

// Status counts catalog tools: installed (resolves AND
// verifies) vs broken (resolves but fails verification) vs
// missing, plus per-category counts and the bundled dir's free
// space. It runs the FULL auto-repair first (plan/71, bounded: 10
// repairs / 20 min — one worst-case cold go install plus
// headroom, see DefaultRepairTimeout): after a VM replacement
// the manifest is
// what knows the apt tools were there, so status repairs them
// before counting — the count then reports the post-repair
// truth, and the repair outcomes ride in the report. A repair
// failure never fails status itself; it is recorded in
// RepairErr / the report and the counts still print.
//
// Verification (plan/82 §10a) is deliberately per-tool, not
// Resolve-only: presence on disk is not "installed" when the
// binary cannot run. Each resolving tool is probed with
// --version/--help (10s per flag, one 30s retry after a
// timeout; a double timeout ends the probe for that tool and
// is reported as timed out, not broken — see
// runVersionProbeTimeout), so a status run over many installed
// tools takes seconds longer than a pure presence check —
// that is the cost of an honest count. After counting, the
// proven-broken tools' stale manifest entries are removed
// (Pruned): a record that claims a broken binary is installed
// is worse than no record — repair cannot fix a
// present-but-broken binary anyway (it only reinstalls binaries
// that are gone), so nothing is lost by dropping it. Timed-out
// tools keep their entries: load is not breakage.
// verifyToolsParallel probes names with bounded concurrency,
// preserving input order (wave4 blockage fix: sequential
// verification of 100+ tools at 10s/flag + 30s retry made
// `tools status` run >5 minutes with no output).
func verifyToolsParallel(names []string, workers int, verify func(string) VerifyResult) []VerifyResult {
	return verifyToolsParallelProgress(names, workers, verify, nil)
}

// verifyToolsParallelProgress is verifyToolsParallel with a
// completion callback (ship0132 hang fix): verifying every
// resolving binary can take minutes when some tools time out
// (10s + 30s retry each); with no output `tools status` read
// as hung (Lane A, 17 Dec). progress(done,total,name) fires
// as each probe finishes; callers print it to stderr.
func verifyToolsParallelProgress(names []string, workers int, verify func(string) VerifyResult, progress func(done, total int, name string)) []VerifyResult {
	if workers <= 0 {
		workers = 8
	}
	results := make([]VerifyResult, len(names))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = verify(name)
			if progress != nil {
				// Serialize progress: concurrent callbacks
				// raced (done sequence / caller state) and
				// interleaved stderr lines.
				mu.Lock()
				done++
				progress(done, len(names), name)
				mu.Unlock()
			}
		}(i, name)
	}
	wg.Wait()
	return results
}

func Status() (*StatusReport, error) { return StatusOpts(false) }

// StatusOpts is Status with an opt-out of the auto-repair pass
// (`tools status --no-repair`): repair can reinstall for up to
// 20 minutes, so a read-only count must be available.
func StatusOpts(noRepair bool) (*StatusReport, error) {
	return StatusOptsProgress(noRepair, nil)
}

// StatusOptsProgress is StatusOpts with a verify-progress
// callback; see verifyToolsParallelProgress.
func StatusOptsProgress(noRepair bool, progress func(done, total int, name string)) (*StatusReport, error) {
	cat, err := DefaultCatalog()
	if err != nil {
		return nil, err
	}
	st := &StatusReport{Total: len(cat.Tools), BundledDir: BundledDir(), CatalogWarning: CatalogStalenessWarning()}
	if !noRepair {
		if rep, rerr := Repair(DefaultRepairOptions()); rerr != nil {
			st.RepairErr = rerr.Error()
		} else {
			st.Repair = rep
		}
	}
	byCat := map[string]*CategoryStatus{}
	var order []string
	// Pre-verify every resolving tool in parallel (bounded);
	// the counting loop below stays sequential and ordered.
	var verifyNames []string
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if _, _, ok := Resolve(t.Binary); ok {
			verifyNames = append(verifyNames, t.Name)
		}
	}
	verified := map[string]VerifyResult{}
	for _, res := range verifyToolsParallelProgress(verifyNames, 8, VerifyTool, progress) {
		verified[res.Name] = res
	}
	for i := range cat.Tools {
		t := &cat.Tools[i]
		cs, ok := byCat[t.Category]
		if !ok {
			cs = &CategoryStatus{Category: t.Category}
			byCat[t.Category] = cs
			order = append(order, t.Category)
		}
		// Linux-only on this OS is its own bucket (plan/81):
		// never counted as installed, never counted as
		// missing — it cannot be installed here at all.
		if !t.SupportsCurrentOS() {
			st.Unsupported++
			if _, _, ok := Resolve(t.Binary); ok {
				if res := verified[t.Name]; res.OK {
					st.NativeUnsupported++
				}
			}
			continue
		}
		if _, _, ok := Resolve(t.Binary); !ok {
			st.Missing++
			cs.Missing++
			continue
		}
		// Resolves — but "installed" needs the binary to RUN
		// (plan/82 §10a). kxss hangs / prints nothing and
		// enum4linux-ng dies on its hardcoded path; both used to
		// count as installed here.
		res := verified[t.Name]
		if res.OK {
			st.Installed++
			cs.Installed++
		} else {
			st.Broken++
			cs.Broken++
			st.BrokenTools = append(st.BrokenTools, BrokenTool{Name: t.Name, Binary: t.Binary, Reason: res.Error, TimedOut: res.TimedOut, Inconclusive: res.Inconclusive})
		}
	}
	for _, c := range order {
		st.Categories = append(st.Categories, *byCat[c])
	}
	// Drop the stale manifest entries for the proven-broken
	// tools: they resolve (so repair would never touch them)
	// but they do not run, and the manifest must stop claiming
	// they are installed. Timed-out tools are excluded
	// (pruneNames). A prune failure is recorded, never fatal.
	// Wave8: a read-only status (noRepair) must not prune the
	// manifest either -- status never mutates unless repair was
	// explicitly requested.
	if names := pruneNames(st.BrokenTools); !noRepair && len(names) > 0 {
		if pruned, err := RemoveManifestEntries(names); err != nil {
			st.PruneErr = err.Error()
		} else {
			st.Pruned = pruned
		}
	}
	// NEXT32 reconcile: a binary that resolves AND verifies
	// but is missing from installed.json registers itself
	// here (Lane B present-but-unregistered). Bookkeeping
	// only - no download, no repair.
	if added, rerr := reconcileVerified(cat, verified); rerr != nil {
		st.ReconcileErr = rerr.Error()
	} else {
		st.Reconciled = added
	}
	// Free space: stat the bundled dir, or the nearest
	// existing ancestor when it does not exist yet (same
	// filesystem — Install creates the dir inside it).
	// NEXT23: one parent level was not enough on a fresh
	// HOME (~/.local/share/shikari also missing), so status
	// printed "free space: unknown" for every new user.
	freeDir := existingAncestorDir(st.BundledDir)
	if free, err := diskFreeBytes(freeDir); err != nil {
		st.FreeErr = err.Error()
	} else {
		st.FreeBytes = free
	}
	return st, nil
}

// existingAncestorDir returns dir itself when it exists, else
// the nearest existing parent directory ("." as last resort).
func existingAncestorDir(dir string) string {
	for dir != "" && dir != "." {
		if _, err := os.Stat(dir); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "."
}
