// Package phasebudget is Lane D hunt-first phase budgeting
// (fix-wave 19 Dec 2026, design P0-3/P1-2).
//
// Live fact: discover ran ~33 min (17:10-17:43) with no phase
// budget, so hunt started late and the payable surface got the
// leftovers. Now discover has a soft cap (default 12 min, or 25%
// of a known total budget, whichever hits first), the
// fingerprint/TLS sub-phase has a 3-min sub-cap, and hunt keeps
// >=50% of a known total. Cap exceed is never silent: a named
// phase_budget_exceeded journal event, every remaining item
// skipped with reason `budget-exhausted:<phase>`, and the skipped
// items recorded as a deferred deep-discover list
// (deferred-discover.json + journal) eligible for a second pass
// after hunt. --deep-discover raises the cap explicitly;
// --discover-cap-minutes=N / SHIKARI_DISCOVER_CAP_MINUTES set it
// directly. A normal small target finishes discover well under
// the cap and never sees any of this.
//
// Lane B run-2 correction: the cap was checked in pipeline
// order, and optional recon-osint runs BEFORE crawl/fingerprint
// in cmdDiscover. Amass alone ate 6m41s, elapsed hit 14m27s at
// the first cap check, and the budget then deferred the entire
// crawl (katana/gospider/hakrawler/cariddi) and fingerprint
// surface: hunt started early but on an untested surface, the
// exact opposite of hunt-first. Now the essential surface
// (crawl + JS extraction + fingerprint core + deep-js/pages)
// is exempt from the phase cap and bounded instead by its own
// windows measured from when that surface starts (crawl window
// 8m, fingerprint window = the existing 3m sub-cap). Optional
// tail items keep the phase cap and are additionally deferred
// once elapsed passes the reserve point while essential
// surface is still pending, so recon-osint can never again
// spend the crawl's time. Worst case stays bounded and named:
// phase cap for optional work + one crawl window + one
// fingerprint window for essential work.
package phasebudget

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"shikari/core/events"
)

const (
	// DefaultDiscoverCap is the discover soft cap.
	DefaultDiscoverCap = 12 * time.Minute
	// DeepDiscoverCap is the raised cap under --deep-discover.
	DeepDiscoverCap = 36 * time.Minute
	// DefaultFingerprintCap bounds the fingerprint/TLS sub-phase.
	DefaultFingerprintCap = 3 * time.Minute
	// DefaultEssentialCap bounds the essential crawl/JS surface
	// window, measured from the first essential item, not from
	// discover start. SHIKARI_ESSENTIAL_CAP_MINUTES overrides.
	DefaultEssentialCap = 5 * time.Minute // next20261222: was 8; crawl+JS+fingerprint windows stacked to 29m vs 12m cap
)

// EssentialTools are the discover items that define the hunt
// surface: crawl, JS extraction, fingerprint core, and the
// deep-js/deep-pages passes. They are never deferred by the
// phase cap (Lane B run-2); each group is bounded by its own
// window instead. Everything else (recon-osint, archive,
// cloud, TLS-heavy batch, content tail) is optional tail and
// keeps the phase cap.
var EssentialTools = map[string]bool{
	// crawl
	"katana": true, "gospider": true, "hakrawler": true, "cariddi": true,
	// JS extraction surface
	"subjs": true, "getJS": true, "urlfinder": true,
	"page-fetch": true, "sourcemapper": true, "uro": true,
	// archive URL/param surface (Lane D): gau/waybackurls
	// feed params_distinct; deferring them starved payloads
	"gau": true, "waybackurls": true,
	"deep-js": true, "deep-pages": true,
	// fingerprint core (fast, surface-defining)
	"whatweb": true, "tlsx": true, "cdncheck": true,
	"wafme0w": true, "favirecon": true, "shortscan": true,
}

// IsEssential reports whether item is essential surface.
func IsEssential(item string) bool { return EssentialTools[item] }

// KeyReconTools are fast, surface-defining recon-osint items
// (Lane L, 0.145 girawat): asnmap/uncover/shodan answer in
// ~3-4s, s3scanner in ~28s, unfurl is a local transform. The
// reserve rule deferred all of them in the 0.145 muse.ai run
// because subdomains (amass 181s, sigsubs 112s) pushed elapsed
// past the 9m reserve point before recon-osint started, and
// the budget-tail had no runner for them: tools 56 -> 51.
// Key recon is exempt from the RESERVE deferral only; past
// the full phase cap it still defers to the budget-tail,
// which now registers runners for every one of these.
var KeyReconTools = map[string]bool{
	"asnmap": true, "uncover": true, "shodan": true,
	"s3scanner": true, "unfurl": true,
}

// IsKeyRecon reports whether item is key recon surface.
func IsKeyRecon(item string) bool { return KeyReconTools[item] }

// JSExtractTools are the JS-extraction lane inside the
// essential surface (Lane H1 P5). They get their OWN window
// clock, separate from the crawl lane: in the 0.143 real run
// katana+gospider(timeout)+cariddi(timeout) ate the single
// shared 8m essential window and the whole JS lane
// (subjs/getJS/urlfinder/sourcemapper/page-fetch/gau/
// waybackurls) deferred not-scheduled. One lane must not eat
// another lane's window; each lane is still bounded by
// EssentialCap from its own first item.
var JSExtractTools = map[string]bool{
	"subjs": true, "getJS": true, "urlfinder": true,
	"page-fetch": true, "sourcemapper": true, "uro": true,
	"gau": true, "waybackurls": true,
	"deep-js": true, "deep-pages": true,
}

// IsJSExtract reports whether item is JS-extract lane surface.
func IsJSExtract(item string) bool { return JSExtractTools[item] }

// FingerprintTools are the discover tools under the 3-min
// fingerprint/TLS sub-cap.
var FingerprintTools = map[string]bool{
	"whatweb": true, "tlsx": true, "sslscan": true, "testssl": true,
	"sslyze": true, "openssl": true, "cdncheck": true, "cdnstrip": true,
	"lbd": true, "wafme0w": true, "favirecon": true, "shortscan": true,
}

// DiscoverCap resolves the discover soft cap from args/env/total.
// Precedence: --discover-cap-minutes=N > env > --deep-discover >
// min(12m, 25% of total) > 12m. total<=0 means unknown.
func DiscoverCap(args []string, total time.Duration) time.Duration {
	for _, a := range args {
		if strings.HasPrefix(a, "--discover-cap-minutes=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(a, "--discover-cap-minutes=")); err == nil && n > 0 {
				return time.Duration(n) * time.Minute
			}
		}
		if a == "--deep-discover" {
			return DeepDiscoverCap
		}
	}
	if v := os.Getenv("SHIKARI_DISCOVER_CAP_MINUTES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	cap := DefaultDiscoverCap
	if total > 0 && total/4 < cap {
		cap = total / 4
	}
	return cap
}

// HuntReserved reports whether hunt still owns >=50% of a known
// total budget after discoverElapsed. Unknown total: reserved by
// construction (discover cap is the bound).
func HuntReserved(total, discoverElapsed time.Duration) bool {
	if total <= 0 {
		return true
	}
	return total-discoverElapsed >= total/2
}

// Budget tracks one phase against its soft cap.
type Budget struct {
	Phase          string
	Cap            time.Duration
	FingerprintCap time.Duration

	// EssentialCap bounds the essential crawl/JS window.
	// Zero takes DefaultEssentialCap; negative disables it
	// (essential surface then runs unbounded by budget, still
	// bounded by each tool's own timeout).
	EssentialCap time.Duration

	mu               sync.Mutex
	started          time.Time
	fpStarted        time.Time
	essentialStarted time.Time
	jsStarted        time.Time
	deepPagesStarted time.Time
	exceeded         bool
	fpExceeded       bool
	essentialOver    bool
	jsOver           bool
	deferred         []string
	deferredSet      map[string]bool
	reasons          map[string]string
}

// New starts a budget for phase with the given caps. Zero caps
// take the defaults; a negative cap disables that bound.
func New(phase string, cap, fingerprintCap time.Duration) *Budget {
	if cap == 0 {
		cap = DefaultDiscoverCap
	}
	if fingerprintCap == 0 {
		fingerprintCap = DefaultFingerprintCap
	}
	essentialCap := DefaultEssentialCap
	if v := os.Getenv("SHIKARI_ESSENTIAL_CAP_MINUTES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			essentialCap = time.Duration(n) * time.Minute
		}
	}
	return &Budget{
		Phase: phase, Cap: cap, FingerprintCap: fingerprintCap,
		EssentialCap: essentialCap,
		started:      time.Now(), deferredSet: map[string]bool{},
		reasons: map[string]string{},
	}
}

// NewDiscover builds the discover budget from CLI args. total is
// the known whole-run budget (0 = unknown).
func NewDiscover(args []string, total time.Duration) *Budget {
	return New("discover", DiscoverCap(args, total), DefaultFingerprintCap)
}

// Elapsed is time since the phase started.
func (b *Budget) Elapsed() time.Duration { return time.Since(b.started) }

// HardCap is the absolute discover bound: phase cap plus one
// essential window. No item starts past it.
func (b *Budget) HardCap() time.Duration {
	if b.Cap <= 0 || b.EssentialCap <= 0 {
		return 0
	}
	return b.Cap + b.EssentialCap
}

// Exceeded reports whether the phase cap has been hit.
func (b *Budget) Exceeded() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.exceeded
}

// Allow reports whether item may run now. Essential surface
// items are exempt from the phase cap and bounded by their
// group window (crawl/JS: EssentialCap from the first
// essential item; fingerprint core: FingerprintCap from the
// first fingerprint item). Optional items past the phase cap
// -- or past the reserve point (three quarters of the cap) while essential
// surface has not started yet -- are recorded in the deferred
// list (deduped, order kept), a phase_budget_exceeded event
// fires once per cap, and Allow returns false: the caller
// records the item skipped with SkipReasonFor(item).
func (b *Budget) Allow(item string) bool {
	// Lane J2: fallback tools (gobuster/cdnstrip) reach their
	// runner signal/superseded gate even past the phase cap;
	// the runner records the named skip or runs bounded by its
	// own timeout. See laneJ2_essential.go.
	if IsBudgetExempt(item) {
		return true
	}
	b.mu.Lock()
	now := time.Now()
	elapsed := now.Sub(b.started)
	essential := EssentialTools[item]
	fingerprint := FingerprintTools[item]

	if essential && item == "deep-pages" {
		// next5: deep-pages own lane. 0.156 muse.ai: ports+
		// subdomains+crawl ate 15m before JS lane, deep-pages
		// hit the 17m hard deadline at elapsed 18m06 and its
		// +8 links only fed the NEXT hunt via budget-tail.
		// Page cap (20) bounds the pass; own EssentialCap
		// window from first call, exempt from JS window and
		// hard deadline like fingerprint core.
		if b.deepPagesStarted.IsZero() {
			b.deepPagesStarted = now
		}
		if b.EssentialCap > 0 && now.Sub(b.deepPagesStarted) > b.EssentialCap {
			return b.deferLocked(item, "budget-exhausted:"+b.Phase+"/deep-pages"+
				" (deep-pages window "+b.EssentialCap.Round(time.Second).String()+
				" exceeded; deferred to deep-discover lane, re-run with --deep-discover)", now)
		}
		b.mu.Unlock()
		return true
	}
	if essential {
		// next20261222 absolute hard deadline: essential
		// windows are exempt from the phase cap but not
		// unbounded - no essential item starts past
		// Cap+EssentialCap from phase start (17m default).
		// Fingerprint core keeps its own 3m window exemption
		// (laneJ2: webanalyze must reach its runner).
		if !fingerprint && b.Cap > 0 && b.EssentialCap > 0 && elapsed > b.Cap+b.EssentialCap {
			return b.deferLocked(item, "budget-exhausted:"+b.Phase+"/hard"+
				" (discover hard deadline "+(b.Cap+b.EssentialCap).Round(time.Second).String()+" exceeded; deferred to deep-discover lane, re-run with --deep-discover)", now)
		}
		if fingerprint {
			if b.fpStarted.IsZero() {
				b.fpStarted = now
			}
			if b.FingerprintCap > 0 && now.Sub(b.fpStarted) > b.FingerprintCap {
				return b.deferLocked(item, "budget-exhausted:"+b.Phase+"/fingerprint"+
					" (fingerprint window "+b.FingerprintCap.Round(time.Second).String()+
					" exceeded; deferred to deep-discover lane, re-run with --deep-discover)", now)
			}
		} else if JSExtractTools[item] {
			// JS-extract lane: own clock (P5). Crawl timeouts
			// cannot starve it; it is bounded from its own
			// first item by the same EssentialCap duration.
			if b.jsStarted.IsZero() {
				b.jsStarted = now
			}
			if b.essentialStarted.IsZero() {
				b.essentialStarted = now
			}
			if b.EssentialCap > 0 && now.Sub(b.jsStarted) > b.EssentialCap {
				return b.deferLocked(item, "budget-exhausted:"+b.Phase+"/essential-js"+
					" (essential JS-extract window "+b.EssentialCap.Round(time.Second).String()+
					" exceeded; deferred to deep-discover lane, re-run with --deep-discover)", now)
			}
		} else {
			if b.essentialStarted.IsZero() {
				b.essentialStarted = now
			}
			if b.EssentialCap > 0 && now.Sub(b.essentialStarted) > b.EssentialCap {
				return b.deferLocked(item, "budget-exhausted:"+b.Phase+"/essential"+
					" (essential crawl window "+b.EssentialCap.Round(time.Second).String()+
					" exceeded; deferred to deep-discover lane, re-run with --deep-discover)", now)
			}
		}
		b.mu.Unlock()
		return true
	}

	overPhase := b.Cap > 0 && elapsed > b.Cap
	// Reserve: optional tail may not spend the last quarter of
	// the cap while essential surface is still pending. Once
	// essential surface has started, optional items use the
	// full cap as before.
	reserved := b.Cap > 0 && b.essentialStarted.IsZero() && elapsed > b.Cap*3/4 && !KeyReconTools[item] // next4: was Cap/2, doc+message say 3/4
	overFP := false
	if fingerprint && b.FingerprintCap > 0 {
		if b.fpStarted.IsZero() {
			b.fpStarted = now
		}
		overFP = now.Sub(b.fpStarted) > b.FingerprintCap
	}
	if !overPhase && !reserved && !overFP {
		b.mu.Unlock()
		return true
	}
	reason := b.SkipReason()
	if reserved && !overPhase {
		reason = "budget-reserved:" + b.Phase +
			" (optional tail deferred past reserve point " + (b.Cap * 3 / 4).Round(time.Second).String() +
			" so crawl/fingerprint surface keeps its window; deferred to deep-discover lane, re-run with --deep-discover)"
	} else if overFP && !overPhase {
		reason = "budget-exhausted:" + b.Phase + "/fingerprint" +
			" (fingerprint window " + b.FingerprintCap.Round(time.Second).String() +
			" exceeded; deferred to deep-discover lane, re-run with --deep-discover)"
	}
	return b.deferLocked(item, reason, now)
}

// deferLocked records item deferred with its named reason,
// fires the once-per-cap journal events, and returns false.
// Caller holds b.mu; events emit after unlock.
func (b *Budget) deferLocked(item, reason string, now time.Time) bool {
	elapsed := now.Sub(b.started)
	overPhase := b.Cap > 0 && elapsed > b.Cap
	firstPhase := overPhase && !b.exceeded
	if overPhase {
		b.exceeded = true
	}
	firstJS := strings.Contains(reason, "/essential-js") && !b.jsOver
	if firstJS {
		b.jsOver = true
	}
	firstEssential := strings.Contains(reason, "/essential") && !firstJS &&
		!strings.Contains(reason, "/essential-js") && !b.essentialOver
	if firstEssential {
		b.essentialOver = true
	}
	firstFP := strings.Contains(reason, "/fingerprint") && !b.fpExceeded
	if firstFP {
		b.fpExceeded = true
	}
	if !b.deferredSet[item] {
		b.deferredSet[item] = true
		b.deferred = append(b.deferred, item)
	}
	if b.reasons == nil {
		b.reasons = map[string]string{}
	}
	b.reasons[item] = reason
	deferred := append([]string{}, b.deferred...)
	phase, cap := b.Phase, b.Cap
	fpCap, essCap := b.FingerprintCap, b.EssentialCap
	b.mu.Unlock()
	if firstPhase {
		events.Emit(events.PhaseBudgetExceeded(phase, cap, elapsed, deferred))
	}
	if firstFP {
		events.Emit(events.PhaseBudgetExceeded(phase+"/fingerprint", fpCap, elapsed, deferred))
	}
	if firstEssential {
		events.Emit(events.PhaseBudgetExceeded(phase+"/essential", essCap, elapsed, deferred))
	}
	if firstJS {
		events.Emit(events.PhaseBudgetExceeded(phase+"/essential-js", essCap, elapsed, deferred))
	}
	events.Emit(events.Phase(phase, item, "skipped", reason))
	return false
}

// SkipReasonFor is the named skip reason recorded for one
// deferred item (essential-window, fingerprint-window,
// reserve, or phase cap). Unknown items take SkipReason().
func (b *Budget) SkipReasonFor(item string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r, ok := b.reasons[item]; ok {
		return r
	}
	return b.SkipReason()
}

// SkipReason is the named skip reason for budget-deferred items.
func (b *Budget) SkipReason() string {
	return "budget-exhausted:" + b.Phase +
		" (soft cap " + b.Cap.Round(time.Second).String() +
		" exceeded; deferred to deep-discover lane, re-run with --deep-discover)"
}

// Deferred returns the deduped deferred item list, in order.
func (b *Budget) Deferred() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string{}, b.deferred...)
}

// DeferredFile is the on-disk deep-discover lane record.
type DeferredFile struct {
	Phase      string   `json:"phase"`
	CapSec     float64  `json:"cap_s"`
	ElapsedSec float64  `json:"elapsed_s"`
	Deferred   []string `json:"deferred"`
	Reason     string   `json:"reason"`
	Resume     string   `json:"resume"`
}

// WriteDeferred writes deferred-<phase>.json into dir when the
// deferred list is non-empty and returns its path ("" when
// nothing was deferred). Background execution of the deferred
// lane is NOT faked here: the list is the named record a second
// pass (or --deep-discover re-run) consumes.
func (b *Budget) WriteDeferred(dir string) (string, error) {
	deferred := b.Deferred()
	if len(deferred) == 0 || dir == "" {
		return "", nil
	}
	rec := DeferredFile{
		Phase: b.Phase, CapSec: b.Cap.Seconds(), ElapsedSec: b.Elapsed().Seconds(),
		Deferred: deferred, Reason: b.SkipReason(),
		Resume: "re-run discover with --deep-discover, or run the deferred items in a second pass after hunt",
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "deferred-"+b.Phase+".json")
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		return "", fmt.Errorf("phasebudget: write deferred list: %w", err)
	}
	return path, nil
}
