package phasebudget

// Lane J2 (20 Dec 2026, 0.144 real run: tools executed 56/103).
//
// webanalyze is the Windows-native fingerprint core: whatweb is
// WSL-missing on this machine class, and webanalyze's tech signal
// is what feeds wpprobe/wpscan/shortscan gating downstream. In
// the 0.144 muse.ai run it sat in deferred-discover.json
// (elapsed 1799s > cap 720s) because it was in neither
// EssentialTools nor FingerprintTools, so the generic phase cap
// deferred it before its runner ever saw the target -- while
// whatweb/tlsx/cdncheck/wafme0w/favirecon/shortscan (the rest of
// fingerprint core) are essential. Same class, same treatment:
// essential + fingerprint, bounded by the existing 3m
// fingerprint window from the first fingerprint item, never
// unbounded. Registered in init so the Lane D maps stay the
// single source the budget reads; a test pins both memberships.
func init() {
	EssentialTools["webanalyze"] = true
	FingerprintTools["webanalyze"] = true
}

// BudgetExemptTools are fallback discover tools whose runner
// FIRST checks its signal/superseded gate and records a named
// skip in milliseconds when the gate is closed:
//   - gobuster: superseded when ffuf/feroxbuster ran (the normal
//     case); payload-gated fallback otherwise, own timeout.
//   - cdnstrip: runs only when cut-cdn revealed 0 origins;
//     offline range check, own 120s timeout.
//
// Budget-deferring them before the runner sees the signal (the
// 0.144 run: both in deferred-discover.json, registry then
// synthesised a generic "signal-gated" label) destroys the named
// superseded/signal record and, on the run where the primaries
// actually failed, removes the only fallback. Exempt here means
// "the runner's own gate decides", not unbounded: each runner
// keeps its payload gate, scope filter and timeout.
var BudgetExemptTools = map[string]bool{
	"gobuster": true,
	"cdnstrip": true,
	// next5 instant-gate class (0.156 tail durations):
	// cloudlist 23ms no-creds, mapcidr 6ms no-CIDR, censys
	// 22ms no-key, exploitdb 6ms no-products. Reserve-
	// deferring them destroyed the named skip and parked
	// them in deferred/tail for nothing. Gate-open runs
	// stay bounded by runner timeouts (cloudlist 120s,
	// censys 60s, mapcidr/exploitdb local). cloud-enum is
	// NOT exempt: keyless degraded run + 30s WSL probe.
	"cloudlist": true,
	"mapcidr":   true,
	"censys":    true,
	"exploitdb": true,
}

// IsBudgetExempt reports whether item's runner gate, not the
// phase budget, decides whether it runs.
func IsBudgetExempt(item string) bool { return BudgetExemptTools[item] }
