package tools

import "fmt"

// Hunt disk preflight (next6, 23 Dec 2026): install already
// refuses below MinFreeBytes (install.go), but a hunt had no
// free-space check at all while D: ran at 776-895 MB during
// 0.157. The guard here is deliberately NOT an abort: below
// the threshold only the optional evidence tail (gowitness
// screenshots -- bulky, evidence-only, never findings) is
// named-deferred, the core hunt runs unchanged, and candidate
// evidence is never capped or deleted to save disk. Losing
// proof to save space, or aborting a hunt over screenshots,
// would both be worse than the tight disk.

// HuntDiskOptionalTailThreshold is the free-space floor for
// running the optional screenshot tail: the 500 MB install
// floor plus headroom for the hunt bundle/journal itself
// (0.157 report.md alone was 411 KB, journal 537 records,
// and screenshots are per-host images on top of that).
const HuntDiskOptionalTailThreshold = 1 << 30 // 1 GiB

// HuntOptionalTailTools are the tools the disk guard may
// named-defer. Only evidence-only tail work belongs here;
// a core/candidate-producing tool must never be added.
var HuntOptionalTailTools = []string{"gowitness"}

// HuntDiskDecision is one preflight verdict. CoreAbort and
// CandidateEvidenceCapped are always false by construction;
// they exist as fields so tests (and readers) can pin the
// invariant instead of trusting the comment.
type HuntDiskDecision struct {
	FreeBytes               uint64
	ThresholdBytes          uint64
	DeferOptionalTail       bool
	CoreAbort               bool
	CandidateEvidenceCapped bool
	Reason                  string
}

// HuntDiskPreflight is the pure decision: free below the
// threshold defers the optional tail by name, nothing else.
func HuntDiskPreflight(free uint64) HuntDiskDecision {
	d := HuntDiskDecision{
		FreeBytes:      free,
		ThresholdBytes: HuntDiskOptionalTailThreshold,
	}
	if free < HuntDiskOptionalTailThreshold {
		d.DeferOptionalTail = true
		d.Reason = fmt.Sprintf("disk preflight: only %d MB free (< %d MB threshold) - optional tail (gowitness screenshots) named-deferred, core hunt continues, candidate evidence uncapped",
			free/(1024*1024), HuntDiskOptionalTailThreshold/(1024*1024))
	} else {
		d.Reason = fmt.Sprintf("disk preflight: %d MB free (>= %d MB threshold) - optional tail allowed",
			free/(1024*1024), HuntDiskOptionalTailThreshold/(1024*1024))
	}
	return d
}

// HuntDiskPreflightAt reads free space on dir's filesystem
// and decides. A check that itself fails is not proof of a
// full disk (same doctrine as the gowitness Chrome check):
// the tail proceeds and the reason names the unknown, the
// core hunt is never aborted either way.
func HuntDiskPreflightAt(dir string) HuntDiskDecision {
	free, err := diskFreeBytes(dir)
	if err != nil {
		return HuntDiskDecision{
			ThresholdBytes: HuntDiskOptionalTailThreshold,
			Reason: fmt.Sprintf("disk preflight: free space unknown for %s (%v) - optional tail proceeds, core hunt continues, candidate evidence uncapped",
				dir, err),
		}
	}
	return HuntDiskPreflight(free)
}

// IsHuntOptionalTailTool reports whether tool is in the
// deferrable evidence-only tail set.
func IsHuntOptionalTailTool(tool string) bool {
	for _, t := range HuntOptionalTailTools {
		if t == tool {
			return true
		}
	}
	return false
}
