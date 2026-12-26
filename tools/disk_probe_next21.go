package tools

// Quota-aware install preflight (NEXT21, 26 Dec 2026).
//
// Root cause (INSTALL-YES-NEXT20 / CONSENT-YES): CheckDisk reads
// statfs free bytes. A per-user/project disk QUOTA is invisible
// to statfs -- the VM filesystem showed 42 GB free while writes
// died with EDQUOT at a few MB of headroom, so a 90-tool /
// ~2.3 GB Yes install ground for ~25 minutes failing tool by
// tool instead of warning before the first download.
//
// Fix: before the consent question, actually PROBE writable
// space in the bundled dir. On unix the probe is fallocate(2)
// on a throwaway file: it reserves real blocks, so quota and
// filesystem-full both refuse it, without writing gigabytes of
// data. Binary search finds the largest reservable size up to
// the plan estimate; the probe file is removed immediately.
// Windows has no fallocate: the probe falls back to
// GetDiskFreeSpaceEx (already quota-aware there -- it reports
// bytes available TO THE CALLER, quota included) and says so.
//
// The verdict is a warning + a fitting subset suggestion, never
// a silent shrink: consent still covers exactly the plan the
// user saw, install order becomes smallest-first when space is
// short so the most tools land before the named disk-full
// abort, and gates are untouched.

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// WritableProbe is one quota-aware writable-space measurement.
type WritableProbe struct {
	Dir string `json:"dir"`
	// FSFree is statfs/GetDiskFreeSpaceEx free bytes (quota-blind
	// on unix, caller-aware on Windows).
	FSFree uint64 `json:"fs_free"`
	// Writable is the largest size the probe actually reserved
	// (capped at Want). -1 when the probe could not run.
	Writable int64 `json:"writable"`
	Want     int64
	// Kind: "ok" (Writable >= Want) | "quota" (EDQUOT) |
	// "disk-full" (ENOSPC) | "unknown" (probe unsupported/failed;
	// FSFree is the only signal and the reason says so).
	Kind   string
	Reason string `json:"reason"`
}

// Short reports whether writable space is proven below want.
func (p WritableProbe) Short() bool {
	return (p.Kind == "quota" || p.Kind == "disk-full") && p.Writable >= 0 && p.Writable < p.Want
}

// probeCap bounds one reservation: proving >256 MiB writable
// by actually reserving gigabytes would itself fill a small
// disk/tmpfs and starve parallel work (NEXT21 merge suite).
const probeCap = 256 << 20

// ProbeWritable measures real writable space in dir up to
// wantBytes. dir is created if needed (same contract as
// CheckDisk). The probe file never survives the call.
func ProbeWritable(dir string, wantBytes int64) WritableProbe {
	p := WritableProbe{Dir: dir, Want: wantBytes, Writable: -1, Kind: "unknown"}
	if wantBytes <= 0 {
		p.Writable, p.Kind = 0, "ok"
		p.Reason = "nothing to install"
		return p
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		p.Reason = fmt.Sprintf("cannot create %s: %v", dir, err)
		return p
	}
	if free, err := diskFreeBytes(dir); err == nil {
		p.FSFree = free
	}
	writable, kind, err := probeReserve(dir, wantBytes)
	if err != nil {
		p.Reason = fmt.Sprintf("writable-space probe unavailable in %s (%v); filesystem free %s is the only signal and may not reflect a disk quota",
			dir, err, HumanBytes(int64(p.FSFree)))
		if p.FSFree > 0 && int64(p.FSFree) < wantBytes {
			// Even the quota-blind number is below the plan:
			// proven short, named as such.
			p.Writable, p.Kind = int64(p.FSFree), "disk-full"
		}
		return p
	}
	p.Writable, p.Kind = writable, kind
	// NEXT22 live gap: probe cap (256 MiB) reserved fine on a
	// 423 MB-free tmpfs, verdict "ok-capped" not Short, then
	// CheckDisk refused every install on the 500 MB floor --
	// the exact grind preflight exists to prevent. When even
	// the quota-blind filesystem-free number is below want,
	// space is PROVEN short whatever the capped probe said.
	if p.FSFree > 0 && int64(p.FSFree) < wantBytes && kind != "quota" {
		p.Kind = "disk-full"
		if p.Writable > int64(p.FSFree) {
			p.Writable = int64(p.FSFree)
		}
		p.Reason = fmt.Sprintf("only %s free in %s, below the %s install floor/plan - installs will refuse until space is freed or SHIKARI_TOOLS_BUNDLED_DIR points at a roomier disk (probe reserved %s, capped)",
			HumanBytes(int64(p.FSFree)), dir, HumanBytes(wantBytes), HumanBytes(writable))
		return p
	}
	switch {
	case kind == "ok-capped":
		p.Reason = fmt.Sprintf("writable probe reserved %s (probe cap) in %s; plan %s not fully probed, filesystem free %s", HumanBytes(writable), dir, HumanBytes(wantBytes), HumanBytes(int64(p.FSFree)))
	case writable >= wantBytes:
		p.Kind = "ok"
		p.Reason = fmt.Sprintf("writable probe reserved %s in %s (filesystem free %s)",
			HumanBytes(writable), dir, HumanBytes(int64(p.FSFree)))
	case kind == "quota":
		p.Reason = fmt.Sprintf("disk QUOTA: only ~%s actually writable in %s although the filesystem shows %s free (quota is invisible to free-space checks)",
			HumanBytes(writable), dir, HumanBytes(int64(p.FSFree)))
	default:
		p.Reason = fmt.Sprintf("only ~%s actually writable in %s (filesystem free %s)",
			HumanBytes(writable), dir, HumanBytes(int64(p.FSFree)))
	}
	return p
}

// probeReserve binary-searches the largest reservable size in
// [0, want]. reserveFn is the platform fallocate equivalent.
func probeReserve(dir string, want int64) (int64, string, error) {
	if want > probeCap {
		if k, err := reserveOnce(dir, probeCap); err == nil {
			return probeCap, "ok-capped", nil
		} else if k == "" {
			return 0, "", err
		}
		want = probeCap // short below cap: measure exactly
	}
	lo, hi := int64(0), want // lo reservable, hi not (or want)
	kind := "disk-full"
	// Fast path: whole estimate fits.
	if k, err := reserveOnce(dir, want); err == nil {
		return want, "ok", nil
	} else if k != "" {
		kind = k
	} else {
		return 0, "", err
	}
	for hi-lo > (1 << 20) { // 1 MiB resolution is plenty for a warning
		mid := lo + (hi-lo)/2
		if k, err := reserveOnce(dir, mid); err == nil {
			lo = mid
		} else if k != "" {
			kind, hi = k, mid
		} else {
			return lo, kind, nil
		}
	}
	return lo, kind, nil
}

// reserveOnce reserves n bytes in a throwaway probe file and
// removes it. Returns (kind, err): kind "" + err means the
// probe mechanism itself is unavailable; kind quota/disk-full
// means space refused the reservation.
func reserveOnce(dir string, n int64) (string, error) {
	if n <= 0 {
		return "", nil
	}
	f, err := os.CreateTemp(dir, ".shikari-space-probe-*")
	if err != nil {
		return classifySpaceErr(err), err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if err := reserveFile(f, n); err != nil {
		if kind := classifySpaceErr(err); kind != "" {
			return kind, err
		}
		return "", err
	}
	return "", nil
}

// classifySpaceErr names quota vs disk-full from an OS error,
// "" for anything else. String match is deliberate: EDQUOT /
// ENOSPC errno values differ per-OS and the message is what
// every layer above already prints verbatim.
func classifySpaceErr(err error) string {
	if err == nil {
		return ""
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "disk quota exceeded"), strings.Contains(low, "quota exceeded"):
		return "quota"
	case strings.Contains(low, "no space left"), strings.Contains(low, "not enough space"),
		strings.Contains(low, "disk full"),
		strings.Contains(low, "refusing install: only") && strings.Contains(low, "free in the bundled dir"):
		return "disk-full"
	}
	return ""
}

// IsSpaceErr reports whether err is a quota/disk-full refusal.
func IsSpaceErr(err error) bool { return classifySpaceErr(err) != "" }

// InstallPreflight is the pre-consent verdict for one plan.
type InstallPreflight struct {
	Probe    WritableProbe `json:"probe"`
	EstBytes int64         `json:"est_bytes"`
	// Fitting is the largest smallest-first prefix of the plan
	// whose estimates fit the probed writable space (all tools
	// when space is fine/unknown).
	Fitting []string `json:"fitting,omitempty"`
	// Suggestion is the human subset line ("" when space fits).
	Suggestion string `json:"suggestion,omitempty"`
}

// PreflightInstall probes the bundled dir against the plan
// estimate and computes the fitting subset. rows are the
// installable plan rows (native+WSL).
func PreflightInstall(rows []ConsentTool, estBytes int64) InstallPreflight {
	// NEXT21 journey proof: estimate alone is not the bar --
	// CheckDisk refuses every install below MinFreeBytes free,
	// so a 30 MB plan on a 420 MB-free tmpfs passed preflight
	// then failed both installs on the floor. Probe against
	// max(estimate, floor) so the warning lands before consent.
	want := estBytes
	if want < MinFreeBytes {
		want = MinFreeBytes
	}
	probe := ProbeWritable(BundledDir(), want)
	probe.Want = want
	pf := InstallPreflight{Probe: probe, EstBytes: estBytes}
	sorted := append([]ConsentTool{}, rows...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].EstBytes != sorted[j].EstBytes {
			return sorted[i].EstBytes < sorted[j].EstBytes
		}
		return sorted[i].Name < sorted[j].Name
	})
	if !probe.Short() {
		for _, r := range sorted {
			pf.Fitting = append(pf.Fitting, r.Name)
		}
		return pf
	}
	var used int64
	for _, r := range sorted {
		if used+r.EstBytes > probe.Writable {
			continue
		}
		used += r.EstBytes
		pf.Fitting = append(pf.Fitting, r.Name)
	}
	core := coreSubsetSuggestion(rows, probe.Writable)
	switch {
	case probe.FSFree > 0 && int64(probe.FSFree) < MinFreeBytes:
		// NEXT22: floor branch only when the filesystem
		// itself is below the CheckDisk floor. Quota-short
		// with roomy fs_free (145 MB writable / 42 GB free
		// live) installs fine until quota; telling the user
		// "subset bhi install nahi hoga" was false.
		pf.Suggestion = fmt.Sprintf("install floor %s free chahiye (CheckDisk) aur writable sirf ~%s hai - pehle space free karo ya SHIKARI_TOOLS_BUNDLED_DIR roomier disk par rakho; subset bhi floor ke bina install nahi hoga, hunt degraded named-skip ke saath chalega",
			HumanBytes(MinFreeBytes), HumanBytes(probe.Writable))
	case len(pf.Fitting) == 0:
		pf.Suggestion = "not even the smallest tool fits the writable space - free disk/quota space first, or point SHIKARI_TOOLS_BUNDLED_DIR at a roomier disk; hunt continues degraded with named skips"
	case core != "":
		pf.Suggestion = fmt.Sprintf("chhota subset pehle: %s fits (~%s of ~%s writable); or the %d smallest tool(s) fit - re-run with --install-tools <names>, baaki baad me jab space ho",
			core, HumanBytes(used), HumanBytes(probe.Writable), len(pf.Fitting))
	default:
		pf.Suggestion = fmt.Sprintf("chhota subset pehle: the %d smallest tool(s) fit (~%s of ~%s writable) - re-run with --install-tools %s, baaki baad me jab space ho",
			len(pf.Fitting), HumanBytes(used), HumanBytes(probe.Writable), strings.Join(firstN(pf.Fitting, 6), ","))
	}
	return pf
}

func firstN(in []string, n int) []string {
	if len(in) > n {
		return in[:n]
	}
	return in
}

// coreSubsetSuggestion names --install-tools core when every
// missing core tool fits; "" otherwise.
func coreSubsetSuggestion(rows []ConsentTool, writable int64) string {
	core := map[string]bool{}
	for _, n := range CorePrebuiltNames() {
		core[n] = true
	}
	var est int64
	found := 0
	for _, r := range rows {
		if core[r.Name] {
			est += r.EstBytes
			found++
		}
	}
	if found > 0 && est <= writable {
		return "--install-tools core"
	}
	return ""
}

// OrderForSpace returns install order for a consented plan:
// plan order normally; smallest-estimate-first when the probe
// proved space short, so the maximum distinct tools land
// before the named disk-full abort instead of one huge tool
// eating the whole quota first. Consent scope is unchanged --
// every consented tool is still attempted or named-aborted.
func OrderForSpace(rows []ConsentTool, pf InstallPreflight) []string {
	ordered := append([]ConsentTool{}, rows...)
	if pf.Probe.Short() {
		sort.Slice(ordered, func(i, j int) bool {
			if ordered[i].EstBytes != ordered[j].EstBytes {
				return ordered[i].EstBytes < ordered[j].EstBytes
			}
			return ordered[i].Name < ordered[j].Name
		})
	}
	var names []string
	for _, r := range ordered {
		names = append(names, r.Name)
	}
	return names
}
