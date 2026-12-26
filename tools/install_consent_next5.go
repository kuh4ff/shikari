package tools

// Install-consent plan (NEXT5, 26 Dec 2026).
//
// Problem: a fresh-HOME `hunt --all-tools` used to discover 83
// tool-missing skips only in the report. Nothing at hunt start
// said "N tools missing, ~X MB, install karu?" — the user had to
// know `shikari tools install all` exists. User goal: SHIKARI
// khud sab kare, user bas target+login de, consent ek baar clear.
//
// This file is the pure plan half: which distinct catalog tools
// are missing-but-installable for a hunt, which are WSL-lane,
// which stay manual/blocked with a named reason, and an honest
// size ESTIMATE. The catalog carries no byte sizes and a HEAD
// request per tool would be network egress before consent, so
// sizes are method-based estimates, labelled as estimates at
// every print site — never presented as exact download bytes.
// Actual bytes are reported by the download progress lines.
//
// Consent itself (prompt / --yes / --no-install / non-interactive
// fail-closed) lives in the main package
// (install_consent_next5.go). No download happens in this file.

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
)

// ConsentTool is one distinct missing tool in the consent plan.
type ConsentTool struct {
	Name     string `json:"name"`
	Binary   string `json:"binary"`
	Method   string `json:"method"`
	Category string `json:"category"`
	// Lane: native (installs on this OS) | wsl (linux-only,
	// installs inside the WSL distro on Windows) | manual
	// (never auto-installed for a hunt) | blocked (cannot
	// install here, SkipReason names why).
	Lane string `json:"lane"`
	// EstBytes is the method-based size estimate (see file
	// header). 0 for manual/blocked rows.
	EstBytes int64 `json:"est_bytes,omitempty"`
	// Checksum is the short checksum policy for the install
	// route (pinned SHA-256 / upstream checksums / sumdb /
	// recorded pin), from the tool contract.
	Checksum string `json:"checksum_policy,omitempty"`
	// SkipReason is the named reason a manual/blocked tool
	// will not install in this flow. Empty for installable.
	SkipReason string `json:"skip_reason,omitempty"`
}

// ConsentPlan is the distinct-count hunt-start install plan.
// Counts are distinct tools; a tool appears in exactly one lane.
type ConsentPlan struct {
	CatalogTotal int           `json:"catalog_total"`
	Present      int           `json:"present"`
	Native       []ConsentTool `json:"native,omitempty"`
	WSL          []ConsentTool `json:"wsl,omitempty"`
	Manual       []ConsentTool `json:"manual,omitempty"`
	Blocked      []ConsentTool `json:"blocked,omitempty"`
	// EstBytes totals Native+WSL estimates.
	EstBytes int64  `json:"est_bytes"`
	Bundled  string `json:"bundled_dir"`
	GOOS     string `json:"goos"`
	// Subset names the --install-tools restriction in effect
	// ("" = whole catalog). Tools outside the subset are not
	// counted anywhere in this plan.
	Subset string `json:"subset,omitempty"`
	// PresentNames is the distinct sorted list behind the
	// Present count (NEXT8). Hunt-next7 present counts
	// varied run to run (82/55/66) with no record of WHICH
	// tools resolved or under what resolution env, so the
	// variance was undiagnosable from the bundle. The plan
	// now carries the names plus the exact resolution
	// inputs, so any future variance diffs in one look.
	PresentNames []string `json:"present_names,omitempty"`
	// ResolutionDirs is Resolve's search order at plan time
	// (bundled, SHIKARI_TOOLS_DIR, home bins, exe dir, src
	// bin, $PATH); PathEnv/ToolsDirEnv/HomeDir are the raw
	// env values that order was derived from.
	ResolutionDirs []string `json:"resolution_dirs,omitempty"`
	PathEnv        string   `json:"path_env,omitempty"`
	ToolsDirEnv    string   `json:"shikari_tools_dir_env,omitempty"`
	HomeDir        string   `json:"home_dir,omitempty"`
}

// Installable is the distinct count one consent would install.
func (p ConsentPlan) Installable() int { return len(p.Native) + len(p.WSL) }

// Missing is every distinct tool not present (all lanes).
func (p ConsentPlan) Missing() int {
	return len(p.Native) + len(p.WSL) + len(p.Manual) + len(p.Blocked)
}

// largeToolEstBytes: known-heavy apt closures (JDK/GTK stacks)
// whose method estimate would lie by an order of magnitude.
// Estimates only, from the install lanes' observed downloads.
var largeToolEstBytes = map[string]int64{
	"burpsuite":  700 << 20,
	"ghidra":     500 << 20,
	"metasploit": 600 << 20,
	"zaproxy":    350 << 20,
	"wireshark":  250 << 20,
	"tshark":     150 << 20,
	"jadx":       250 << 20,
	"apktool":    200 << 20,
	"wpscan":     200 << 20,
}

// EstimateInstallBytes is the per-tool download+disk estimate by
// install method. Deliberately coarse: it exists so the one
// consent question can say "~1.2 GB" instead of nothing, and it
// is always printed with a "~" and the word estimate.
func EstimateInstallBytes(name, method string) int64 {
	if v, ok := largeToolEstBytes[strings.ToLower(name)]; ok {
		return v
	}
	switch method {
	case "go": // pinned prebuilt asset, or go install build
		return 15 << 20
	case "github-release":
		return 20 << 20
	case "apt": // .deb closure extracted into the home layout
		return 60 << 20
	case "pip": // wheel + deps into the per-user venv
		return 25 << 20
	case "git":
		return 10 << 20
	case "npm":
		return 15 << 20
	}
	return 20 << 20
}

// HumanBytes renders an estimate for the consent prompt.
func HumanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%d MB", n>>20)
	case n > 0:
		return fmt.Sprintf("%d KB", (n+1023)>>10)
	}
	return "0 MB"
}

// consentSubset parses --install-tools: "" (all), "core" (the
// core six prebuilt tools), or a comma list of catalog names.
// Unknown names are returned so the caller can refuse loudly
// before anything downloads — a typo must never silently shrink
// the plan.
func consentSubset(cat *Catalog, spec string) (map[string]bool, []string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	var names []string
	if strings.EqualFold(spec, "core") {
		names = CorePrebuiltNames()
	} else {
		for _, n := range strings.Split(spec, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
	}
	set := map[string]bool{}
	var unknown []string
	for _, n := range names {
		if t := cat.Lookup(n); t != nil {
			set[t.Name] = true
		} else {
			unknown = append(unknown, n)
		}
	}
	return set, unknown
}

// PlanInstallConsent builds the hunt-start plan. contracts may
// be nil (loaded here); tests inject a fake contract set.
// subsetSpec is the --install-tools value ("" = whole catalog).
// A tool already resolving counts Present and is never offered
// for reinstall. Manual classification matches the hunt
// preflight exactly (contract !FeedsHunt / trigger manual /
// never-auto, plus ManualNeverAutoTools), so the consent count
// and the preflight missing count can never disagree.
func PlanInstallConsent(cat *Catalog, contracts []ToolContract, subsetSpec string) (ConsentPlan, []string, error) {
	if cat == nil {
		var err error
		cat, err = DefaultCatalog()
		if err != nil {
			return ConsentPlan{}, nil, err
		}
	}
	if contracts == nil {
		contracts, _ = Contracts()
	}
	byName := map[string]ToolContract{}
	for _, c := range contracts {
		byName[strings.ToLower(c.Name)] = c
	}
	subset, unknown := consentSubset(cat, subsetSpec)
	plan := ConsentPlan{Bundled: BundledDir(), GOOS: runtime.GOOS, Subset: strings.TrimSpace(subsetSpec),
		ResolutionDirs: ResolutionOrder(), PathEnv: os.Getenv("PATH"),
		ToolsDirEnv: os.Getenv("SHIKARI_TOOLS_DIR")}
	if home, err := os.UserHomeDir(); err == nil {
		plan.HomeDir = home
	}
	_, wslOK := WSLAvailable()
	var wslBins []string
	wslPending := map[string]ConsentTool{}
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if subset != nil && !subset[t.Name] {
			continue
		}
		plan.CatalogTotal++
		c, has := byName[strings.ToLower(t.Name)]
		row := ConsentTool{Name: t.Name, Binary: t.Binary, Method: t.Method, Category: t.Category}
		if has {
			row.Checksum = c.Checksum
		}
		// Present first: a working binary is never a skip,
		// manual or not.
		if t.SupportsCurrentOS() {
			if _, _, ok := Resolve(t.Binary); ok {
				plan.Present++
				plan.PresentNames = append(plan.PresentNames, t.Name)
				continue
			}
		}
		// Explicit --install-tools naming overrides the manual
		// classification: the user asked for THIS tool by name.
		// Installing is not running — hunt gates/manual rules
		// still decide execution exactly as before.
		explicit := subset != nil && subset[t.Name]
		if why, manual := ManualNeverAutoTools[t.Name]; manual && !explicit {
			row.Lane, row.SkipReason = "manual", "manual never-auto: "+why
			plan.Manual = append(plan.Manual, row)
			continue
		}
		if has && !explicit && (!c.FeedsHunt || c.Trigger == "never-auto" || c.Trigger == "manual") {
			why := c.ManualJust
			if why == "" {
				why = "does not feed a hunt (contract trigger " + c.Trigger + ")"
			}
			row.Lane, row.SkipReason = "manual", "manual/catalog-only: "+why
			plan.Manual = append(plan.Manual, row)
			continue
		}
		if !t.SupportsCurrentOS() {
			if runtime.GOOS == "windows" && wslOK {
				row.Lane = "wsl"
				row.EstBytes = EstimateInstallBytes(t.Name, t.Method)
				wslBins = append(wslBins, t.Binary)
				wslPending[t.Binary] = row
				continue
			}
			row.Lane = "blocked"
			if runtime.GOOS == "windows" {
				row.SkipReason = "linux-only and WSL unavailable: " + WSLWarning()
			} else {
				row.SkipReason = t.PlatformReason(runtime.GOOS)
			}
			plan.Blocked = append(plan.Blocked, row)
			continue
		}
		row.Lane = "native"
		row.EstBytes = EstimateInstallBytes(t.Name, t.Method)
		plan.Native = append(plan.Native, row)
	}
	if len(wslBins) > 0 {
		distro, _ := WSLAvailable()
		present := WSLPresentBatch(distro, wslBins)
		for _, b := range wslBins {
			row := wslPending[b]
			if present[b] {
				plan.Present++
				plan.PresentNames = append(plan.PresentNames, row.Name)
				continue
			}
			plan.WSL = append(plan.WSL, row)
		}
	}
	sortTools := func(rows []ConsentTool) {
		sort.Slice(rows, func(i, j int) bool { return rows[i].Name < rows[j].Name })
	}
	sortTools(plan.Native)
	sortTools(plan.WSL)
	sortTools(plan.Manual)
	sortTools(plan.Blocked)
	sort.Strings(plan.PresentNames)
	for _, r := range plan.Native {
		plan.EstBytes += r.EstBytes
	}
	for _, r := range plan.WSL {
		plan.EstBytes += r.EstBytes
	}
	return plan, unknown, nil
}
