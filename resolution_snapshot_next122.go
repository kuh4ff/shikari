package main

// Full-catalog hunt-time resolution snapshot (NEXT122 step 1).
//
// Audit gap: install-consent plan --install-tools subset ka tha
// (catalog_total 2-12), isliye baaki toolon ka hunt-time snapshot
// hi nahi tha aur 55-67 registry row/hunt report-time PATH
// resolve se banti thi -- final report dusri machine/PATH par
// bane to blocked/skipped flip ho sakta tha. Journal sach
// hunt-time snapshot se bane, inference se nahi.
//
// Now hunt start par (install consent ke BAAD, taaki installed
// tool present padhe) poore catalog ka resolution verdict
// resolution-snapshot.json me likhta hai, subset se alag.
// loadResolutionSnapshot ise pehle padhta hai; install-consent
// record ke Installed/Failed uspar merge hote hain. Purane run
// (snapshot absent) install-consent plan par fallback karte
// hain aur row reason me report-time inference named rehta hai.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/tools"
)

const resolutionSnapshotFile = "resolution-snapshot.json"

// resolutionSnapshotRecord is resolution-snapshot.json in the
// run dir; the bundle ships it as journal/resolution-snapshot.json.
type resolutionSnapshotRecord struct {
	Generated       string              `json:"generated"`
	GOOS            string              `json:"goos"`
	CatalogTotal    int                 `json:"catalog_total"`
	PresentNames    []string            `json:"present_names"`
	Missing         []tools.ConsentTool `json:"missing"`
	PlatformBlocked []tools.ConsentTool `json:"platform_blocked"`
	ResolutionDirs  []string            `json:"resolution_dirs,omitempty"`
	Source          string              `json:"source"`
	Note            string              `json:"note"`
}

// writeResolutionSnapshot records the full-catalog hunt-time
// resolution verdict. Best-effort: failure is named on stdout,
// hunt continues, and registry rows keep the named report-time
// fallback instead of a silent env read.
func writeResolutionSnapshot(runDir string) {
	if runDir == "" {
		runDir = "."
	}
	plan, unknown, err := tools.PlanInstallConsent(nil, nil, "")
	if err != nil || len(unknown) > 0 {
		fmt.Printf("resolution-snapshot: full-catalog plan unavailable (%v) - registry no-evidence rows report-time resolution par named-fallback rahengi\n", err)
		return
	}
	missing := append(append(append([]tools.ConsentTool{},
		plan.Native...), plan.WSL...), plan.Manual...)
	sort.Slice(missing, func(i, k int) bool { return missing[i].Name < missing[k].Name })
	rec := resolutionSnapshotRecord{
		Generated:       time.Now().UTC().Format(time.RFC3339),
		GOOS:            plan.GOOS,
		CatalogTotal:    plan.CatalogTotal,
		PresentNames:    plan.PresentNames,
		Missing:         missing,
		PlatformBlocked: plan.Blocked,
		ResolutionDirs:  plan.ResolutionDirs,
		Source:          "hunt-time full-catalog resolution snapshot (NEXT122), install subset se alag",
		Note:            "har catalog tool ka hunt-time verdict: present = binary hunt env me resolve hua, missing = nahi hua (lane native/wsl/manual), platform_blocked = is OS par nahi chal sakta. Report regeneration isi snapshot se classify karta hai, report-time PATH/HOME/SHIKARI_TOOLS_DIR se nahi.",
	}
	if rec.PresentNames == nil {
		rec.PresentNames = []string{}
	}
	if rec.Missing == nil {
		rec.Missing = []tools.ConsentTool{}
	}
	if rec.PlatformBlocked == nil {
		rec.PlatformBlocked = []tools.ConsentTool{}
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		fmt.Printf("resolution-snapshot: marshal failed (%s)\n", core.Redact(err.Error()))
		return
	}
	if err := os.WriteFile(filepath.Join(runDir, resolutionSnapshotFile), append(data, '\n'), 0o644); err != nil {
		fmt.Printf("resolution-snapshot: WARNING %s not written (%s) - registry rows report-time resolution par named-fallback rahengi\n",
			resolutionSnapshotFile, core.Redact(err.Error()))
		return
	}
	fmt.Printf("resolution-snapshot: catalog %d distinct tool(s) hunt-time verdict likha (present %d, missing %d, platform-blocked %d) - report isi snapshot se classify karega, report-time PATH se nahi\n",
		rec.CatalogTotal, len(rec.PresentNames), len(rec.Missing), len(rec.PlatformBlocked))
}

// loadFullResolutionSnapshot reads resolution-snapshot.json
// (run dir, then bundle journal/ dir). Nil when absent/empty.
func loadFullResolutionSnapshot(runDir string) *resolutionSnapshot {
	for _, rel := range []string{resolutionSnapshotFile, filepath.Join("journal", resolutionSnapshotFile)} {
		var rec resolutionSnapshotRecord
		if !readJSONFile(filepath.Join(runDir, rel), &rec) {
			continue
		}
		snap := &resolutionSnapshot{
			Present:         map[string]bool{},
			Missing:         map[string]bool{},
			PlatformBlocked: map[string]string{},
			Source:          rel,
			Generated:       rec.Generated,
			GOOS:            rec.GOOS,
			CatalogTotal:    rec.CatalogTotal,
		}
		for _, name := range rec.PresentNames {
			snap.Present[strings.ToLower(name)] = true
		}
		for _, row := range rec.Missing {
			snap.Missing[strings.ToLower(row.Name)] = true
		}
		for _, row := range rec.PlatformBlocked {
			why := row.SkipReason
			if why == "" {
				why = "platform-blocked at hunt time"
			}
			snap.PlatformBlocked[strings.ToLower(row.Name)] = why
		}
		if len(snap.Present)+len(snap.Missing)+len(snap.PlatformBlocked) == 0 {
			return nil
		}
		return snap
	}
	return nil
}
