package main

// Install-consent persist (NEXT21, 26 Dec 2026).
//
// Gap (INSTALL-YES-NEXT20 named): consent was per-run, so a
// user who pressed Yes and still had tools missing (quota
// abort, partial install) got the same card/prompt on every
// hunt. Saved one-time consents already exist for graphql/
// race gates (config/consents.json, per-target); install
// consent now persists the same way, with tighter scope:
//
//   - Saved ONLY on an explicit interactive Yes (CLI [y/N]
//     prompt-yes, or the TUI card Yes). A typed --yes flag
//     does NOT persist: scripted consent stays scripted.
//   - Covers exactly the tool NAMES consented to. A tool not
//     in the saved list (new catalog entry, never consented)
//     is asked about again; partial coverage installs the
//     covered subset and named-skips/asks the remainder.
//   - --no-install and SHIKARI_INSTALL_CONSENT=off always
//     override the saved consent for that run.
//   - Revoke: hunt --forget-install-consent, or delete
//     config/install-consent-saved.json. The apply line names
//     the file every time it is used.
//   - Install consent only, forever: it grants no approve
//     gate, no payloads, no auto-approve, and manual/never-
//     auto tools are never in the plan it can cover.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
)

const savedInstallConsentFile = "install-consent-saved.json"

type savedInstallConsent struct {
	Version  int      `json:"version"`
	SavedAt  string   `json:"saved_at"`
	Decision string   `json:"decision"` // prompt-yes | card-yes
	Tools    []string `json:"tools"`    // distinct consented catalog names
	EstBytes int64    `json:"est_bytes"`
	Note     string   `json:"note"`
}

// savedInstallConsentDirs: where to look, in order -- the
// run dir's ancestors (session -> home, same search as saved
// gate consents), then $SHIKARI_HOME.
func savedInstallConsentDirs(runDir string) []string {
	dirs := consentSearchDirs(runDir)
	if h := os.Getenv("SHIKARI_HOME"); h != "" {
		dirs = append(dirs, h)
	}
	return dirs
}

// loadSavedInstallConsent returns the saved consent + its path,
// or nil. A corrupt file is named on stderr and ignored
// (fail-closed: no consent is assumed from a broken record).
func loadSavedInstallConsent(runDir string) (*savedInstallConsent, string) {
	seen := map[string]bool{}
	for _, dir := range savedInstallConsentDirs(runDir) {
		p := filepath.Join(dir, "config", savedInstallConsentFile)
		if seen[p] {
			continue
		}
		seen[p] = true
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var rec savedInstallConsent
		if err := json.Unmarshal(data, &rec); err != nil || rec.Version != 1 || len(rec.Tools) == 0 {
			fmt.Fprintf(os.Stderr, "install-consent: WARNING saved consent %s unreadable/invalid - ignored, consent will be asked again\n", p)
			return nil, p
		}
		return &rec, p
	}
	return nil, ""
}

// saveInstallConsent persists an explicit Yes, unioned with
// any previously consented names. Best-effort with a named
// warning: a quota-full save must never silently pretend the
// consent persisted (NEXT20 record-write lesson).
func saveInstallConsent(runDir, decision string, names []string, estBytes int64) string {
	toolsSet := map[string]bool{}
	if prev, _ := loadSavedInstallConsent(runDir); prev != nil {
		for _, n := range prev.Tools {
			toolsSet[n] = true
		}
	}
	for _, n := range names {
		toolsSet[n] = true
	}
	var toolsList []string
	for n := range toolsSet {
		toolsList = append(toolsList, n)
	}
	sort.Strings(toolsList)
	rec := savedInstallConsent{
		Version: 1, SavedAt: time.Now().UTC().Format(time.RFC3339),
		Decision: decision, Tools: toolsList, EstBytes: estBytes,
		Note: "install consent only for these tool names; grants no approve gate/payloads/auto-approve. Revoke: hunt --forget-install-consent or delete this file. --no-install / SHIKARI_INSTALL_CONSENT=off override per run.",
	}
	// Save beside the scope config when one is findable (the
	// home the user recognises), else SHIKARI_HOME, else runDir.
	target := ""
	for _, dir := range savedInstallConsentDirs(runDir) {
		if _, err := os.Stat(filepath.Join(dir, "config", "scope.yaml")); err == nil {
			target = filepath.Join(dir, "config", savedInstallConsentFile)
			break
		}
	}
	if target == "" {
		if h := os.Getenv("SHIKARI_HOME"); h != "" {
			target = filepath.Join(h, "config", savedInstallConsentFile)
		} else {
			target = filepath.Join(runDir, "config", savedInstallConsentFile)
		}
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err == nil {
		err = os.MkdirAll(filepath.Dir(target), 0o755)
	}
	if err == nil {
		err = os.WriteFile(target, append(data, '\n'), 0o644)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "install-consent: WARNING saved consent not written (%s) - Yes applies to this run only, next hunt will ask again\n", core.Redact(err.Error()))
		return ""
	}
	return target
}

// forgetSavedInstallConsent deletes every saved copy found.
func forgetSavedInstallConsent(runDir string) []string {
	var removed []string
	seen := map[string]bool{}
	for _, dir := range savedInstallConsentDirs(runDir) {
		p := filepath.Join(dir, "config", savedInstallConsentFile)
		if seen[p] {
			continue
		}
		seen[p] = true
		if err := os.Remove(p); err == nil {
			removed = append(removed, p)
		}
	}
	return removed
}

// savedCoverage splits plan names into saved-covered and
// remainder (both sorted, distinct by construction).
func savedCoverage(saved *savedInstallConsent, names []string) (covered, remainder []string) {
	if saved == nil {
		return nil, append([]string{}, names...)
	}
	set := map[string]bool{}
	for _, n := range saved.Tools {
		set[strings.ToLower(n)] = true
	}
	for _, n := range names {
		if set[strings.ToLower(n)] {
			covered = append(covered, n)
		} else {
			remainder = append(remainder, n)
		}
	}
	return covered, remainder
}
