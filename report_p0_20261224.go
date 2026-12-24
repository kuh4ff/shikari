package main

// Report P0 fix (24 Dec 2026, user vercel run
// 20261224-042748): report hi nahi bani.
//
// Root causes, teeno code me sabit:
//  1. Multiflow/Auto-approve/AI/Manual/Payable sections sirf
//     bundle ke report.md (professionalReportMD) me the.
//     Session ka reports/report.md + report.html (cmdReport
//     ka hand-rolled writer) unhe kabhi likhta hi nahi tha —
//     bundle fail ho to paanchon sections har jagah gayab,
//     aur bundle ban bhi jaye to session report adhoora.
//  2. Bundle failure ka error kahin persist nahi hota tha:
//     pipeline stdout TUI live screen me dab gaya, session
//     me na bundle, na wajah. TUI freshness sirf
//     findings.json + reports/report.md dekhti thi, isliye
//     finished screen "report bundle: ready" bolti rahi
//     jabki Downloads bundle bana hi nahi tha.
//  3. cmdValidate writeRunManifest se hunt ka finished=true
//     stamp finished=false se overwrite kar deta tha, aur
//     report ke baad koi dobara stamp nahi karta tha —
//     manifest hamesha finished:false, command:validate.
//
// Fix: sections har report path par (session md/html +
// bundle, ek hi renderer), bundle success/failure dono
// session me persist (reports/bundle.json proof /
// reports/bundle-error.txt wajah), TUI freshness bundle
// proof maangti hai, manifest finished stamp preserve +
// report-end par final stamp bundle_dir/bundle_error ke
// saath.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// payableSectionMD is the Payable section every report
// carries: confirmed != payable, 0 claimed, no amount
// invented. Same words as the bundle counts block, with
// its own heading so the section is findable everywhere.
func payableSectionMD(m *bundleModel) string {
	var b strings.Builder
	b.WriteString("## Payable\n\n")
	fmt.Fprintf(&b, "- Payable: 0 claimed in this report. Candidate (%d unconfirmed distinct, %d needs-review) != confirmed (%d distinct pattern(s), %d confirmed row(s)) != payable (0): a confirmed pattern is a validated bug, bounty exists only when the program triages/resolves it and states an amount; no amount is claimed here.\n\n",
		len(m.Candidates), len(m.NeedsReview), len(m.Patterns), len(m.Findings))
	return b.String()
}

// sessionReportSectionsMD renders the five sections for the
// session reports/report.md: Multiflow, Auto-approve, AI
// pipeline, Manual tasks, Payable — from the same bundle
// model + renderer the Downloads bundle uses, so the two
// reports can never disagree. Model load failure is named
// in the text and sections still render from run-dir data
// (not-recorded wajah ke saath), never silent absence.
func sessionReportSectionsMD(runDir, target string) string {
	enabled, _ := aiConfigState()
	model := strings.TrimSpace(os.Getenv("SHIKARI_AI_MODEL"))
	if model == "" && enabled {
		model = strings.TrimSpace(os.Getenv("SHIKARI_AI_PROVIDER"))
	}
	m, err := loadBundleModel(bundleOptions{
		RunDir: runDir, Target: target, Phase: "report",
		AIEnabled: enabled, AIModel: model,
	})
	note := ""
	if err != nil || m == nil {
		m = &bundleModel{Target: target, AIEnabled: enabled, AIModel: model, RunDir: runDir, Health: loadTargetHealth(runDir), Keys: loadKeysSummary(runDir), Subdomains: loadSubdomainSummary(runDir)}
		loadReportSections(m, runDir)
		// Auto-approve as recorded, same rule as the bundle.
		var mf struct {
			AutoApprove       bool     `json:"auto_approve"`
			AutoApprovedCount int      `json:"auto_approved_count"`
			AutoApprovedGates []string `json:"auto_approved_gates"`
		}
		if readJSONFile(filepath.Join(runDir, "run-manifest.json"), &mf) && mf.AutoApprove {
			m.AutoApprove = true
			m.AutoApprovedCount = mf.AutoApprovedCount
			m.AutoApprovedGates = mf.AutoApprovedGates
		}
		note = fmt.Sprintf("- Report sections note: bundle model load failed (%v); sections below are rendered from run-dir records directly and counts may be partial — the bundle generation error, if any, is in reports/bundle-error.txt.\n\n", err)
	}
	return sessionReportSectionsMDFromModel(m, note)
}

// sessionReportSectionsMDFromModel renders the five sections
// from an already-loaded snapshot model -- cmdReport loads
// the model ONCE and coverage, session sections and bundle
// all render from it (ek snapshot, counts kabhi alag nahi).
func sessionReportSectionsMDFromModel(m *bundleModel, note string) string {
	health := ""
	if banner := m.Health.banner(); banner != "" {
		health = "## TARGET UNREACHABLE -- HEALTH VERDICT\n\n" + banner + "\n\n- " + m.Health.headline() + "\n\n"
	} else {
		health = "- " + m.Health.headline() + "\n\n"
	}
	if warn := m.Subdomains.warnLine(); warn != "" {
		health += "- " + warn + "\n\n"
	}
	return note + health + reportSectionsMD(m) + payableSectionMD(m) + m.Keys.sectionMD()
}

// assertReportSections is the bundle-assert twin for the
// session report: a report.md/html without the five
// sections fails loudly instead of landing adhoora.
func assertReportSections(name, text string) error {
	for _, section := range []string{"Multiflow", "Auto-approve", "AI pipeline", "Manual tasks", "Payable: 0 claimed", "API keys", "Luna/AI:", "target health"} {
		if !strings.Contains(text, section) {
			return fmt.Errorf("report assertion: %s missing section %q", name, section)
		}
	}
	return nil
}

// bundleProofPath / bundleErrorPath: the session-side record
// of the Downloads bundle outcome. Proof exists only after
// a bundle actually landed (dir verified on disk); error
// carries the named failure. TUI freshness reads these.
func bundleProofPath(runDir string) string {
	return filepath.Join(runDir, "reports", "bundle.json")
}

func bundleErrorPath(runDir string) string {
	return filepath.Join(runDir, "reports", "bundle-error.txt")
}

func writeBundleProof(runDir, dir, phase string) {
	_, final := normaliseBundlePhase(phase)
	_ = os.MkdirAll(filepath.Join(runDir, "reports"), 0o755)
	_ = writeJSON(bundleProofPath(runDir), map[string]any{
		"bundle_dir":   dir,
		"phase":        phase,
		"final":        final,
		"generated_at": time.Now().UTC().Format(time.RFC3339),
	})
	_ = os.Remove(bundleErrorPath(runDir))
}

func writeBundleError(runDir, phase string, err error) {
	_ = os.MkdirAll(filepath.Join(runDir, "reports"), 0o755)
	body := fmt.Sprintf("report bundle FAILED (phase %s) at %s\nerror: %s\nretry: shikari report (in this run dir) or TUI R / [Report]\n",
		phase, time.Now().UTC().Format(time.RFC3339), err.Error())
	_ = os.WriteFile(bundleErrorPath(runDir), []byte(body), 0o644)
	// A stale proof must not claim a bundle for a run whose
	// latest bundle attempt failed: proof is removed so
	// freshness checks retry instead of saying ready.
	_ = os.Remove(bundleProofPath(runDir))
}

// stampManifestReportEnd merges the report outcome into
// run-manifest.json: finished=true (the run ended; bundle
// outcome is its own field, never hidden inside finished),
// bundle_dir on success, bundle_error on failure.
func stampManifestReportEnd(runDir, bundleDir string, bundleErr error) {
	path := filepath.Join(runDir, "run-manifest.json")
	mf := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &mf)
	}
	mf["finished"] = true
	if s, _ := mf["finished_at"].(string); s == "" {
		mf["finished_at"] = time.Now().UTC().Format(time.RFC3339)
	}
	if bundleErr != nil {
		mf["bundle_error"] = bundleErr.Error()
		delete(mf, "bundle_dir")
	} else if bundleDir != "" {
		mf["bundle_dir"] = bundleDir
		delete(mf, "bundle_error")
	}
	_ = writeJSON(path, mf)
}
