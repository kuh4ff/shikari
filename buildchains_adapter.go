package main

// NEXT143 Seam C: BuildChains caller. Validate-confirmed
// core.Candidate -> planner.Finding adapter, fail-closed:
// EvidenceRefs ghade nahi jate (sirf asal Control/Rung ref),
// ObjectID/SessionID khaali hi rahte hain ("own-test-account"
// jaisi sab-par-ek label kabhi nahi — spray-chain banega),
// link sirf same host+endpoint. Producer sach (verify kiya):
// core.Candidate Signals/Control/Rung sirf share_link aur
// chain shapeCandidate142 bharte hain; baki producer khaali
// chhodte hain aur detect.Candidate ka Evidence core.Candidate
// tak pahuncha hi nahi (field hi nahi) — isliye zyadaatar
// confirmed finding "unchained: evidence-refs-missing" named
// rukegi. Ye imaandaar band hai, jhootha chain nahi;
// EvidenceRefs asal producer se bharna agli named wave hai.
// Impact hamesha sawaal, severity/priority/impact-claim 0.
// DAG chains.json se ye hisaab alag hai, headline kabhi ghuli nahi.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/detect"
	"shikari/core/planner"
)

type combinedImpactChain struct {
	Steps          []string `json:"steps"`
	Links          []string `json:"links"`
	ImpactQuestion string   `json:"impact_question"`
}

type combinedImpactReport struct {
	Generated      string                `json:"generated"`
	TotalConfirmed int                   `json:"total_confirmed"`
	ChainedSteps   int                   `json:"chained_steps"`
	Unchained      int                   `json:"unchained"`
	Singleton      int                   `json:"singleton"`
	Excluded       int                   `json:"excluded_labelled"`
	Chains         []combinedImpactChain `json:"chains"`
	Notes          []string              `json:"notes"`
	Note           string                `json:"note"`
}

// buildCombinedImpact adapter + BuildChains chalata hai.
// Denominator assertion: kul confirmed = chained step +
// unchained + singleton + excluded.
func buildCombinedImpact(findings []core.Candidate, oastConfigured bool) combinedImpactReport {
	rep := combinedImpactReport{Generated: time.Now().UTC().Format(time.RFC3339),
		Chains: []combinedImpactChain{}, Notes: []string{}}
	cfg := detect.ConfirmConfig{BOLAAvailable: true, OASTConfigured: oastConfigured}
	seen := map[string]bool{}
	var eligible []planner.Finding
	for i, c := range findings {
		key := c.ID
		if key == "" {
			key = fmt.Sprintf("#%d", i)
		}
		if seen[key] {
			continue // distinct gin-ti, dohra row ek
		}
		seen[key] = true
		rep.TotalConfirmed++
		if core.IsLabelledCandidate(c) {
			rep.Excluded++
			rep.Notes = append(rep.Notes, fmt.Sprintf("excluded: labelled candidate %s chain step nahi", c.ID))
			continue
		}
		// Ajnabi signal naam adapter par hi rukega, Confirm
		// tak ghusega nahi.
		unknown := ""
		distinct := map[string]bool{}
		var signals []detect.Signal
		for _, name := range c.Signals {
			name = strings.TrimSpace(name)
			if name == "" || distinct[name] {
				continue
			}
			distinct[name] = true
			if !detect.KnownSignal(detect.Signal(name)) {
				unknown = name
				break
			}
			signals = append(signals, detect.Signal(name))
		}
		if unknown != "" {
			rep.Unchained++
			rep.Notes = append(rep.Notes, fmt.Sprintf("unchained: unknown-signal %s (%s) — Confirm tak nahi gaya", c.ID, unknown))
			continue
		}
		if len(signals) < 2 || strings.TrimSpace(c.Control) == "" || strings.TrimSpace(c.Rung) == "" {
			rep.Unchained++
			rep.Notes = append(rep.Notes, fmt.Sprintf("unchained: evidence-refs-missing %s (distinct signal %d, control %v, rung %v) — ref ghada nahi", c.ID, len(signals), c.Control != "", c.Rung != ""))
			continue
		}
		endpoint := hostPathEndpoint143(c.URL)
		if endpoint == "" {
			rep.Unchained++
			rep.Notes = append(rep.Notes, fmt.Sprintf("unchained: endpoint host bind nahi hua %s", c.ID))
			continue
		}
		f := planner.Finding{
			ID: c.ID, Endpoint: endpoint, Signals: signals,
			// Sirf asal ref: candidate ke apne Control/Rung.
			// Proof string ref nahi banti. ObjectID/SessionID
			// khaali — spray-chain 0.
			EvidenceRefs: []string{"control:" + c.Control, "rung:" + c.Rung},
		}
		if detect.Confirm(cfg, f.Signals, f.EvidenceRefs).Verdict != "confirmed" {
			rep.Unchained++
			rep.Notes = append(rep.Notes, fmt.Sprintf("unchained: two-signal recheck fail %s", c.ID))
			continue
		}
		eligible = append(eligible, f)
	}
	chains, notes := planner.BuildChains(cfg, eligible)
	oversized := 0
	for _, n := range notes {
		rep.Notes = append(rep.Notes, "unchained: "+n)
		if fields := strings.Fields(n); len(fields) > 0 {
			if k, err := strconv.Atoi(fields[0]); err == nil {
				oversized += k
			}
		}
	}
	for _, ch := range chains {
		ids := make([]string, len(ch.Steps))
		for i, st := range ch.Steps {
			ids[i] = st.ID
		}
		rep.ChainedSteps += len(ids)
		rep.Chains = append(rep.Chains, combinedImpactChain{Steps: ids, Links: ch.Links, ImpactQuestion: ch.ImpactQuestion})
	}
	rep.Unchained += oversized
	rep.Singleton = len(eligible) - rep.ChainedSteps - oversized
	if rep.Singleton < 0 {
		rep.Singleton = 0
	}
	sort.Strings(rep.Notes)
	rep.Note = fmt.Sprintf("denominator: kul confirmed %d = chained step %d + unchained %d + singleton %d + excluded %d; impact sawaal hi hai, severity 0; DAG chains.json se alag hisaab",
		rep.TotalConfirmed, rep.ChainedSteps, rep.Unchained, rep.Singleton, rep.Excluded)
	if rep.TotalConfirmed != rep.ChainedSteps+rep.Unchained+rep.Singleton+rep.Excluded {
		rep.Note += " — DENOMINATOR NAHI JUDA, gin-ti jaanch baki"
	}
	return rep
}

func hostPathEndpoint143(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	path := u.Path
	if path == "" {
		path = "/"
	}
	return strings.ToLower(u.Host) + path // query strip, host bind lazmi
}

// writeCombinedImpact validate phase caller hai: chain loop ke
// baad combined-impact.json likhta hai, report bundle wahi
// section padhta hai. Fail par named line, khaali-clean nahi.
func writeCombinedImpact(runDir string, findings []core.Candidate, oastConfigured bool) {
	rep := buildCombinedImpact(findings, oastConfigured)
	data, err := json.MarshalIndent(rep, "", "  ")
	if err == nil {
		err = os.WriteFile(filepath.Join(runDir, "combined-impact.json"), append(data, '\n'), 0o600)
	}
	if err != nil {
		fmt.Println("combined-impact: jaanch nahi hui (combined-impact.json likhna fail:", core.Redact(err.Error())+")")
		return
	}
	fmt.Printf("combined impact questions: %d chain sawaal, %s -> combined-impact.json\n", len(rep.Chains), rep.Note)
	for _, n := range rep.Notes {
		fmt.Println("combined-impact note:", n)
	}
}

// combinedImpactSectionMD report bundle section hai. File
// absent = jaanch nahi hui named, khaali-clean kabhi nahi.
func combinedImpactSectionMD(rep *combinedImpactReport) string {
	var b strings.Builder
	b.WriteString("## Combined impact questions\n\n")
	if rep == nil {
		b.WriteString("- combined-impact: jaanch nahi hui (combined-impact.json absent — validate nahi chala ya purana run; khaali-clean daava nahi)\n\n")
		return b.String()
	}
	fmt.Fprintf(&b, "- %s\n", redactBundleText(rep.Note))
	for _, ch := range rep.Chains {
		fmt.Fprintf(&b, "- chain steps %s | links %s | %s\n",
			strings.Join(ch.Steps, " + "), strings.Join(ch.Links, "; "), redactBundleText(ch.ImpactQuestion))
	}
	for _, n := range rep.Notes {
		fmt.Fprintf(&b, "- note: %s\n", redactBundleText(n))
	}
	b.WriteString("\n")
	return b.String()
}

// starvedSectionMD report bundle me contract-starved naam-
// soochi hai (chains.json se). Absent = jaanch nahi hui named.
func starvedSectionMD(names []string, unknown string, distinct int, present bool) string {
	var b strings.Builder
	b.WriteString("## Contract-starved hunters\n\n")
	if !present {
		b.WriteString("- starved_unknown: chains.json absent — jaanch nahi hui, khaali-clean daava nahi\n\n")
		return b.String()
	}
	b.WriteString("- contract-starved: surface tha, hunter tak hop nahi pahuncha — router/parser jaanch baki. Finding/candidate nahi, severity 0. starved:no-surface se alag gin-ti.\n")
	fmt.Fprintf(&b, "- distinct_starved_hunters: %d (host|hunter dedup)\n", distinct)
	if unknown != "" {
		fmt.Fprintf(&b, "- %s\n", redactBundleText(unknown))
	}
	for _, n := range names {
		fmt.Fprintf(&b, "- starved: %s\n", redactBundleText(n))
	}
	b.WriteString("\n")
	return b.String()
}
