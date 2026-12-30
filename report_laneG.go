package main

// Lane G professional report (19 Dec 2026, NO-SKIP/NO-EMPTY
// order): report.md in every bundle -- markdown everywhere, full
// data not numbers. Every registry row (tools + hunters), every
// scorecard row and every journal tool invocation renders with
// state, exact reason, raw-evidence link and next action.
// Cannot-run rows carry a named state (session / api-key / Luna /
// hardware / catalog-only / ...) plus exactly one user action.
// The authenticated coverage hole is a big banner at the top,
// not a clause buried in the coverage line. Distinct counts are
// stated with their dedup; candidate != confirmed throughout.
//
// A row with no recorded reason renders the named bug marker
// "reason missing (bug: bina-wajah)" instead of a blank, so the
// acceptance accounting can count it -- blank would hide it.

import (
	"fmt"
	"sort"
	"strings"

	"shikari/core"
)

// authHoleBanner extracts the Lane D coverage-hole banner from
// the coverage line, "" when no hole is recorded.
func authHoleBanner(m *bundleModel) string {
	// NEXT21: the 1-live-session degraded swap hole banners
	// too -- before, only the 0-session hole reached the top
	// of the report and a dead test-b read as authenticated.
	i := strings.Index(m.Coverage, "Authenticated surface NOT tested")
	if j := strings.Index(m.Coverage, "Authenticated IDOR swap NOT tested"); j >= 0 && (i < 0 || j < i) {
		i = j
	}
	if i < 0 {
		return ""
	}
	rest := m.Coverage[i:]
	// Banner ends at the next " | " coverage segment.
	if j := strings.Index(rest, " | "); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

// rowReason renders a reason or the named missing-reason marker.
func rowReason(reason string) string {
	if strings.TrimSpace(reason) == "" {
		return "reason missing (bug: bina-wajah -- no reason recorded for this row)"
	}
	return redactBundleText(reason)
}

// nextActionFor is the one next action for a row: named
// cannot-run state + one user action for non-ran rows, the
// honest follow-up for ran rows.
func nextActionFor(status, reason string) (state, action string) {
	switch status {
	case "ran", "done", "ok":
		return "ran", "None owed. Ran-clean means nothing fired on the tested surface, not proof of absence everywhere."
	case "degraded-empty", "degraded":
		// NEXT14: degraded wajah named hai to action bhi wahi --
		// BC02 login-not-completed par generic re-run action
		// asal blocker (own test-account credentials) chhupata
		// tha; BC41 vhost inconclusive par bhi.
		low := strings.ToLower(reason)
		switch {
		case strings.Contains(low, "test-account credentials") || strings.Contains(low, "login not completed"):
			return "degraded-empty", "Own test-account credentials do (auth capture / test-a session) aur sirf ye row dobara chalao: bina completed login ke fixation/logout verdict inconclusive hai, clean nahi."
		case strings.Contains(low, "virtual-hosts") || strings.Contains(low, "host-driven"):
			return "degraded-empty", "Kuch install/approve karne se ye verdict nahi badlega: probed endpoints par Host-driven diff nahi mila, identically-routed vhosts ke liye ye inconclusive hai clean nahi; nayi vhost surface mile to dobara chalao."
		}
		return "degraded-empty", "Re-run this row alone and read its raw output: empty output is not proof of a clean scan (missing input, WAF silence and channel bugs look identical)."
	case "degraded:partial":
		// NEXT17: alternate arm chala, primary flow tested
		// nahi. Keyword-guess (session/approve/account) is
		// detail ke andar ke shabdon se galat cannot-run state
		// deta tha; state degraded:partial hi hai aur action
		// reason ke aakhir me named ek unblocking action hai.
		return "degraded:partial", "Alternate arm chala hai, primary flow tested nahi hai: reason ke aakhir me named ek action (next: ...) pura karke primary dobara chalao. Tab tak ye surface degraded:partial hai, ran-clean kabhi nahi."
	case "failed", "timeout", "error":
		return "cannot-run:" + status, fixForReason(reason)
	default: // skipped, blocked, not-applicable, no-record, no-signal, ...
		return core.CannotRunState(reason)
	}
}

// evidenceLinkFor finds the bundle-relative raw evidence for a
// registry row from the journal (artifact path), else the
// journal files themselves.
func evidenceLinkFor(m *bundleModel, r registryRow) string {
	if m.Journal != nil {
		for _, rec := range m.Journal.Records {
			if rec.Artifact == "" {
				continue
			}
			if rec.Name == r.ID || rec.Module == r.Module || rec.Name == r.Name {
				return rec.Artifact
			}
		}
	}
	return "journal/run-journal.jsonl"
}

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

// professionalReportMD renders report.md from the bundle model.
// Pure function of the model: same model, same bytes (asserted).
func professionalReportMD(m *bundleModel) string {
	var b strings.Builder
	fresh := "FINAL"
	if !m.Freshness.Final {
		fresh = "INTERIM (hunt-end snapshot, NOT the final record: " + m.Freshness.StaleReason + ")"
	}
	fmt.Fprintf(&b, "# SHIKARI report -- %s\n\n", m.Target)
	fmt.Fprintf(&b, "- Run: %s | Generated: %s | SHIKARI %s | Bundle: %s\n",
		m.RunID, m.GeneratedAt.Format("2006-01-02 15:04 MST"), m.Version, fresh)
	fmt.Fprintf(&b, "- Endpoints in inventory: %d distinct host+path (%d inventory rows; paths %s)\n", m.Endpoints, m.EndpointsRaw, strings.Join(m.EndpointPaths, ", "))
	fmt.Fprintf(&b, "- %s\n", m.Health.headline())
	if warn := m.Subdomains.warnLine(); warn != "" {
		fmt.Fprintf(&b, "- %s\n", warn)
	}
	b.WriteString("- Scope: authorised scope only (scope.yaml); own test accounts only; no real-user data.\n\n")

	if banner := m.Health.banner(); banner != "" {
		b.WriteString("> ## TARGET UNREACHABLE -- HEALTH VERDICT\n>\n")
		fmt.Fprintf(&b, "> %s\n\n", banner)
	}
	if banner := authHoleBanner(m); banner != "" {
		b.WriteString("> ## COVERAGE HOLE -- AUTHENTICATED SURFACE NOT TESTED\n>\n")
		fmt.Fprintf(&b, "> %s\n>\n", banner)
		b.WriteString("> IDOR / access-control coverage is 0 until test-a AND test-b sessions are live+distinct and the hunt re-runs. Do not read this report as authenticated IDOR coverage.\n\n")
	}

	// Distinct counts, dedup stated.
	sev := sevCounts(m.Findings)
	b.WriteString("## Counts (distinct, dedup stated)\n\n")
	fmt.Fprintf(&b, "- Confirmed: %d distinct pattern(s), %d confirmed row(s) (pattern = module+CWE+normalised title+host; copies of one pattern are one bug). Severity rows: Critical %d, High %d, Medium %d, Low %d, Info %d.\n",
		len(m.Patterns), len(m.Findings), sev["Critical"], sev["High"], sev["Medium"], sev["Low"], sev["Info"])
	for _, p := range m.Patterns {
		fmt.Fprintf(&b, "  - pattern %s (%s, %s): %d copie(s), ids %s\n",
			p.Title, p.Module, p.CWE, p.Copies, strings.Join(p.IDs, ", "))
	}
	b.WriteString("- Payable: 0 claimed in this report. Confirmed != payable: a confirmed pattern is a validated bug, bounty exists only when the program triages/resolves it and states an amount; no amount is claimed here.\n")
	hardRej, infoRej := rejectedSplit(m.Rejected)
	fmt.Fprintf(&b, "- Candidates (unconfirmed, NOT findings): %d distinct. Needs-review: %d (separate from confirmed). Rejected in validation: %d (%d hard + %d info-advisory demoted).\n",
		len(m.Candidates), len(m.NeedsReview), len(m.Rejected), hardRej, infoRej)
	b.WriteString("- Candidate != confirmed: no fingerprint sits in both partitions (asserted at bundle generation). Hard rejected = rejected.json rows; info-advisory demoted = Info candidates validate verdicted rejected (never findings, deliberately not in rejected.json). Both buckets are the one rejected partition; coverage line and manifest counts use the same split.\n")
	rc := registryCounts(m.Registry)
	fmt.Fprintf(&b, "- Registry: %d rows accounted (%d tools + %d hunters, distinct by id): %s. Zero silent absence: every row below carries class, state, reason, evidence and next action.\n\n",
		rc["registry_rows"], rc["registry_tools"], rc["registry_hunters"],
		registryStatusHeadline(m.Registry))

	// Lane B: catalog/offline ka matlab + class census, counts
	// rows se derived (delete ke baad apne aap badlenge).
	b.WriteString("## Tool classes -- catalog ka hisaab (class ka matlab kya hai)\n\n")
	for _, line := range toolClassCensusLines(m.Registry) {
		b.WriteString(line + "\n")
	}
	b.WriteString("\n")

	b.WriteString("## Coverage\n\n")
	b.WriteString(redactBundleText(m.Coverage) + "\n\n")
	if m.SurfaceChains != nil {
		for _, l := range m.SurfaceChains.surfaceLines() {
			b.WriteString("- " + redactBundleText(l) + "\n")
		}
		// NEXT139: chain live hisaab dedicated section me hai
		// (chainLiveSectionMD); Coverage me sirf coverageSuffix
		// short line hai, poori list do jagah drift karegi.
		b.WriteString("\n")
	}
	b.WriteString(cellSectionMD(m))                                                                        // NEXT124
	b.WriteString(hypothesisSectionMD(m))                                                                  // NEXT139 alag section
	b.WriteString(profileSectionMD(m))                                                                     // NEXT126
	b.WriteString(ladderSectionMD(m))                                                                      // NEXT132
	b.WriteString(budgetSectionMD(m))                                                                      // NEXT133
	b.WriteString(chainLiveSectionMD(m))                                                                   // NEXT139
	b.WriteString(starvedSectionMD(m.StarvedNames, m.StarvedUnknown, m.DistinctStarved, m.StarvedPresent)) // NEXT143 Seam B apna section, final re-bind NEXT145
	b.WriteString(combinedImpactSectionMD(m.CombinedImpact))                                               // NEXT143 Seam C
	b.WriteString(patternSectionMD(m))                                                                     // NEXT139
	b.WriteString(reportSectionsMD(m))
	b.WriteString(payableSectionMD(m))
	b.WriteString(m.Keys.sectionMD())
	b.WriteString(fiveIssueSectionsMD(m))
	if len(m.GateAudit) > 0 {
		b.WriteString("Gate audit flags:\n\n")
		for _, g := range m.GateAudit {
			b.WriteString("- " + redactBundleText(g) + "\n")
		}
		b.WriteString("\n")
	}

	// Findings, full rows.
	b.WriteString("## Confirmed findings\n\n")
	if len(m.Findings) == 0 {
		b.WriteString("No confirmed findings in this run. Candidates below are not findings.\n\n")
	}
	for _, f := range m.Findings {
		fmt.Fprintf(&b, "### %s -- %s\n\n", f.ID, f.Title)
		fmt.Fprintf(&b, "- State: confirmed | Severity: %s | Confidence: %s | Module: %s | %s | %s | Fingerprint: %s\n",
			f.Severity, f.Confidence, f.Module, f.OWASP, f.CWE, f.Fingerprint)
		fmt.Fprintf(&b, "- Location: %s\n", f.URL)
		if f.Proof != "" {
			fmt.Fprintf(&b, "- Evidence (redacted): %s\n", redactBundleText(f.Proof))
		}
		if f.Control != "" {
			fmt.Fprintf(&b, "- Benign control: %s\n", redactBundleText(f.Control))
		}
		b.WriteString("- Confirmation basis: validate-confirmed on evidence + benign control (two signals); a candidate without that stays unconfirmed below, never a finding.\n")
		fmt.Fprintf(&b, "- Remediation: %s\n", remediationFor(f))
		b.WriteString("- Next action: re-run `shikari validate` after the fix and confirm this row no longer confirms; file only through the program channel with a human-written report.\n\n")
	}
	b.WriteString("## Unconfirmed candidates (not findings)\n\n")
	if len(m.Candidates) == 0 {
		b.WriteString("No unconfirmed candidates remain.\n\n")
	}
	for _, c := range m.Candidates {
		fmt.Fprintf(&b, "- %s | state: candidate | %s | module %s | %s | %s | next action: run `shikari validate`, then regenerate the bundle; do not file a candidate.\n",
			c.ID, c.Severity, c.Module, c.Title, c.URL)
	}
	if len(m.Candidates) > 0 {
		b.WriteString("\n")
	}
	for _, c := range m.NeedsReview {
		fmt.Fprintf(&b, "- %s | state: needs-review | %s | module %s | %s | reason: %s | next action: human review of the evidence, then validate.\n",
			c.ID, c.Severity, c.Module, c.Title, rowReason(c.Reason))
	}
	if len(m.NeedsReview) > 0 {
		b.WriteString("\n")
	}

	// Every registry row, full data. Sorted tools then hunters,
	// by id, so two runs diff cleanly.
	rows := append([]registryRow(nil), m.Registry...)
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Kind != rows[j].Kind {
			return rows[i].Kind < rows[j].Kind
		}
		return rows[i].ID < rows[j].ID
	})
	b.WriteString("## Every tool and hunter (full accounting)\n\n")
	b.WriteString("One row per registry entry. Class + state + exact reason + raw-evidence link + one next action on every row; cannot-run rows name their state (session / api-key / Luna / hardware / catalog-only / offline-analysis / network / wireless / tool-missing / approve-gated / scope / no-surface / budget / wsl / oast). Non-web class ka matlab upar Tool classes section me hai.\n\n")
	for _, r := range rows {
		state, action := rowStateAction(r)
		excerpt, _ := toolOutputExcerpt(m, r)
		fmt.Fprintf(&b, "- registry-row %s | kind: %s | class: %s | name: %s | module: %s | state: %s (%s) | runs: %d | candidates/confirmed/rejected: %d/%d/%d | reason: %s | output excerpt: %s | output: %s | evidence: [%s](%s) | next action: %s\n",
			r.ID, r.Kind, rowClassLabel(r), mdCell(r.Name), mdCell(r.Module), r.Status, state,
			r.Runs, r.Candidates, r.Confirmed, r.Rejected,
			mdCell(rowReasonFor(r.Status, r.Reason)), mdCell(excerpt), toolOutputLinks(r),
			evidenceLinkFor(m, r), evidenceLinkFor(m, r),
			mdCell(action))
	}
	b.WriteString("\n")

	// Scorecard rows.
	b.WriteString("## Hunter scorecard\n\n")
	if len(m.Scorecard) == 0 {
		b.WriteString("No hunter signal was recorded in this run -- that is a coverage gap, not a clean result.\n\n")
	}
	for _, s := range m.Scorecard {
		state, action := nextActionFor(s.Status, s.Reason)
		fix := s.Fix
		if fix == "" {
			fix = action
		}
		fmt.Fprintf(&b, "- scorecard-row %s | state: %s (%s) | candidates/confirmed/rejected: %d/%d/%d | evaluation: %s | reason: %s | next action: %s\n",
			s.Module, s.Status, state, s.Candidates, s.Confirmed, s.Rejected,
			mdCell(redactBundleText(s.Evaluation)), mdCell(rowReasonFor(s.Status, s.Reason)), mdCell(fix))
	}
	b.WriteString("\n")

	// Every journal tool invocation.
	b.WriteString("## Every tool invocation (journal)\n\n")
	if m.Journal == nil || len(m.Journal.Records) == 0 {
		b.WriteString("No journal records in this run dir: no tool/hunter invocation was recorded. That is a coverage gap, not proof nothing ran.\n\n")
	} else {
		n := 0
		for _, r := range m.Journal.Records {
			if r.Kind != "tool" {
				continue
			}
			n++
			exit := "n/a"
			if r.ExitCode != nil {
				exit = fmt.Sprintf("%d", *r.ExitCode)
			}
			parsed := "unknown"
			if r.ParsedCount != nil {
				parsed = fmt.Sprintf("%d", *r.ParsedCount)
			}
			ev := r.Artifact
			if ev == "" {
				ev = "journal/run-journal.jsonl"
			}
			state, action := nextActionFor(r.Status, r.Reason)
			excerpt := cappedOutputExcerpt(r.StdoutExcerpt, 240)
			if excerpt == "" {
				excerpt = cappedOutputExcerpt(r.StderrExcerpt, 240)
				if excerpt != "" {
					excerpt = "[stderr] " + excerpt
				}
			}
			if excerpt == "" && r.ScopeContext != "" {
				excerpt = "[summary] " + cappedOutputExcerpt(r.ScopeContext, 240)
			}
			if excerpt == "" {
				excerpt = fmt.Sprintf("[no output captured: status=%s stdout_bytes=%d reason=%s]",
					r.Status, r.StdoutBytes, cappedOutputExcerpt(rowReasonFor(r.Status, r.Reason), 160))
			}
			slug := slugify(canonicalToolName(r.Name))
			fmt.Fprintf(&b, "- invocation-row %s | tool: %s | state: %s (%s) | exit: %s | duration_ms: %d | stdout_bytes: %d | parsed: %s | assets: %d | findings: %d | source: %s | reason: %s | output excerpt: %s | output: [raw stdout](raw/%s/stdout.txt) [status](raw/%s/status.txt) [chapter](chapters/tool-%s.html) | evidence: [%s](%s) | next action: %s\n",
				r.ID, r.Name, r.Status, state, exit, r.DurationMS, r.StdoutBytes,
				parsed, r.Assets, r.Findings, r.Source,
				mdCell(rowReasonFor(r.Status, r.Reason)), mdCell(excerpt), slug, slug, slug, ev, ev, mdCell(action))
			if r.EvidenceGap != "" {
				fmt.Fprintf(&b, "  - evidence gap: %s\n", mdCell(redactBundleText(r.EvidenceGap)))
			}
		}
		if n == 0 {
			b.WriteString("No external tool invocation in the journal for this run -- named here so absence is never silent.\n")
		}
		b.WriteString("\n")
	}

	b.WriteString("## Limitations (named, not hidden)\n\n")
	b.WriteString("- Ran-clean / empty rows mean nothing fired on the tested surface with channel proof recorded, not proof of absence everywhere. Degraded-empty is explicitly not proof of a clean scan.\n")
	b.WriteString("- Authenticated coverage depends on the operator's own test-account sessions; guest-only surface cannot prove or disprove IDOR/BOLA.\n")
	b.WriteString("- Blind checks depend on the OAST collaborator being live; delayed callbacks are late-polled on the next run.\n")
	b.WriteString("- Candidates are not findings. Only validate-confirmed distinct rows are claimed.\n")
	b.WriteString("- Evidence was redacted before rendering and canary-scanned; verify hashes with manifest.json / SHA256SUMS.\n")
	// NEXT139 Limitations teen line (design §5.5).
	b.WriteString("- Registry `runs` attempt/probe gin-ti hai; blocked row par runs>0 execution ka saboot nahi hai. `ran` + runs>=1 hi execution daava hai, aur candidate-attributed row (neeche) inference se aayi hai.\n")
	fmt.Fprintf(&b, "- Is bundle me %d registry row candidate-attributed inference se `ran` bani (candidate/finding row hi saboot, alag journal invocation record nahi mila; wajah me named). Baaki ran row seedhe journal invocation se hain.\n", candidateAttributedRows(m))
	snapBlk := resolutionSnapshotManifest(m)
	fmt.Fprintf(&b, "- Resolution snapshot maujud/absent + catalog gin-ti manifest me hai (present %v, catalog %v, tool rows %v, inference rows %v); snapshot absent ho to kuch row report-time PATH inference se bani hain aur wajah me named hain -- unhe hunt-time verdict mat padho.\n\n",
		snapBlk["present"], snapBlk["catalog_total"], snapBlk["tool_rows"], snapBlk["inference_rows"])
	b.WriteString("## Reproduce\n\n`shikari report --dir <run-dir>` regenerates this bundle (report.md, index.html, PDFs, journal, findings.json) from the run dir. Existing bundles are never overwritten.\n")
	return b.String()
}
