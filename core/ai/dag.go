package ai

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// RunData is everything the DAG reads: files the core already wrote.
// The DAG never reads live data and never writes findings.json or
// candidates.json — it writes only ai-draft.md (advisory).
type RunData struct {
	Inventory  discovery.Inventory
	Candidates []core.Candidate
	Findings   []core.Candidate
	Knowledge  []Entry
	// Retrieved maps a Planner proposal to its top lexical-retrieval
	// hits (TF-IDF cosine over the knowledge base + past evidence).
	// Filled by RunWithProvider; empty when no retrieval ran.
	Retrieved map[string][]Scored
}

// LoadRunData reads the core's run files from dir.
func LoadRunData(dir string) (*RunData, error) {
	rd := &RunData{}
	// Wave4-B: a present-but-corrupt run file is an error naming
	// the file. Silently treating it as empty made the planner
	// propose over a phantom surface and report 0 findings.
	for _, f := range []struct {
		name string
		dst  any
	}{
		{"inventory.json", &rd.Inventory},
		{"candidates.json", &rd.Candidates},
		{"findings.json", &rd.Findings},
	} {
		data, err := os.ReadFile(dir + "/" + f.name)
		if err != nil {
			continue // absent is fine: partial run dirs correlate
		}
		if err := json.Unmarshal(data, f.dst); err != nil {
			return nil, fmt.Errorf("ai: %s unparsable: %w", f.name, err)
		}
	}
	if kb, err := Load(dir + "/ai/knowledge.json"); err == nil {
		rd.Knowledge = kb
	} else if kb, err := Load("ai/knowledge.json"); err == nil {
		// Fallback: run from the repo root, knowledge lives in ai/.
		rd.Knowledge = kb
	} else if kb, err := LoadEmbedded(); err == nil {
		// Fallback: the embedded copy, so `ai --plan` works from a
		// scratch scan dir that has no ai/knowledge.json (plan/34:
		// without this the KB was silently empty and retrieval saw
		// only past evidence). A file next to the run always wins
		// over the embedded copy.
		rd.Knowledge = kb
	}
	return rd, nil
}

// Plan (Planner agent) proposes the next hunters to run, from coverage
// gaps: endpoints with no candidate, unmeasured roles, protocols
// present without a hunter run. Deterministic, rule-based.
//
// Two plan/50 guards keep the proposals useful on a Next.js SPA:
//   - /_next/static/* chunk rows are bundle fragments, not
//     endpoints — proposing h02/a05 on each of 18 chunks produced
//     10 near-identical drafts on CSS/JS files in the real-user
//     run. They are skipped here (a root /app.js still proposes
//     h02, as the golden tests require).
//   - At most 3 proposals per hunter: the first 10 uncovered
//     inventory rows used to be 8× h02 on chunks + 2× a05 on CSS.
//     Real page routes are proposed first (pass 1), API routes
//     second (pass 2), so the cap spends on pages, not backend rows.
func Plan(rd *RunData) []string {
	covered := map[string]bool{}
	for _, cd := range rd.Candidates {
		covered[cd.URL] = true
	}
	var proposals []string
	seen := map[string]bool{}
	perHunter := map[string]int{}
	propose := func(ep discovery.Endpoint) {
		if covered[ep.URL] {
			return
		}
		// Framework chunks only: a root /app.js or /static/app.js
		// is still a legitimate h02 target (golden tests), and
		// icon/manifest/favicon rows only reach here in pass 3,
		// after real routes have spent the per-hunter cap.
		// Vendor-injected scripts (Cloudflare /cdn-cgi/*,
		// /beacon.min.js/*) are never a target: h02 on the
		// email-decode script was the one useless draft in the
		// 2026-11-22 re-run.
		if strings.HasPrefix(ep.Path, "/_next/static/") ||
			strings.HasPrefix(ep.Path, "/cdn-cgi/") ||
			strings.HasPrefix(ep.Path, "/beacon.min.js/") {
			return
		}
		var hunter string
		switch {
		case ep.Protocol == "graphql":
			hunter = "h06 (GraphQL introspection — needs --approve graphql)"
		case ep.Protocol == "websocket":
			hunter = "h11 (WebSocket cross-channel)"
		case hasIDParam(ep):
			hunter = "h01 (BOLA replay — needs 2 sessions)"
		case strings.HasSuffix(ep.Path, ".js"):
			hunter = "h02 (Bundle Miner — JS-only endpoint check)"
		default:
			hunter = "a05 (security-headers re-check)"
		}
		key := strings.SplitN(hunter, " ", 2)[0]
		if perHunter[key] >= 3 {
			return
		}
		prop := hunter + " on " + ep.URL
		if seen[prop] {
			return
		}
		seen[prop] = true
		perHunter[key]++
		proposals = append(proposals, prop)
	}
	// Pass 1: real page routes, auth pages first — the per-hunter
	// cap (3) used to spend on /about, /contact, /feedback while
	// /login and /register got no proposal at all (2026-11-22
	// re-run). Pass 2: API routes. Pass 3: the rest (non-static
	// leftovers, e.g. extensionless oddities).
	routes := []discovery.Endpoint{}
	for _, ep := range rd.Inventory.Endpoints {
		if discovery.EndpointKind(ep.Path, ep.Protocol) == "route" {
			routes = append(routes, ep)
		}
	}
	sort.SliceStable(routes, func(i, j int) bool {
		return routeRank(routes[i].Path) < routeRank(routes[j].Path)
	})
	for _, ep := range routes {
		propose(ep)
	}
	for _, ep := range rd.Inventory.Endpoints {
		if discovery.EndpointKind(ep.Path, ep.Protocol) == "api" {
			propose(ep)
		}
	}
	for _, ep := range rd.Inventory.Endpoints {
		if k := discovery.EndpointKind(ep.Path, ep.Protocol); k != "route" && k != "api" {
			propose(ep)
		}
	}
	if len(proposals) > 10 {
		proposals = proposals[:10]
	}
	if proposals == nil {
		proposals = []string{}
	}
	return proposals
}

// routeRank orders pass-1 routes for the Planner: auth pages
// (login, register, dashboard, password flows, account) rank
// first, everything else after. The per-hunter cap spends on the
// most security-relevant pages, not on whichever marketing page
// the inventory lists first.
func routeRank(path string) int {
	p := strings.ToLower(path)
	for _, h := range []string{"/login", "/register", "/dashboard", "/forgot", "/reset",
		"/verify", "/otp", "/auth", "/admin", "/account", "/settings", "/profile"} {
		if strings.Contains(p, h) {
			return 0
		}
	}
	return 1
}

func hasIDParam(ep discovery.Endpoint) bool {
	for _, p := range ep.Params {
		lower := strings.ToLower(p)
		if strings.Contains(lower, "id") || lower == "user" || lower == "account" {
			return true
		}
	}
	return strings.Contains(strings.ToLower(ep.Path), "id")
}

// proposalTopic strips the URL tail (" on <url>") from a proposal:
// retrieval must match on topic, not on "same URL" — a proposal
// and a candidate for the same endpoint share the whole URL and
// those rare tokens would swamp the cosine.
func proposalTopic(p string) string {
	if i := strings.Index(p, " on "); i >= 0 {
		return p[:i]
	}
	return p
}

// draftProposal recovers the proposal a draft was built from:
// Draft titles are "AI draft: <proposal> (ai_draft: true)".
func draftProposal(d core.Candidate) string {
	p := strings.TrimPrefix(d.Title, "AI draft: ")
	return strings.TrimSuffix(p, " (ai_draft: true)")
}

// retrieveFor fills rd.Retrieved for each proposal from the local
// TF-IDF corpus (knowledge base + past hunt evidence). It is the
// one retrieval entry point for all three roles: the Planner's
// prompt, the Validator's re-grounding, and the Reporter's
// citations all read rd.Retrieved. Retrieval is local TF-IDF
// cosine — no model, no service — and it only grounds drafts; it
// never changes a severity or creates a finding.
//
// plannerMinScore is the same 0.25 floor the Validator already
// applies (dag.go ValidateDrafts): "a05 (security-headers
// re-check)" shares only "security" with K17 and scores ~0.15,
// which is not a citation, it is noise. The Planner used to cite
// it anyway — the real-user run's ai-draft.md shows "K17 (0.15)"
// on two a05 CSS drafts. Hits below the floor are dropped here,
// so a proposal with no real topic match cites nothing instead
// of a misleading entry. Real topic matches score 0.5+.
const plannerMinScore = 0.25

func retrieveFor(rd *RunData, proposals []string) {
	if len(proposals) == 0 {
		return
	}
	corpus := BuildCorpus(rd)
	if len(corpus) == 0 {
		return
	}
	ix := BuildIndex(corpus)
	if rd.Retrieved == nil {
		rd.Retrieved = map[string][]Scored{}
	}
	for _, p := range proposals {
		if hits := ix.Retrieve(proposalTopic(p), 2); len(hits) > 0 {
			var kept []Scored
			for _, h := range hits {
				if h.Score >= plannerMinScore {
					kept = append(kept, h)
				}
			}
			if len(kept) > 0 {
				rd.Retrieved[p] = kept
			}
		}
	}
}

// citedEntries returns the knowledge entries actually retrieved
// for this run's proposals, in proposal order, deduplicated. The
// Reporter cites what was used — not the whole KB. Past-evidence
// hits (EV-...) are not knowledge entries and are skipped here;
// they stay visible in the "Retrieved context" section.
func citedEntries(rd *RunData, proposals []string) []Entry {
	byID := map[string]Entry{}
	for _, e := range rd.Knowledge {
		byID[e.ID] = e
	}
	seen := map[string]bool{}
	var out []Entry
	for _, p := range proposals {
		for _, h := range rd.Retrieved[p] {
			if e, ok := byID[h.Doc.ID]; ok && !seen[e.ID] {
				seen[e.ID] = true
				out = append(out, e)
			}
		}
	}
	return out
}

// truncateEntry shortens an entry to max runes for prompt use,
// so the Planner prompt stays tight when many proposals cite.
func truncateEntry(text string, max int) string {
	r := []rune(text)
	if len(r) <= max {
		return text
	}
	return string(r[:max]) + "…"
}

// validatorCitation extracts the Validator's retrieval sentence
// from a draft's proof ("Validator retrieval: K01 (0.55)."), so
// the Reporter's document shows the Validator's citation too.
// Empty when the Validator found no KB entry for the draft.
func validatorCitation(proof string) string {
	const marker = "Validator retrieval: "
	i := strings.Index(proof, marker)
	if i < 0 {
		return ""
	}
	rest := proof[i:]
	if j := strings.Index(rest, "."); j >= 0 {
		rest = rest[:j+1]
	}
	return rest
}

// Draft (Hunter agent) turns a proposal into an advisory candidate.
// AI drafts are always Severity ≤ Medium, Confidence Low, and
// labelled ai_draft: true in the title. They are never findings.
func Draft(rd *RunData, proposals []string, b *Budget) ([]core.Candidate, error) {
	var drafts []core.Candidate
	for i, p := range proposals {
		if err := b.Use(p); err != nil {
			return drafts, err
		}
		// The URL is the tail of the proposal ("<hunter> on <url>").
		parts := strings.SplitN(p, " on ", 2)
		u := ""
		if len(parts) == 2 {
			u = parts[1]
		}
		text := fmt.Sprintf("AI draft: %s", p)
		clean := RedactForModel(text)
		proof := "Advisory draft from the AI Planner. Not a finding, not validated — run the named hunter to confirm or drop it."
		// Cite the retrieved context, so a reader can check which
		// knowledge entry the draft is grounded in.
		if hits := rd.Retrieved[p]; len(hits) > 0 {
			proof += " Retrieved: "
			for i, h := range hits {
				if i > 0 {
					proof += ", "
				}
				proof += fmt.Sprintf("%s (%.2f)", h.Doc.ID, h.Score)
			}
			proof += "."
		}
		drafts = append(drafts, core.Candidate{
			ID:         fmt.Sprintf("AI-DRAFT-%03d", i+1),
			Module:     "ai_draft",
			Title:      clean + " (ai_draft: true)",
			URL:        u,
			Severity:   "Low",
			Confidence: "Low",
			OWASP:      "OWASP:2025 A01",
			CWE:        "CWE-200",
			Proof:      proof,
		})
	}
	return drafts, nil
}

// ValidateDrafts (Validator agent) re-checks drafts against the
// 3-pass rules: URL must be in the inventory, must not duplicate an
// existing candidate, severity must be ≤ Medium, confidence Low.
func ValidateDrafts(rd *RunData, drafts []core.Candidate, b *Budget) ([]core.Candidate, error) {
	inInv := map[string]bool{}
	for _, ep := range rd.Inventory.Endpoints {
		inInv[ep.URL] = true
	}
	existing := map[string]bool{}
	for _, cd := range rd.Candidates {
		existing[cd.URL+"|"+cd.Module] = true
	}
	// Validator retrieval: each draft is re-grounded in the signed
	// KB on its own topic, independently of the Planner's retrieval
	// (the Validator must not trust the Planner's citations — it
	// re-derives them). A hit is cited in the proof; no hit changes
	// nothing — the Validator drops drafts on the 3-pass rules
	// only, never for lacking a KB entry (an a05 header draft has
	// no KB entry by design). validatorMinScore keeps one-shared-
	// word hits out: "a05 (security-headers re-check)" shares only
	// "security" with K17 and scores ~0.15, which is not a
	// citation, it is noise. Real topic matches score 0.5+.
	const validatorMinScore = 0.25
	var kbIx *Index
	if len(rd.Knowledge) > 0 {
		kbIx = BuildIndex(KnowledgeDocs(rd.Knowledge))
	}
	var kept []core.Candidate
	for _, d := range drafts {
		if err := b.Use(d.Title); err != nil {
			return kept, err
		}
		if !inInv[d.URL] {
			continue
		}
		if existing[d.URL+"|ai_draft"] {
			continue
		}
		if d.Severity == "High" || d.Severity == "Critical" {
			continue // AI drafts never carry High/Critical
		}
		if d.Confidence != "Low" {
			continue
		}
		if kbIx != nil {
			if hits := kbIx.Retrieve(proposalTopic(draftProposal(d)), 1); len(hits) > 0 && hits[0].Score >= validatorMinScore {
				d.Proof += fmt.Sprintf(" Validator retrieval: %s (%.2f).", hits[0].Doc.ID, hits[0].Score)
			}
		}
		kept = append(kept, d)
	}
	if kept == nil {
		kept = []core.Candidate{}
	}
	return kept, nil
}

// Render (Reporter agent) writes the advisory draft document.
func Render(rd *RunData, proposals []string, drafts []core.Candidate, budgetNote string) string {
	var b strings.Builder
	b.WriteString("# SHIKARI AI Draft — ADVISORY ONLY\n\n")
	b.WriteString("**ai_draft: true.** This document is advisory. Nothing here is a finding, nothing was validated live, and no severity was set by AI. Run the named hunters to confirm or drop each item.\n\n")
	// Code-counted run state: numbers are injected by code from
	// the loaded artifacts, never generated by a model. The
	// denominator is the inventory size, stated with the count.
	covered := map[string]bool{}
	for _, cd := range rd.Candidates {
		covered[cd.URL] = true
	}
	coveredN := 0
	for _, ep := range rd.Inventory.Endpoints {
		if covered[ep.URL] {
			coveredN++
		}
	}
	b.WriteString("## Run state (code-counted)\n\n")
	b.WriteString(fmt.Sprintf("- inventory endpoints: %d\n- candidates: %d\n- findings: %d\n- covered endpoints: %d/%d\n- planner proposals: %d\n- drafts kept: %d\n\n",
		len(rd.Inventory.Endpoints), len(rd.Candidates), len(rd.Findings), coveredN, len(rd.Inventory.Endpoints), len(proposals), len(drafts)))
	b.WriteString("## Planner proposals\n\n")
	for _, p := range proposals {
		b.WriteString("- " + RedactForModel(p) + "\n")
	}
	b.WriteString("\n## Validated drafts\n\n")
	if len(drafts) == 0 {
		b.WriteString("No drafts survived validation.\n")
	}
	for _, d := range drafts {
		clean := RedactForModel(d.Title + " | " + d.URL)
		// Show the draft's retrieval citation on the same line:
		// the proposal is inside the title ("AI draft: <proposal>
		// (ai_draft: true)"), so it maps back to rd.Retrieved.
		line := "- " + clean
		proposal := draftProposal(d)
		if hits := rd.Retrieved[proposal]; len(hits) > 0 {
			line += " — Retrieved: "
			for i, h := range hits {
				if i > 0 {
					line += ", "
				}
				line += fmt.Sprintf("%s (%.2f)", h.Doc.ID, h.Score)
			}
		}
		// The Validator's own citation: Render never prints the
		// draft Proof, so without this the Validator's retrieval
		// would be invisible in the document even though it is in
		// the kept draft's Proof field.
		if vc := validatorCitation(d.Proof); vc != "" {
			line += " — " + vc
		}
		b.WriteString(line + "\n")
	}
	if len(rd.Knowledge) > 0 {
		// Reporter citation: only the entries actually retrieved
		// for this run's proposals are listed — the whole KB is
		// not "used" just because it was loaded. The count keeps
		// the section honest about the KB's size.
		b.WriteString("\n## Knowledge used (signed RAG)\n\n")
		if cited := citedEntries(rd, proposals); len(cited) == 0 {
			b.WriteString("No knowledge entries were retrieved for these proposals.\n")
		} else {
			b.WriteString(fmt.Sprintf("KB holds %d signed entries; %d cited below.\n\n", len(rd.Knowledge), len(cited)))
			for _, e := range cited {
				b.WriteString("- " + e.ID + ": " + e.Text + "\n")
			}
		}
	}
	if len(rd.Retrieved) > 0 {
		// Retrieved context (lexical TF-IDF): which entry each
		// proposal was grounded in, with its cosine score. This is
		// lexical retrieval, not vector embeddings — see rag.go.
		b.WriteString("\n## Retrieved context (lexical TF-IDF)\n\n")
		for _, p := range proposals {
			hits := rd.Retrieved[p]
			if len(hits) == 0 {
				continue
			}
			b.WriteString("- " + RedactForModel(p) + " -> ")
			for i, h := range hits {
				if i > 0 {
					b.WriteString(", ")
				}
				b.WriteString(fmt.Sprintf("%s (%.2f)", h.Doc.ID, h.Score))
			}
			b.WriteString("\n")
		}
	}
	if budgetNote != "" {
		b.WriteString("\n**Budget:** " + budgetNote + "\n")
	}
	return b.String()
}

// Run executes the full DAG over dir's run files and writes ai-draft.md.
func Run(dir string) (string, error) {
	return RunWithProvider(dir, nil)
}

// RunWithProvider executes the full DAG, optionally with a model
// backend. It is RunWithProviderDetailed without the modelUsed
// report: modelUsed is true only when a model call actually
// succeeded (plan/45: the auto summary used to say "model" whenever
// a key was set, even when the model call failed and the rule engine
// ran instead).
func RunWithProvider(dir string, p Provider) (string, error) {
	msg, _, err := RunWithProviderDetailed(dir, p)
	return msg, err
}

// RunWithProviderDetailed is RunWithProvider plus the modelUsed
// flag: true only if modelAssist ran and its call succeeded. A
// provider error (gateway 403, bad key, empty reply) is NOT an
// error return — the DAG falls back to the deterministic rule
// engine, exactly as before — but modelUsed stays false so callers
// never label rule-engine output as model output.
func RunWithProviderDetailed(dir string, p Provider) (string, bool, error) {
	rd, err := LoadRunData(dir)
	if err != nil {
		return "", false, err
	}
	budget := NewBudget()
	proposals := Plan(rd)
	if err := budget.Use(strings.Join(proposals, "\n")); err != nil {
		return "", false, err
	}
	// Lexical retrieval (plan/34, expanded RAG): for every
	// proposal, retrieve the top 2 documents from the knowledge
	// base + past hunt evidence, via retrieveFor. Retrieval is
	// local TF-IDF cosine — no model, no service — and it only
	// grounds drafts; it never changes a severity or creates a
	// finding.
	retrieveFor(rd, proposals)
	modelSuffix := ""
	modelSummary := ""
	modelUsed := false
	var modelRejected []RejectedItem
	detProposals := append([]string{}, proposals...)
	if p != nil {
		extra, summary, rejected, merr := modelAssist(rd, proposals, budget, p)
		modelRejected = rejected
		if merr != nil {
			// Classified reason only: the raw transport error embeds
			// the gateway URL/host, which must not land in logs,
			// ai-draft.md or the store (same rule as Probe).
			modelSuffix = "; model assist skipped: " + probeReason(merr)
		} else {
			proposals = append(proposals, extra...)
			modelSummary = summary
			modelUsed = true
			modelSuffix = "; model: " + p.Name() + " (1 call)"
			if summary != "" {
				modelSuffix += " — see Model summary in ai-draft.md"
			}
			// Model-added proposals get retrieval too, so their
			// drafts carry citations exactly like deterministic
			// ones (before this, rd.Retrieved had no entries for
			// them and Draft/Render showed nothing).
			retrieveFor(rd, extra)
		}
	}
	drafts, err := Draft(rd, proposals, budget)
	budgetNote := ""
	if err != nil {
		budgetNote = err.Error()
	}
	kept, verr := ValidateDrafts(rd, drafts, budget)
	if verr != nil && budgetNote == "" {
		budgetNote = verr.Error()
	}
	doc := Render(rd, proposals, kept, budgetNote)
	if modelSummary != "" {
		// The summary was firewall-scanned in modelAssist.
		doc += "\n## Model summary (advisory)\n\n" + modelSummary + "\n"
	}
	if err := os.WriteFile(dir+"/ai-draft.md", []byte(doc), 0o644); err != nil {
		return "", false, err
	}
	// Plan-diff -> strategy queue routing (wave4-B): compile every
	// proposal (deterministic + model) through the deterministic
	// compiler into ai-queue.json. AI OFF writes the same shape
	// from rule proposals alone. A queue write failure is stated
	// in the message, never hidden behind the draft success.
	inInv := map[string]bool{}
	for _, ep := range rd.Inventory.Endpoints {
		inInv[ep.URL] = true
	}
	queue := CompileProposals(detProposals, "rule-engine", inInv)
	if modelUsed {
		queue = MergeQueues(queue, CompileProposals(proposals[len(detProposals):], p.Name(), inInv))
		queue.Source = "rule-engine+" + p.Name()
	}
	queue.Rejected = append(queue.Rejected, modelRejected...)
	queueNote := ""
	if err := WriteQueue(dir, queue); err != nil {
		queueNote = "; ai-queue.json write failed: " + err.Error()
	} else {
		queueNote = fmt.Sprintf("; queue %d accepted, %d rejected -> ai-queue.json", len(queue.Items), len(queue.Rejected))
	}
	return fmt.Sprintf("ai done: %d proposals, %d drafts kept, budget calls %d, tokens ~%d -> ai-draft.md (ADVISORY ONLY)%s%s",
		len(proposals), len(kept), budget.Calls, budget.Tokens, modelSuffix, queueNote), modelUsed, nil
}

// knownHunters are the only hunter names a model suggestion may
// name. Anything else is dropped — the model cannot invent hunters.
var knownHunters = map[string]bool{
	"a01": true, "a05": true, "h01": true, "h02": true, "h05": true,
	"h06": true, "h08": true, "h11": true, "h16": true,
}

// buildModelPrompt asks for suggestions + a summary, in a strict
// two-section format. The prompt is built from inventory data only
// (no live requests, no secrets, no candidate proofs).
func buildModelPrompt(rd *RunData, proposals []string) string {
	var b strings.Builder
	b.WriteString("You are SHIKARI's advisory planner. Target: ")
	b.WriteString(rd.Inventory.Target)
	b.WriteString(". Endpoints (up to 10):\n")
	for i, ep := range rd.Inventory.Endpoints {
		if i >= 10 {
			break
		}
		b.WriteString("- " + ep.Method + " " + ep.URL + "\n")
	}
	// Live hunt state (wave4-B): the planner consumes what the
	// hunt already did - candidate/finding counts by module and
	// endpoint coverage with its denominator - so suggestions
	// extend the hunt instead of repeating it. Counts only: no
	// proofs, no session material, no severities to copy.
	covered := map[string]bool{}
	mods := map[string]int{}
	for _, cd := range rd.Candidates {
		covered[cd.URL] = true
		mods[cd.Module]++
	}
	coveredN := 0
	for _, ep := range rd.Inventory.Endpoints {
		if covered[ep.URL] {
			coveredN++
		}
	}
	modNames := make([]string, 0, len(mods))
	for m := range mods {
		modNames = append(modNames, m)
	}
	sort.Strings(modNames)
	modParts := make([]string, 0, len(modNames))
	for _, m := range modNames {
		modParts = append(modParts, fmt.Sprintf("%s=%d", m, mods[m]))
	}
	b.WriteString(fmt.Sprintf("Hunt state so far: candidates: %d (%s), findings: %d, covered endpoints: %d/%d.\n",
		len(rd.Candidates), strings.Join(modParts, ", "), len(rd.Findings), coveredN, len(rd.Inventory.Endpoints)))
	b.WriteString("Current deterministic proposals:\n")
	if len(proposals) == 0 {
		b.WriteString("- (none)\n")
	}
	for _, p := range proposals {
		b.WriteString("- " + p + "\n")
	}
	// Planner citations: the retrieved knowledge entries behind
	// each deterministic proposal, so the model plans from the
	// signed KB instead of inventing rules. Text is truncated to
	// 200 runes per entry to keep the prompt tight; the full entry
	// is in ai/knowledge.json and cited by ID.
	if len(rd.Retrieved) > 0 {
		b.WriteString("Retrieved knowledge (signed RAG, lexical TF-IDF — citations, not findings):\n")
		for _, p := range proposals {
			hits := rd.Retrieved[p]
			if len(hits) == 0 {
				continue
			}
			b.WriteString("- " + p + " -> ")
			for i, h := range hits {
				if i > 0 {
					b.WriteString("; ")
				}
				b.WriteString(h.Doc.ID + ": " + truncateEntry(h.Doc.Text, 200))
			}
			b.WriteString("\n")
		}
	}
	b.WriteString(`Reply with exactly two sections:
SUGGESTIONS:
<up to 3 lines, each "<hunter> on <url>" using only hunters a01,a05,h01,h02,h05,h06,h08,h11,h16 and URLs from the list above>
SUMMARY:
<one short paragraph, no severity, no findings — advisory only>
Do not invent URLs, endpoints, or vulnerabilities. Do not include secrets.`)
	return RedactForModel(b.String())
}

// parseModelReply splits a model reply into suggestion lines and a
// summary paragraph. A reply without the markers is treated as a
// summary only (no suggestions).
func parseModelReply(clean string) (suggestions []string, summary string) {
	rest := clean
	if i := strings.Index(rest, "SUGGESTIONS:"); i >= 0 {
		rest = rest[i+len("SUGGESTIONS:"):]
	}
	if i := strings.Index(rest, "SUMMARY:"); i >= 0 {
		summary = strings.TrimSpace(rest[i+len("SUMMARY:"):])
		rest = rest[:i]
	} else {
		summary = strings.TrimSpace(rest)
		rest = ""
	}
	for _, line := range strings.Split(rest, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && line != "SUGGESTIONS:" {
			suggestions = append(suggestions, line)
		}
	}
	return suggestions, summary
}

// modelAssist makes the single model call for a run. Every guard
// applies: budget is charged for prompt + response, the reply is
// firewall-scanned, suggestions must name a known hunter AND a URL
// already in the inventory (max 3, deduplicated against the
// deterministic proposals). A hallucinated hunter or URL is
// dropped, never kept.
func modelAssist(rd *RunData, proposals []string, b *Budget, p Provider) ([]string, string, []RejectedItem, error) {
	// Outbound firewall: query values and secret shapes never
	// egress to the provider, even inside inventory URLs.
	prompt := RedactForModel(buildModelPrompt(rd, proposals))
	if err := b.Use(prompt); err != nil {
		return nil, "", nil, err
	}
	raw, err := p.Complete(prompt)
	if err != nil {
		return nil, "", nil, err
	}
	if err := b.Use(raw); err != nil {
		return nil, "", nil, err
	}
	clean, _ := Scan(raw)
	suggestions, summary := parseModelReply(clean)
	inInv := map[string]bool{}
	for _, ep := range rd.Inventory.Endpoints {
		inInv[ep.URL] = true
	}
	seen := map[string]bool{}
	for _, pr := range proposals {
		seen[pr] = true
	}
	var extra []string
	var rejected []RejectedItem
	reject := func(s, reason string) {
		clean, _ := Scan(s)
		rejected = append(rejected, RejectedItem{Proposal: clean, Reason: reason, Source: p.Name()})
	}
	for _, s := range suggestions {
		if len(extra) >= 3 {
			reject(s, "over the 3-suggestion cap")
			continue
		}
		parts := strings.SplitN(s, " on ", 2)
		if len(parts) != 2 {
			reject(s, "malformed suggestion (want '<hunter> on <url>')")
			continue
		}
		hunter := strings.TrimSpace(parts[0])
		u := strings.TrimSpace(parts[1])
		if !knownHunters[hunter] {
			reject(s, "unknown hunter/tool id "+hunter)
			continue
		}
		if !inInv[u] {
			reject(s, "url not in inventory (out of scope for this run)")
			continue
		}
		proposal := hunter + " on " + u
		if seen[proposal] {
			reject(s, "duplicate of an earlier proposal")
			continue
		}
		seen[proposal] = true
		extra = append(extra, proposal)
	}
	return extra, summary, rejected, nil
}
