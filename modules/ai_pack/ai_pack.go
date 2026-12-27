// Package ai_pack implements the Wave 6 AI-layer hunters
// (H17, H37, H38, H39, H44, H45, H51). Presence-based inventory
// detectors, Info/Low, same pattern as the Wave 5 pack. They detect
// AI/agent surfaces; they do not test prompts or models.
// See plan/04-TEST-ENGINE.md and plan/17-WAVE6-PLAN.md.
package ai_pack

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/discovery"
)

func cand(id, module, title, url, proof string) core.Candidate {
	return core.Candidate{
		ID: id, Module: module, Title: title, URL: url,
		Severity: "Info", Confidence: "Low",
		OWASP: "OWASP:2025 A10", CWE: "CWE-200", Proof: proof,
	}
}

// Run detects AI/agent surfaces in the inventory.
func Run(inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	runStart := time.Now()
	counts := map[string]int{}
	type presence struct {
		substr, hunter, title, proof string
	}
	rules := []presence{
		{"/ai/", "h17_llm", "AI feature endpoint present (prompt/RAG/tool surface, note)",
			"AI-feature endpoint exists. Prompt injection, RAG poisoning and tool abuse need a dedicated AI test pass with the user's own data only."},
		{"/chat", "h17_llm", "Chat/AI endpoint present (prompt surface, note)",
			"Chat endpoint exists. Test prompt handling only with the user's own prompts and data."},
		{"/llm", "h17_llm", "LLM endpoint present (prompt surface, note)",
			"LLM endpoint exists. Prompt/RAG/tool surface — needs a dedicated AI test pass."},
		{"/prompt", "h17_llm", "Prompt endpoint present (prompt surface, note)",
			"Prompt endpoint exists. Prompt-injection testing stays in the AI layer, advisory only."},
		{"/memory", "h38_memory", "Agent memory endpoint present (poisoning note)",
			"Agent memory surface exists. Memory poisoning needs a dedicated check with the user's own data."},
		{"/agents/", "h39_trust", "Inter-agent endpoint present (trust note)",
			"Inter-agent surface exists. Trust between agents is the check."},
		{"/share/", "h17_llm", "Share-link endpoint present (scope-creep note)",
			"Share link surface exists. Disclosed pattern: a share token granting more than the shared object (files, connectors, other chats). Check with own test-a/test-b shares only; dedicated hunter: hunt --modules share-link (NEXT30) - this row is the presence note, not a finding."},
		{"/connectors", "h39_trust", "Connector/OAuth endpoint present (trust note)",
			"Connected-account surface exists. Token scope, disconnect revocation and cross-account connector access need a dedicated check with own accounts only."},
	}
	for _, ep := range inv.Endpoints {
		for _, r := range rules {
			if strings.Contains(strings.ToLower(ep.Path), r.substr) {
				n++
				counts[r.hunter]++
				out = append(out, cand(fmt.Sprintf("EV-%s-%03d", strings.ToUpper(r.hunter[:3]), n), r.hunter, r.title, ep.URL, r.proof))
			}
		}
	}
	// H37 MCP Apps/Tasks (Batch16): dedicated block. The old
	// substring rules fired /tasks on every todo/CRUD app and
	// /mcp/apps anywhere, with duplicates, OOS rows and query
	// values stored. Now: mcp+apps / mcp+tasks segment shapes;
	// bare /tasks only counts when an MCP surface exists in the
	// same inventory (linkage), otherwise named unlinked.
	{
		mcpPresent := false
		for _, ep := range inv.Endpoints {
			for _, seg := range strings.Split(strings.ToLower(ep.Path), "/") {
				if seg == "mcp" {
					mcpPresent = true
				}
			}
		}
		seen := map[string]bool{}
		surfaces, notes, oos, unlinked := 0, 0, 0, 0
		for _, ep := range inv.Endpoints {
			if ep.URL == "" {
				continue
			}
			seg := map[string]bool{}
			for _, sg := range strings.Split(strings.ToLower(ep.Path), "/") {
				if sg != "" {
					seg[sg] = true
				}
			}
			class := ""
			switch {
			case seg["mcp"] && seg["apps"]:
				class = "mcp-apps"
			case seg["mcp"] && seg["tasks"]:
				class = "mcp-tasks"
			case seg["tasks"] && mcpPresent:
				class = "tasks-linked-to-mcp"
			case seg["tasks"]:
				unlinked++
				continue
			default:
				continue
			}
			u := stripQueryFragAI(ep.URL)
			key := strings.ToLower(u) + "|" + class
			if seen[key] {
				continue
			}
			seen[key] = true
			if scope != nil {
				if pu, err := url.Parse(ep.URL); err != nil || pu.Hostname() == "" || !scope.HostAllowed(pu.Hostname()) {
					oos++
					continue
				}
			}
			surfaces++
			if notes >= 5 {
				continue
			}
			notes++
			n++
			counts["h37_mcp_apps"]++
			out = append(out, cand(fmt.Sprintf("EV-H37-%03d", n), "h37_mcp_apps",
				"MCP Apps/Tasks endpoint present ("+class+", async-task note)", u,
				"MCP Apps/Tasks surface exists ("+class+"). Async-task trust (task ownership, result polling auth, cancellation) needs a dedicated check; no task was created."))
		}
		if surfaces == 0 && oos == 0 {
			skips = append(skips, "h37: no MCP Apps/Tasks endpoint in inventory (no-surface)")
		} else if surfaces > notes {
			skips = append(skips, fmt.Sprintf("h37: %d MCP Apps/Tasks surfaces, notes capped at %d", surfaces, notes))
		}
		if oos > 0 {
			skips = append(skips, fmt.Sprintf("h37: %d surface(s) on out-of-scope hosts not noted", oos))
		}
		if unlinked > 0 {
			skips = append(skips, fmt.Sprintf("h37: %d /tasks row(s) with no MCP surface in inventory - unlinked, not MCP Apps evidence", unlinked))
		}
	}
	// H44 MCP Auth (Batch15): dedicated block. The old substring
	// rules fired on /mcp/auth-guide, missed the actual PRM
	// document (/.well-known/oauth-protected-resource), claimed
	// any OAuth discovery was MCP auth, minted duplicates, noted
	// out-of-scope rows, stored query values, and emitted
	// CWE-200 instead of the census CWE-287. Presence only: no
	// auth flow is driven, CIMD/PRM/audience is a manual check.
	{
		seen := map[string]bool{}
		surfaces, notes, oos := 0, 0, 0
		mcpPresent := false
		for _, ep := range inv.Endpoints {
			if strings.Contains(strings.ToLower(ep.Path), "/mcp") {
				mcpPresent = true
			}
		}
		for _, ep := range inv.Endpoints {
			class := mcpAuthClass(ep.Path)
			if class == "" || ep.URL == "" {
				continue
			}
			u := stripQueryFragAI(ep.URL)
			key := strings.ToLower(u) + "|" + class
			if seen[key] {
				continue
			}
			seen[key] = true
			if scope != nil {
				if pu, err := url.Parse(ep.URL); err != nil || pu.Hostname() == "" || !scope.HostAllowed(pu.Hostname()) {
					oos++
					continue
				}
			}
			surfaces++
			if notes >= 5 {
				continue
			}
			notes++
			n++
			counts["h44_mcp_auth"]++
			title := "MCP auth endpoint present (CIMD/PRM note)"
			proof := "MCP auth surface exists (" + class + "). CIMD, PRM and audience checks need a dedicated manual pass; no auth flow was driven."
			if class == "oauth-discovery" && !mcpPresent {
				title = "OAuth discovery endpoint present (MCP linkage unproven, note)"
				proof = "OAuth discovery exists but no /mcp surface is in the inventory, so MCP linkage is unproven. If this issuer serves an MCP server, CIMD/PRM/audience is the manual check; no auth flow was driven."
			}
			cd := cand(fmt.Sprintf("EV-H44-%03d", n), "h44_mcp_auth", title, u, proof)
			cd.CWE = "CWE-287"
			out = append(out, cd)
		}
		if surfaces == 0 && oos == 0 {
			skips = append(skips, "h44: no MCP auth / OAuth discovery endpoint in inventory (no-surface)")
		} else if surfaces > notes {
			skips = append(skips, fmt.Sprintf("h44: %d MCP-auth surfaces, notes capped at %d", surfaces, notes))
		}
		if oos > 0 {
			skips = append(skips, fmt.Sprintf("h44: %d MCP-auth surface(s) on out-of-scope hosts not noted", oos))
		}
	}
	// Plan/84: one verdict per rule-group hunter (H17/H37/H38/H39/H44).
	loopMs := time.Since(runStart).Milliseconds()
	for _, hr := range []struct{ slug, id string }{
		{"h17_llm", "H17"}, {"h37_mcp_apps", "H37"}, {"h38_memory", "H38"},
		{"h39_trust", "H39"}, {"h44_mcp_auth", "H44"},
	} {
		events.Emit(events.HunterResult(hr.id, counts[hr.slug], true, loopMs, ""))
	}
	// H45 Coding-Agent/Skills — own repo only: count skill files in
	// a skills/ dir in the current directory, if present.
	nBeforeH45 := n
	h45Ran := false
	if entries, err := os.ReadDir("skills"); err == nil {
		h45Ran = true
		count := 0
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
				count++
			}
		}
		if count > 0 {
			n++
			out = append(out, cand(fmt.Sprintf("EV-H45-%03d", n), "h45_skills",
				fmt.Sprintf("%d skill file(s) in skills/ — vetting owed (note)", count),
				"https://"+inv.Target, "Own repo/skills only: each skill file needs a vetting pass (source, permissions, side effects) before use."))
		}
	} else {
		skips = append(skips, "h45: no skills/ dir in this directory — skill vetting skipped")
	}
	// Plan/84: H45 verdict.
	if h45Ran {
		events.Emit(events.HunterResult("H45", n-nBeforeH45, true, 0, ""))
	} else {
		events.Emit(events.HunterResult("H45", 0, false, 0, "no skills/ dir in this directory - skill vetting skipped"))
	}
	// H51 NHI/Sub-Agent census — named accounts in scope.yaml.
	nBeforeH51 := n
	h51Ran := scope != nil && len(scope.Accounts) > 0
	if scope != nil && len(scope.Accounts) > 0 {
		n++
		out = append(out, cand(fmt.Sprintf("EV-H51-%03d", n), "h51_nhi",
			fmt.Sprintf("NHI census: %d named account(s) in scope.yaml (note)", len(scope.Accounts)),
			"https://"+scope.Target, fmt.Sprintf("Named accounts: %s. Non-human identities need a census (owner, rotation, least privilege).", strings.Join(scope.Accounts, ", "))))
	} else {
		skips = append(skips, "h51: no accounts named in scope.yaml — NHI census skipped")
	}
	// Plan/84: H51 verdict.
	if h51Ran {
		events.Emit(events.HunterResult("H51", n-nBeforeH51, true, 0, ""))
	} else {
		events.Emit(events.HunterResult("H51", 0, false, 0, "no accounts named in scope.yaml - NHI census skipped"))
	}
	return out, skips
}

// mcpAuthClass classifies MCP-auth surfaces by segment.
func mcpAuthClass(path string) string {
	p := strings.ToLower(path)
	if strings.Contains(p, "/.well-known/oauth-protected-resource") {
		return "prm"
	}
	if strings.Contains(p, "/.well-known/oauth-authorization-server") ||
		strings.Contains(p, "/.well-known/openid-configuration") {
		return "oauth-discovery"
	}
	seg := map[string]bool{}
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			seg[s] = true
		}
	}
	if seg["mcp"] && (seg["auth"] || seg["oauth"] || seg["oauth2"]) {
		return "mcp-auth"
	}
	return ""
}

func stripQueryFragAI(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}
