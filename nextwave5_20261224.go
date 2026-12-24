package main

// User 5-issue wave (24 Dec 2026 12:43 IST): auth readiness,
// budgets/checkpoints, WSL/tool errors, secret-output proof,
// validation/chains -- har issue report me named hisaab, fake
// PASS kabhi nahi. Sessions user input hain: absent = named
// blocked + exact capture command, IDOR plan ready.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core/hunters"
)

func authReadinessMD(m *bundleModel) string {
	var auth struct {
		LiveSessions     int    `json:"live_sessions"`
		DistinctPatterns int    `json:"distinct_patterns"`
		RawUnauth        int    `json:"raw_unauth_401_403"`
		Blocked          string `json:"blocked"`
		Patterns         []struct {
			Pattern string `json:"pattern"`
		} `json:"patterns"`
		IDORPlan []struct {
			Pattern string `json:"pattern"`
		} `json:"idor_plan"`
	}
	have := readJSONFile(filepath.Join(m.RunDir, "auth-surface.json"), &auth)
	roles := []string{}
	if ents, err := os.ReadDir(filepath.Join(m.RunDir, "sessions")); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				roles = append(roles, strings.TrimSuffix(e.Name(), filepath.Ext(e.Name())))
			}
		}
	}
	sort.Strings(roles)
	hasA := containsAny(roles, "test-a", "usera", "a")
	hasB := containsAny(roles, "test-b", "userb", "b")
	var b strings.Builder
	b.WriteString("## Auth readiness (sessions = user input, fake nahi)\n\n")
	if !have {
		b.WriteString("- auth-surface.json not recorded is run me: auth coverage UNMEASURED, clean claim nahi.\n")
	} else {
		fmt.Fprintf(&b, "- live_sessions=%d; unauthenticated 401/403 raw=%d across %d distinct auth-surface pattern(s); IDOR plan entries=%d (own-objects a/b/no-session plan ready).\n",
			auth.LiveSessions, auth.RawUnauth, auth.DistinctPatterns, len(auth.IDORPlan))
	}
	if have && len(auth.Patterns) > 0 {
		cls := map[string]int{}
		for _, p := range auth.Patterns {
			cls[authPatternClass(p.Pattern)]++
		}
		fmt.Fprintf(&b, "- auth bucket classifier distinct patterns: api-like=%d static=%d page-or-waf=%d (static/WAF 403 auth surface nahi hai; asal API surface api-like count hai).\n", cls["api"], cls["static"], cls["page-or-waf"])
	}
	fmt.Fprintf(&b, "- session files present (role names only, values kabhi report me nahi): %s\n", orNone(strings.Join(roles, ", ")))
	if hasA && hasB {
		b.WriteString("- IDOR ready: test-a + test-b dono present; authenticated lane chal sakti hai (own accounts only).\n")
	} else {
		b.WriteString("- IDOR BLOCKED cannot-run:session (user input named): test-a/test-b dono chahiye. Setup: `shikari auth add --role test-a --paste` phir `shikari auth add --role test-b --paste`; ya proxy capture `shikari proxy --account test-a`; ya import `shikari idor --run-dir <dir> --import-session --account test-a --from <file>`. Session save hote hi agli hunt me auth lane auto-ready; is run me auth coverage 0% hai, authenticated surface NOT tested.\n")
	}
	return b.String()
}

func containsAny(list []string, wants ...string) bool {
	for _, v := range list {
		for _, w := range wants {
			if strings.EqualFold(v, w) {
				return true
			}
		}
	}
	return false
}

func orNone(s string) string {
	if strings.TrimSpace(s) == "" {
		return "none"
	}
	return s
}

type checkpointRow struct {
	Step   string `json:"step"`
	Item   string `json:"item"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

func budgetsMD(m *bundleModel) string {
	var b strings.Builder
	b.WriteString("## Budgets and checkpoints (kaunsi ghadi ne kya kaata)\n\n")
	rows := readJSONLines[checkpointRow](filepath.Join(m.RunDir, "checkpoints.jsonl"))
	if len(rows) == 0 {
		b.WriteString("- checkpoints.jsonl not recorded: budget hisaab UNMEASURED.\n")
	} else {
		latest := map[string]checkpointRow{}
		for _, r := range rows {
			latest[r.Step+"\x00"+r.Item] = r
		}
		byStatus := map[string]int{}
		failed := []string{}
		for _, r := range latest {
			byStatus[r.Status]++
			if r.Status == "failed" || r.Status == "degraded" || r.Status == "timeout" {
				failed = append(failed, fmt.Sprintf("%s/%s=%s (%s)", r.Step, r.Item, r.Status, oneLine(r.Detail, 160)))
			}
		}
		sort.Strings(failed)
		parts := []string{}
		for k, v := range byStatus {
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
		sort.Strings(parts)
		fmt.Fprintf(&b, "- checkpoints distinct step/item=%d (raw rows=%d): %s. Failed/degraded/timeout distinct=%d, har ek named neeche; ye coverage holes hain, clean nahi.\n",
			len(latest), len(rows), strings.Join(parts, ", "), len(failed))
		for _, f := range failed {
			b.WriteString("  - " + f + "\n")
		}
	}
	b.WriteString("- Budget niyam: discover clock inventory-seed ke baad start (pre-crawl essential crawl/JS nahi kha sakta); nuclei normal 5m/aggressive 15m hard cap, -o file growth hi progress saboot, 0-byte lambi run degraded-empty; dalfox version/help probe ran nahi gina jata; payloads/sqli-deep watchdog stall par partial results rakhta hai aur remaining points named skip; external phase core hunters ke baad, budget khatm = named starved, ran-clean kabhi nahi.\n")
	return b.String()
}

func wslToolErrorsMD(m *bundleModel) string {
	var b strings.Builder
	b.WriteString("## WSL and tool errors (missing != clean)\n\n")
	wsl, errs := []string{}, []string{}
	for _, r := range m.Registry {
		low := strings.ToLower(r.Reason + " " + r.NamedState)
		if strings.Contains(low, "wsl") || strings.Contains(low, "linux-only") {
			wsl = append(wsl, r.ID)
		}
		if r.Status == "failed" || r.Status == "timeout" {
			errs = append(errs, fmt.Sprintf("%s=%s (%s)", r.ID, r.Status, oneLine(r.Reason, 140)))
		}
	}
	sort.Strings(wsl)
	sort.Strings(errs)
	fmt.Fprintf(&b, "- WSL/linux-only missing distinct=%d: %s. Ye tools is run me NAHI chale; unki surface uncovered hai. Raasta: WSL install (`wsl --install`) phir `shikari tools install` linux pack, ya Windows-native fallback jahan wired hai (webanalyze fingerprint). massdns bhi isi class me hai jab WSL absent ho.\n",
		len(wsl), orNone(strings.Join(wsl, ", ")))
	fmt.Fprintf(&b, "- failed/timeout distinct=%d: %s\n", len(errs), orNone(strings.Join(errs, "; ")))
	b.WriteString("- subEX panic BLOCKED:tool-panic named hota hai (upstream empty page), alternate subdomain sources union chalta hai; whatweb/webanalyze/sourcemapper/page-fetch errors row par stderr excerpt + raw/status link ke saath dikhte hain, webanalyze technologies.json missing = BLOCKED:dep-missing named, 0 tech claim kabhi nahi.\n")
	return b.String()
}

func secretProofMD(m *bundleModel) string {
	var b strings.Builder
	b.WriteString("## Secret-output proof (suppressed, par verifiable)\n\n")
	n := 0
	for _, r := range m.Registry {
		ex, _ := toolOutputExcerpt(m, r)
		if strings.Contains(ex, "[suppressed") {
			n++
			fmt.Fprintf(&b, "- %s: %s\n", r.ID, ex)
		}
	}
	if n == 0 {
		b.WriteString("- Is run me koi suppressed secret-tool output nahi (jsluice/msf/trufflehog class); jo chala uska excerpt upar registry rows me hai.\n")
	}
	b.WriteString("- Niyam: secret-bearing output ke values journal/report/PDF me kabhi nahi; proof = sha256 hash + byte/line count + detector-type counts (type naam sirf, value nahi). Verify raasta: raw artifact local session me hash match karo; secret ko third-party par verify karna banned hai (trufflehog --no-verification permanent).\n")
	return b.String()
}

func validationChainsMD(m *bundleModel) string {
	var b strings.Builder
	b.WriteString("## Validation and chains (conservative hisaab)\n\n")
	// Ek split source: rejectedSplit (origin-based), yahi
	// coverage/counts/report.md bolte hain. Pehle yaha apna
	// severity/title approx tha -- teesra hisaab.
	hard, info := rejectedSplit(m.Rejected)
	fmt.Fprintf(&b, "- candidate partitions distinct: confirmed=%d unconfirmed=%d rejected=%d (info-advisory %d, hard %d) needs-review=%d. Info downgrade ka matlab exploitable nahi; needs-review matlab saboot adhoora, clean bhi nahi.\n",
		len(m.Findings), len(m.Candidates), len(m.Rejected), info, hard, len(m.NeedsReview))
	tiers := map[string]int{}
	for _, rows := range [][]bundleFinding{m.Candidates, m.Rejected, m.NeedsReview} {
		for _, c := range rows {
			tiers[candidateTier(c)]++
		}
	}
	fmt.Fprintf(&b, "- candidate tier (severity se alag): note=%d lead=%d candidate=%d. Info-but-testable lead bina probe mare nahi jayega: needs-review probe plan neeche.\n", tiers["note"], tiers["lead"], tiers["candidate"])
	for _, c := range m.NeedsReview {
		fmt.Fprintf(&b, "  - needs-review probe plan: %s %s -- safe re-probe (own account, read-only GET, baseline+control) se verdict; bina probe ke confirm/reject dono nahi.\n",
			c.ID, oneLine(c.Title, 100))
	}
	chains := hunters.Chains()
	hops := 0
	for _, ch := range chains {
		hops += len(ch.Steps)
	}
	fmt.Fprintf(&b, "- chains distinct=%d hops=%d: har chain ka pehla hop + entry predicate named neeche; entry saboot absent = blocked:no-probe (probe plan hai, chain claim nahi). Chain impact sirf tab jab har hop confirmed ho.\n", len(chains), hops)
	for _, ch := range chains {
		first := ""
		if len(ch.Steps) > 0 {
			first = ch.Steps[0].Hunter + "/" + ch.Steps[0].ID
		}
		fmt.Fprintf(&b, "  - %s entries=%s first-hop=%s\n", ch.ID, strings.Join(ch.Entries, ","), first)
	}
	return b.String()
}

func fiveIssueSectionsMD(m *bundleModel) string {
	return authReadinessMD(m) + "\n" + budgetsMD(m) + "\n" + wslToolErrorsMD(m) + "\n" +
		secretProofMD(m) + "\n" + validationChainsMD(m) + "\n"
}

func oneLine(s string, cap int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > cap {
		return s[:cap] + "..."
	}
	return s
}

func readJSONLines[T any](path string) []T {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []T
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var v T
		if json.Unmarshal([]byte(line), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

// authPatternClass: static/WAF/API alag (research: 599 patterns
// me asal API-like sirf 18, static 533, avatar 61%).
func authPatternClass(pattern string) string {
	low := strings.ToLower(pattern)
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".svg", ".ico", ".woff", ".map", "/static/", "/assets/", "avatar"} {
		if strings.Contains(low, ext) {
			return "static"
		}
	}
	if strings.Contains(low, "/api/") || strings.Contains(low, "/v1/") || strings.Contains(low, "/v2/") || strings.Contains(low, "graphql") {
		return "api"
	}
	return "page-or-waf"
}

// candidateTier: severity se alag tier (note/lead/candidate).
func candidateTier(c bundleFinding) string {
	low := strings.ToLower(c.Severity + " " + c.Title + " " + c.Module)
	if c.Status == "confirmed" {
		return "candidate"
	}
	for _, k := range []string{"ssrf", "sqli", "xss", "idor", "rce", "auth", "redirect", "upload", "xxe", "ssti"} {
		if strings.Contains(low, k) {
			return "lead"
		}
	}
	if strings.Contains(low, "info") || strings.Contains(low, "header") || strings.Contains(low, "banner") || strings.Contains(low, "presence") {
		return "note"
	}
	return "lead"
}
