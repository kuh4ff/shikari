package discovery

import (
	"strings"
	"time"
)

// Coverage is the canonical coverage metric (see plan/08-SCORING-REPORT.md
// §4). It is printed on page one of every report. A zero is reported
// as zero, never hidden.
//
// EndpointsFound is the headline endpoint count: app routes + API
// routes. Static assets (bundle chunks, images, fonts — see
// EndpointKind) are NOT endpoints: they stay in inventory.json as
// rows, counted in EndpointsTotal/StaticAssets, but excluded from
// EndpointsFound (plan/50: the 36-row kuashal.tech inventory held
// 20 chunk rows, so the honest count was 16, not 36).
type Coverage struct {
	Generated       string `json:"generated"`
	EndpointsFound  int    `json:"endpoints_found"`
	EndpointsTotal  int    `json:"endpoints_total"`
	StaticAssets    int    `json:"static_assets"`
	EndpointsTested int    `json:"endpoints_tested"`
	ParamsFound     int    `json:"params_found"`
	FormsFound      int    `json:"forms_found"`
	RolesMeasured   int    `json:"roles_measured"`
	ToolsRun        int    `json:"tools_run"`
	ToolsMissing    int    `json:"tools_missing"`
	Skipped         string `json:"skipped,omitempty"`
}

// ComputeCoverage builds coverage from an inventory and tool statuses.
// EndpointsTested is 0 at discover time; hunt/validate update it
// (cmdReport refreshes it from role_matrix.json).
func ComputeCoverage(inv Inventory, tools []ToolStatus) Coverage {
	// Distinct counts (next-wave A): the same param on the same
	// host+method+path found by three tools is ONE param, not
	// three -- row sums inflated coverage exactly like event
	// totals inflate finding counts.
	paramSeen := map[string]bool{}
	formSeen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		base := strings.ToLower(ep.Subdomain) + " " + strings.ToUpper(ep.Method) + " " + ep.Path
		for _, prm := range ep.Params {
			paramSeen[base+"?"+prm] = true
		}
		for _, f := range ep.Forms {
			formSeen[base+" form "+strings.ToUpper(f.Method)+" "+f.Action] = true
		}
	}
	params, forms := len(paramSeen), len(formSeen)
	ran, missing := 0, 0
	var skippedNotes []string
	seenSkip := map[string]bool{}
	for _, t := range tools {
		if t.Ran {
			ran++
		} else {
			missing++
			// Lane C: the BLOCKED/missing reason must reach
			// coverage.json + report, not die as reason
			// "skipped" (amass BLOCKED note, 19 Dec). Distinct
			// tool+note rows only, capped.
			if t.Note != "" && !seenSkip[t.Tool+"|"+t.Note] {
				seenSkip[t.Tool+"|"+t.Note] = true
				skippedNotes = append(skippedNotes, t.Tool+": "+t.Note)
			}
		}
	}
	skipped := strings.Join(skippedNotes, "; ")
	if len(skipped) > 4000 {
		skipped = skipped[:4000]
	}
	nonStatic, total, static := inv.EndpointCounts()
	return Coverage{
		Generated:      time.Now().UTC().Format(time.RFC3339),
		EndpointsFound: nonStatic,
		EndpointsTotal: total,
		StaticAssets:   static,
		ParamsFound:    params,
		FormsFound:     forms,
		// Guest baseline is measured only when there is a surface
		// to measure; an empty inventory measured zero roles.
		// refreshCoverage overwrites this from role_matrix.json.
		RolesMeasured: rolesAtDiscover(nonStatic),
		ToolsRun:      ran,
		ToolsMissing:  missing,
		Skipped:       skipped,
	}
}

func rolesAtDiscover(nonStatic int) int {
	if nonStatic > 0 {
		return 1
	}
	return 0
}

// Summary renders the one-line coverage string for reports.
func (c Coverage) Summary() string {
	s := "endpoints found: " + itoa(c.EndpointsFound)
	if c.StaticAssets > 0 {
		s += " (" + itoa(c.EndpointsTotal) + " rows incl. " + itoa(c.StaticAssets) + " static assets)"
	}
	return s +
		" | endpoints tested: " + itoa(c.EndpointsTested) +
		" | params found: " + itoa(c.ParamsFound) +
		" | forms found: " + itoa(c.FormsFound) +
		" | roles measured: " + itoa(c.RolesMeasured) +
		" | tools run: " + itoa(c.ToolsRun) + ", missing: " + itoa(c.ToolsMissing)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}
