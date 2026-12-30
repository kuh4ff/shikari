package tui

// Fixwave lane D P1-5/P1-6: the chain screen and the 274-row
// registry accounting read the real backend artifacts.
//
//   - chains.json (run dir): chainLoopReport written by the
//     chain loop. Confirmed/evidenced hops (results[].HopStates)
//     render in their own section; queued next hops and the
//     PlanChains hypotheses stay labelled hypothesis, never
//     merged into confirmed. No file = BLOCKED note + hypotheses
//     only.
//   - registry-accounting.json (journal/ in the report bundle,
//     or run dir): every registry row accounted
//     ran/degraded-empty/skipped/blocked/failed/timeout/
//     not-applicable/no-record with its reason. Counts are
//     recomputed from rows (distinct row ids), never trusted
//     from the file's counts block alone; a mismatch is named.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// --- chains.json ---

type chainFileHop struct {
	ChainID string   `json:"chain_id"`
	StepID  string   `json:"step_id"`
	Hunter  string   `json:"hunter"`
	State   string   `json:"state"`
	Blocked []string `json:"blocked,omitempty"`
	Stop    string   `json:"stop,omitempty"`
}

type chainFileResult struct {
	ChainID       string            `json:"ChainID"`
	HopStates     map[string]string `json:"HopStates"`
	ImpactClaimed bool              `json:"ImpactClaimed"`
	Blocked       []string          `json:"Blocked"`
	Arrows        []string          `json:"Arrows"`
}

type chainFile struct {
	Generated              string `json:"generated"`
	Phase                  string `json:"phase"`
	Target                 string `json:"target"`
	DistinctHopsEvidenced  int    `json:"distinct_hops_evidenced"`
	DistinctHopsConfirmed  int    `json:"distinct_hops_confirmed"`
	DistinctNextHopsQueued int    `json:"distinct_next_hops_queued"`
	ImpactClaimed          int    `json:"impact_claimed"`
	Note                   string `json:"note"`
	Hosts                  []struct {
		Host     string            `json:"host"`
		Results  []chainFileResult `json:"results"`
		NextHops []chainFileHop    `json:"next_hops_queued"`
	} `json:"hosts"`
}

// ChainFileProjection is the chains.json read model.
type ChainFileProjection struct {
	Present       bool
	Path          string
	ConfirmedHops []string // "host chain step" distinct, state=confirmed
	EvidencedHops []string
	QueuedHops    []string // hypothesised/blocked next hops
	ImpactClaimed int
	Note          string
}

// LoadChainsFile reads <dir>/chains.json. Missing/corrupt =
// Present false (screen renders BLOCKED note), never invented.
func LoadChainsFile(dir string) ChainFileProjection {
	p := ChainFileProjection{Path: filepath.Join(dir, "chains.json")}
	data, err := os.ReadFile(p.Path)
	if err != nil {
		return p
	}
	var cf chainFile
	if json.Unmarshal(data, &cf) != nil {
		return p
	}
	p.Present = true
	p.ImpactClaimed = cf.ImpactClaimed
	p.Note = cf.Note
	seen := map[string]bool{}
	add := func(dst *[]string, line string) {
		if !seen[line] {
			seen[line] = true
			*dst = append(*dst, line)
		}
	}
	for _, h := range cf.Hosts {
		for _, r := range h.Results {
			steps := make([]string, 0, len(r.HopStates))
			for step := range r.HopStates {
				steps = append(steps, step)
			}
			sort.Strings(steps)
			for _, step := range steps {
				line := fmt.Sprintf("%s %s/%s", h.Host, r.ChainID, step)
				switch r.HopStates[step] {
				case "confirmed":
					add(&p.ConfirmedHops, line)
				case "evidenced":
					add(&p.EvidencedHops, line)
				}
			}
		}
		for _, hop := range h.NextHops {
			line := fmt.Sprintf("%s %s/%s via %s (%s)", h.Host, hop.ChainID, hop.StepID, hop.Hunter, hop.State)
			if len(hop.Blocked) > 0 {
				line += " blocked: " + strings.Join(hop.Blocked, ", ")
			}
			add(&p.QueuedHops, line)
		}
	}
	sort.Strings(p.ConfirmedHops)
	sort.Strings(p.EvidencedHops)
	sort.Strings(p.QueuedHops)
	return p
}

// ChainFileLines renders the confirmed section separately from
// hypotheses. hypothesisLines are the PlanChains lines.
func (p ChainFileProjection) ChainFileLines(hypothesisLines []string) []string {
	var lines []string
	if !p.Present {
		lines = append(lines, fmt.Sprintf(
			"[%s] chains.json not found in run dir - confirmed chain hops unknown, hypotheses below only (never findings)",
			LabelBlocked))
	} else {
		label := LabelDegraded
		if len(p.ConfirmedHops) > 0 {
			label = LabelOK
		}
		lines = append(lines, fmt.Sprintf(
			"[%s] chains.json: %d confirmed hop(s), %d evidenced, %d queued next hop(s), impact claimed %d (distinct host/chain/step)",
			label, len(p.ConfirmedHops), len(p.EvidencedHops), len(p.QueuedHops), p.ImpactClaimed))
		lines = append(lines, "confirmed hops (chains.json results):")
		if len(p.ConfirmedHops) == 0 {
			lines = append(lines, "  none confirmed - evidenced is not confirmed, queued is not probed")
		}
		for _, h := range p.ConfirmedHops {
			lines = append(lines, "  confirmed: "+h)
		}
		for _, h := range p.EvidencedHops {
			lines = append(lines, "  evidenced (not confirmed): "+h)
		}
		for _, h := range p.QueuedHops {
			lines = append(lines, "  queued next hop (hypothesis): "+h)
		}
	}
	lines = append(lines, "hypotheses (plan, never findings):")
	return append(lines, hypothesisLines...)
}

// --- registry-accounting.json ---

type accountingRow struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Module     string `json:"module,omitempty"`
	Status     string `json:"status"`
	Reason     string `json:"reason"`
	Runs       int    `json:"runs"`
	Candidates int    `json:"candidates"`
	Confirmed  int    `json:"confirmed"`
	Rejected   int    `json:"rejected"`
}

// AccountingProjection is the 274-row accounting read model.
type AccountingProjection struct {
	Present bool
	Path    string
	Rows    []accountingRow // distinct by kind/id, file order
	Counts  map[string]int  // status -> distinct rows, recomputed
	Tools   int
	Hunters int
}

// accountingPaths are where the bundle/run writers put the file.
func accountingPaths(dir string) []string {
	paths := []string{
		filepath.Join(dir, "journal", "registry-accounting.json"),
		filepath.Join(dir, "registry-accounting.json"),
		filepath.Join(dir, "report", "journal", "registry-accounting.json"),
	}
	if bundles, err := filepath.Glob(filepath.Join(dir, "reports-bundle", "*", "journal", "registry-accounting.json")); err == nil {
		sort.Strings(bundles)
		paths = append(paths, bundles...)
	}
	return paths
}

// LoadAccounting reads the first registry-accounting.json found.
func LoadAccounting(dir string) AccountingProjection {
	for _, path := range accountingPaths(dir) {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var doc struct {
			Rows []accountingRow `json:"rows"`
		}
		if json.Unmarshal(data, &doc) != nil || len(doc.Rows) == 0 {
			continue
		}
		p := AccountingProjection{Present: true, Path: path, Counts: map[string]int{}}
		seen := map[string]bool{}
		for _, r := range doc.Rows {
			key := r.Kind + "/" + r.ID
			if seen[key] {
				continue
			}
			seen[key] = true
			p.Rows = append(p.Rows, r)
			p.Counts[r.Status]++
			switch r.Kind {
			case "tool":
				p.Tools++
			case "hunter":
				p.Hunters++
			}
		}
		return p
	}
	return AccountingProjection{}
}

var accountingStatuses = []string{
	"ran", "degraded-empty", "skipped", "blocked", "failed",
	"timeout", "not-applicable", "no-record",
}

// accountingHeaderLabel binds the header label to the rows:
// OK only when every distinct row actually ran or is
// not-applicable (honest-final). Any degraded-empty, skipped,
// blocked, failed, timeout or no-record row, any status the
// screen does not know, or an empty row set is DEGRADED with
// the offending statuses named - never a blanket green over
// coverage that did not run.
func (p AccountingProjection) accountingHeaderLabel() (HonestLabel, string) {
	if len(p.Rows) == 0 {
		return LabelDegraded, "no rows loaded - coverage unknown, not zero"
	}
	known := map[string]bool{}
	for _, st := range accountingStatuses {
		known[st] = true
	}
	var bad []string
	for _, st := range accountingStatuses {
		if st == "ran" || st == "not-applicable" {
			continue
		}
		if p.Counts[st] > 0 {
			bad = append(bad, fmt.Sprintf("%s %d", st, p.Counts[st]))
		}
	}
	var unknown []string
	for st, n := range p.Counts {
		if !known[st] && n > 0 {
			unknown = append(unknown, fmt.Sprintf("unknown-status %q %d", st, n))
		}
	}
	sort.Strings(unknown)
	bad = append(bad, unknown...)
	if len(bad) > 0 {
		return LabelDegraded, "not clean: " + strings.Join(bad, ", ")
	}
	return LabelOK, ""
}

// AccountingLines renders distinct counts per status plus a
// reason drill: rows grouped by (status, reason) so 120
// no-record rows read as their distinct reasons, not a wall.
// maxDrill bounds drill lines; the remainder is counted.
func (p AccountingProjection) AccountingLines(maxDrill int) []string {
	if !p.Present {
		return []string{fmt.Sprintf(
			"[%s] registry accounting: no registry-accounting.json in run/bundle - 274-row coverage unknown, not zero (written into the report bundle journal/)",
			LabelBlocked)}
	}
	label, why := p.accountingHeaderLabel()
	parts := make([]string, 0, len(accountingStatuses))
	known := map[string]bool{}
	for _, st := range accountingStatuses {
		known[st] = true
		parts = append(parts, fmt.Sprintf("%s %d", st, p.Counts[st]))
	}
	// Unknown statuses are counted too, so the parts always
	// sum to the distinct row total instead of hiding rows.
	var unknown []string
	for st := range p.Counts {
		if !known[st] {
			unknown = append(unknown, st)
		}
	}
	sort.Strings(unknown)
	for _, st := range unknown {
		parts = append(parts, fmt.Sprintf("unknown-status %q %d", st, p.Counts[st]))
	}
	header := fmt.Sprintf(
		"[%s] registry accounting: %d rows distinct (%d tools + %d hunters): %s",
		label, len(p.Rows), p.Tools, p.Hunters, strings.Join(parts, ", "))
	if why != "" {
		header += " - " + why
	}
	lines := []string{header}
	// Reason drill grouped by status+reason, biggest first.
	type group struct {
		status, reason string
		ids            []string
	}
	groups := map[string]*group{}
	var order []*group
	for _, r := range p.Rows {
		if r.Status == "ran" {
			continue
		}
		key := r.Status + "\x00" + r.Reason
		g := groups[key]
		if g == nil {
			g = &group{status: r.Status, reason: r.Reason}
			groups[key] = g
			order = append(order, g)
		}
		g.ids = append(g.ids, r.ID)
	}
	sort.Slice(order, func(i, j int) bool {
		if len(order[i].ids) != len(order[j].ids) {
			return len(order[i].ids) > len(order[j].ids)
		}
		return order[i].status < order[j].status
	})
	if maxDrill <= 0 {
		maxDrill = 12
	}
	shown := 0
	for _, g := range order {
		if shown >= maxDrill {
			lines = append(lines, fmt.Sprintf("  ... %d more reason group(s) in registry-accounting.json", len(order)-shown))
			break
		}
		ids := g.ids
		suffix := ""
		if len(ids) > 6 {
			suffix = fmt.Sprintf(" +%d more", len(ids)-6)
			ids = ids[:6]
		}
		reason := g.reason
		if reason == "" {
			reason = "no reason recorded"
		}
		lines = append(lines, fmt.Sprintf("  %s x%d (%s%s): %s",
			g.status, len(g.ids), strings.Join(ids, ","), suffix, lane2Redact(reason)))
		shown++
	}
	return lines
}
