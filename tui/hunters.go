// Hunter brains board (plan/84): every hunter in hunters/brains.json
// with its live verdict from the event stream. A brain is done
// (N candidates), skipped (with its exact reason), running, or not
// run in this hunt. Module events (a01, bugclasses, pack-live...)
// match brains by id, slug or module; anything else is noise the
// board never shows as a hunter.
package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"shikari/core/events"
	corehunters "shikari/core/hunters"
)

// hunterBrain is one registry entry from hunters/brains.json.
// Only the fields the registry actually records are shown in the
// inspector (plan/86 Phase 2): ceiling, CWE, mode, summary,
// steps, payload generator/mutation, validation method/control and
// skip reasons. A field the registry does not record renders as
// "not recorded in registry", never invented. Payloads.Generator
// is a *string because the registry writes null for hunters with
// no payloads.
type hunterBrain struct {
	ID       string   `json:"id"`
	Slug     string   `json:"slug"`
	Name     string   `json:"name"`
	Module   string   `json:"module"`
	Family   string   `json:"family"`
	CWE      string   `json:"cwe"`
	Ceiling  string   `json:"ceiling"`
	Mode     string   `json:"mode"`
	Summary  string   `json:"summary"`
	Steps    []string `json:"steps"`
	Payloads struct {
		Generator     *string  `json:"generator"`
		Encodings     []string `json:"encodings"`
		Mutation      string   `json:"mutation"`
		DetectorWired bool     `json:"detector_wired"`
	} `json:"payloads"`
	Validation struct {
		Method  string `json:"method"`
		Control string `json:"control"`
	} `json:"validation"`
	Skips []struct {
		Code   string `json:"code"`
		Reason string `json:"reason"`
	} `json:"skips"`
}

type hunterRow struct {
	id     string
	slug   string
	name   string
	status string // done / skipped / running / not run
	detail string
	cands  int
}

// moduleSlugs are hunt-module event Items that are NOT hunters: the
// board matches events to brains by id/slug/module, and these module
// names never become extra rows.
var moduleSlugs = map[string]bool{
	"a01": true, "a05": true, "h02": true, "h05": true, "h06": true,
	"h08": true, "h16_clientside": true, "pack-live": true,
	"pack-inventory": true, "ai-pack": true, "share-link": true,
	"bugclasses": true, "psw": true,
}

func resolveBrainsPath() string {
	if p := os.Getenv("SHIKARI_BRAINS"); p != "" {
		return p
	}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, cand := range []string{
			filepath.Join(dir, "..", "hunters", "brains.json"),
			filepath.Join(dir, "..", "shikari-src", "hunters", "brains.json"),
			filepath.Join(dir, "..", "..", "shikari-src", "hunters", "brains.json"),
		} {
			if _, err := os.Stat(cand); err == nil {
				return cand
			}
		}
	}
	if _, err := os.Stat("hunters/brains.json"); err == nil {
		return "hunters/brains.json"
	}
	return ""
}

// loadHunterRegistry loads the hunter board registry. A disk
// brains.json wins when found (SHIKARI_BRAINS env first, then
// the exe-relative/cwd candidates - the update/dev override);
// otherwise the embedded registry (core/hunters LoadEmbedded)
// is the fallback, so an installed exe alone on PATH still
// shows all 122 hunters instead of an empty board (P1-3/B6).
// A disk file that exists but does not parse falls through to
// embedded rather than blanking the board.
func loadHunterRegistry() []hunterBrain {
	if p := resolveBrainsPath(); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			var doc struct {
				Hunters []hunterBrain `json:"hunters"`
			}
			if json.Unmarshal(data, &doc) == nil && len(doc.Hunters) > 0 {
				return doc.Hunters
			}
		}
	}
	reg, err := corehunters.LoadEmbedded()
	if err != nil || reg == nil {
		return nil
	}
	out := make([]hunterBrain, 0, len(reg.Hunters))
	for _, b := range reg.Hunters {
		hb := hunterBrain{
			ID: b.ID, Slug: b.Slug, Name: b.Name, Module: b.Module,
			Family: b.Family, CWE: b.CWE, Ceiling: b.Ceiling,
			Mode: b.Mode, Summary: b.Summary, Steps: b.Steps,
		}
		hb.Payloads.Encodings = b.Payloads.Encodings
		hb.Payloads.Mutation = b.Payloads.Mutation
		hb.Payloads.DetectorWired = b.Payloads.DetectorWired
		if b.Payloads.Generator != "" {
			g := b.Payloads.Generator
			hb.Payloads.Generator = &g
		}
		hb.Validation.Method = b.Validation.Method
		hb.Validation.Control = b.Validation.Control
		for _, sk := range b.Skips {
			hb.Skips = append(hb.Skips, struct {
				Code   string `json:"code"`
				Reason string `json:"reason"`
			}{Code: sk.Code, Reason: sk.Reason})
		}
		out = append(out, hb)
	}
	return out
}

func rowFromEvent(b hunterBrain, ev events.Event) hunterRow {
	row := hunterRow{id: b.ID, slug: b.Slug, name: b.Name, detail: ev.Detail}
	switch ev.Verdict {
	case "skipped":
		row.status = "skipped"
	case "failed", "error":
		row.status = "failed"
	default:
		row.status = "done"
	}
	// Detail is "N new candidate(s)" (optionally + " - reason").
	if n, ok := parseCandCount(ev.Detail); ok {
		row.cands = n
	}
	return row
}

func parseCandCount(detail string) (int, bool) {
	var n int
	if _, err := fmt.Sscanf(detail, "%d new candidate(s)", &n); err == nil {
		return n, true
	}
	return 0, false
}

// hunterRows builds the board: one row per registered brain (file
// order), status from the latest hunter_done event matching the brain
// by id, slug or module; a hunter_start without a done means running;
// no event means not run in this hunt. Event Items that match no
// brain and are not module slugs become extra rows (unregistered
// hunter ids), sorted by id so the board is stable.
func (m *LiveModel) hunterRows() []hunterRow {
	rows := make([]hunterRow, 0, len(m.hunterReg)+4)
	for _, b := range m.hunterReg {
		row := hunterRow{id: b.ID, slug: b.Slug, name: b.Name, status: "not run", detail: "not run in this hunt"}
		if ev, ok := m.evHunter[b.ID]; ok {
			row = rowFromEvent(b, ev)
		} else if ev, ok := m.evHunter[b.Slug]; ok {
			row = rowFromEvent(b, ev)
		} else if b.Module != "" {
			if ev, ok := m.evHunter[b.Module]; ok {
				row = rowFromEvent(b, ev)
			}
		}
		if row.status == "not run" {
			if m.evHunterStart[b.ID] || m.evHunterStart[b.Slug] || (b.Module != "" && m.evHunterStart[b.Module]) {
				row.status = "running"
				row.detail = "running"
				if m.sum.RunDead {
					row.status = "interrupted"
					row.detail = "interrupted - hunt process died mid-run"
				}
			}
		}
		rows = append(rows, row)
	}
	var extras []hunterRow
	for item, ev := range m.evHunter {
		if moduleSlugs[item] {
			continue
		}
		known := false
		for _, b := range m.hunterReg {
			if item == b.ID || item == b.Slug || item == b.Module {
				known = true
				break
			}
		}
		if !known {
			extras = append(extras, rowFromEvent(hunterBrain{ID: item, Slug: item, Name: item + " (unregistered)"}, ev))
		}
	}
	sort.Slice(extras, func(i, j int) bool { return extras[i].id < extras[j].id })
	return append(rows, extras...)
}

// hunterRowLine renders one hunter row. Loading ≠ empty ≠ error
// (brief §2, k9s rule): a running hunter shows the shared MiniDot
// spinner frame (it animates on the 100ms tick), a hunter that
// hasn't run shows "○ not run", a done hunter with zero results
// shows "0 new candidate(s)" (never blank), a skipped hunter its
// exact reason. The mark is a method so the running row can read
// the live spinner frame.
func (m LiveModel) hunterRowLine(r hunterRow) string {
	mark := "\u2713"
	switch r.status {
	case "failed", "interrupted":
		mark = "\u2717"
	case "skipped":
		mark = "\u2014"
	case "running":
		mark = m.animSpinner(r.id)
	case "not run":
		mark = "\u25cb"
	}
	if r.cands > 0 {
		return fmt.Sprintf("%s %s %s - %d candidate(s)", mark, r.id, r.name, r.cands)
	}
	return fmt.Sprintf("%s %s %s - %s", mark, r.id, r.name, r.detail)
}
