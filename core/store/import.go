package store

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"

	"shikari/core"
	"shikari/discovery"
)

// ImportResult counts what Import loaded from a JSON run directory.
type ImportResult struct {
	Dir        string   `json:"dir"`
	Targets    int      `json:"targets"`
	Endpoints  int      `json:"endpoints"`
	Candidates int      `json:"candidates"`
	Findings   int      `json:"findings"`
	Runs       int      `json:"runs"`
	Missing    []string `json:"missing"` // files that were absent (not an error)
}

// autoSummaryFile mirrors auto.go's autoSummary shape (kept local so
// the store does not depend on package main).
type autoSummaryFile struct {
	Started string `json:"started"`
	Targets []struct {
		Target     string `json:"target"`
		Slug       string `json:"slug"`
		Status     string `json:"status"`
		Endpoints  int    `json:"endpoints"`
		Candidates int    `json:"candidates"`
		Confirmed  int    `json:"confirmed"`
		Rejected   int    `json:"rejected"`
		DurationMS int64  `json:"duration_ms"`
		AI         string `json:"ai"`
		Started    string `json:"started"`
		Finished   string `json:"finished"`
	} `json:"targets"`
}

// targetOf derives the target host for a candidate/finding URL when no
// inventory was imported. Falls back to "unknown".
func targetOf(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return "unknown"
}

// Import loads a run directory's JSON exports into the store:
//
//   - inventory.json  -> target + endpoints
//   - candidates.json -> candidates
//   - findings.json   -> findings (no evidence: evidence/ files are
//     per-candidate text and are NOT parsed; evidence is recorded by
//     the validate step at write time)
//   - auto-summary.json -> one run per target row (kind "auto")
//
// The JSON files are only read, never modified or deleted. Missing
// files are reported in Result.Missing, not treated as an error — a
// directory may legitimately hold only some outputs (e.g. a hunt-only
// dir has no findings.json yet). Import is idempotent: re-running it
// upserts the same rows.
func (s *Store) Import(dir, source string) (*ImportResult, error) {
	res := &ImportResult{Dir: dir, Missing: []string{}}
	target := ""

	// inventory.json first: it names the target the other files belong to.
	if data, err := os.ReadFile(filepath.Join(dir, "inventory.json")); err == nil {
		var inv discovery.Inventory
		if err := json.Unmarshal(data, &inv); err != nil {
			return res, fmt.Errorf("import inventory.json: %w", err)
		}
		target = inv.Target
		if target != "" {
			if err := s.RecordTarget(target, source); err != nil {
				return res, err
			}
			res.Targets++
		}
		if err := s.RecordEndpoints(target, inv.Endpoints, source); err != nil {
			return res, err
		}
		res.Endpoints = len(inv.Endpoints)
	} else if os.IsNotExist(err) {
		res.Missing = append(res.Missing, "inventory.json")
	} else {
		return res, err
	}

	readCandidates := func(name string) ([]core.Candidate, error) {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if os.IsNotExist(err) {
				res.Missing = append(res.Missing, name)
				return nil, nil
			}
			return nil, err
		}
		var out []core.Candidate
		if err := json.Unmarshal(data, &out); err != nil {
			return nil, fmt.Errorf("import %s: %w", name, err)
		}
		return out, nil
	}

	if cands, err := readCandidates("candidates.json"); err != nil {
		return res, err
	} else {
		for _, c := range cands {
			t := target
			if t == "" {
				t = targetOf(c.URL)
			}
			if err := s.RecordCandidate(t, c, source); err != nil {
				return res, err
			}
			res.Candidates++
		}
	}

	if findings, err := readCandidates("findings.json"); err != nil {
		return res, err
	} else {
		for _, c := range findings {
			t := target
			if t == "" {
				t = targetOf(c.URL)
			}
			if err := s.RecordFinding(t, c, Evidence{}, source); err != nil {
				return res, err
			}
			res.Findings++
		}
	}

	if data, err := os.ReadFile(filepath.Join(dir, "auto-summary.json")); err == nil {
		var sum autoSummaryFile
		if err := json.Unmarshal(data, &sum); err != nil {
			return res, fmt.Errorf("import auto-summary.json: %w", err)
		}
		for _, t := range sum.Targets {
			r := Run{
				ID:         "auto-" + t.Slug + "-" + t.Started,
				Kind:       "auto",
				Target:     t.Target,
				Started:    t.Started,
				Finished:   t.Finished,
				Status:     t.Status,
				Endpoints:  t.Endpoints,
				Candidates: t.Candidates,
				Confirmed:  t.Confirmed,
				Rejected:   t.Rejected,
				Note:       "ai: " + t.AI,
				Source:     source,
			}
			if r.Target == "" {
				r.Target = t.Slug
			}
			if err := s.RecordRun(r); err != nil {
				return res, err
			}
			res.Runs++
		}
	} else if os.IsNotExist(err) {
		res.Missing = append(res.Missing, "auto-summary.json")
	} else {
		return res, err
	}
	return res, nil
}
