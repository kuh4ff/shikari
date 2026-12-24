package core

import "strings"

// Diff summarises the difference between a baseline and a mutated
// response. A finding is never "status 200"; it is a meaningful diff
// (different data, different fields, different length beyond noise).
type Diff struct {
	StatusChanged  bool
	BaselineStatus int
	MutatedStatus  int
	LengthDelta    int
	AddedLines     []string
	RemovedLines   []string
	Score          int // 0 = identical, higher = more different
}

// ComputeDiff compares two response bodies line by line.
func ComputeDiff(baseline, mutated *Result) Diff {
	d := Diff{
		BaselineStatus: baseline.Status,
		MutatedStatus:  mutated.Status,
		StatusChanged:  baseline.Status != mutated.Status,
		LengthDelta:    mutated.BodyLength - baseline.BodyLength,
	}
	if d.StatusChanged {
		d.Score += 10
	}
	if d.LengthDelta < 0 {
		d.LengthDelta = -d.LengthDelta
	}
	if d.LengthDelta > 100 {
		d.Score += 5
	}
	baseLines := lineSet(baseline.Body)
	for _, ln := range strings.Split(mutated.Body, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if !baseLines[ln] {
			d.AddedLines = append(d.AddedLines, ln)
		}
	}
	mutLines := lineSet(mutated.Body)
	for _, ln := range strings.Split(baseline.Body, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if !mutLines[ln] {
			d.RemovedLines = append(d.RemovedLines, ln)
		}
	}
	if len(d.AddedLines) > 0 {
		d.Score += 5
	}
	return d
}

func lineSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, ln := range strings.Split(s, "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			m[ln] = true
		}
	}
	return m
}
