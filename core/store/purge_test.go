package store

import (
	"testing"

	"shikari/core"
)

// Plan/81: RecordFinding refuses a labelled candidate, and
// PurgeLabelledFindings removes stale labelled rows that an
// older validate wrote (the 14 EV-H16 echoes).
func TestRecordFindingRefusesLabelled(t *testing.T) {
	s, _ := tempStore(t)
	h16 := core.Candidate{
		ID: "EV-H16-001", Module: "h16_payload",
		Title: "Reflected input: parameter value appears verbatim in the response (candidate)",
		URL:   "https://kuashal.tech/contact", Severity: "Medium", Confidence: "Low",
		OWASP: "OWASP:2025 A03", CWE: "CWE-79",
		Proof: "Reflection is not exploitation: confirm the sink/context with a live DOM check before reporting.",
	}
	if err := s.RecordFinding("kuashal.tech", h16, Evidence{}, "cli"); err == nil {
		t.Fatal("RecordFinding must refuse a labelled candidate")
	}
	c, err := s.Counts()
	if err != nil || c.Findings != 0 {
		t.Fatalf("refused row must not be stored: counts %+v, err %v", c, err)
	}
	// A genuine finding still records.
	if err := s.RecordFinding("example.test", sampleCandidate("F-1", "a01_access", "High"), Evidence{}, "cli"); err != nil {
		t.Fatalf("genuine finding must record: %v", err)
	}
}

func TestPurgeLabelledFindings(t *testing.T) {
	s, _ := tempStore(t)
	// Seed a stale labelled row directly (bypassing the guard,
	// the way the old validate wrote it) plus a genuine one.
	h16 := core.Candidate{
		ID: "EV-H16-001", Module: "h16_payload",
		Title: "Reflected input: parameter value appears verbatim in the response (candidate)",
		URL:   "https://kuashal.tech/contact", Severity: "Medium", Confidence: "Low",
		OWASP: "OWASP:2025 A03", CWE: "CWE-79",
		Proof: "Reflection is not exploitation.",
	}
	if _, err := s.db.Exec(
		`INSERT INTO findings(id, target_id, module, title, url, severity, confidence, owasp, cwe, proof, source, recorded_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h16.ID, "kuashal.tech", h16.Module, h16.Title, h16.URL, h16.Severity, h16.Confidence,
		h16.OWASP, h16.CWE, h16.Proof, "cli", "2026-11-23T00:00:00Z"); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := s.db.Exec(
		`INSERT INTO evidence(finding_id, request, response, diff, recorded_at) VALUES(?, ?, ?, ?, ?)`,
		h16.ID, "", "", "notes", "2026-11-23T00:00:00Z"); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	if err := s.RecordFinding("example.test", sampleCandidate("F-1", "a01_access", "High"), Evidence{Diff: "d"}, "cli"); err != nil {
		t.Fatalf("genuine finding must record: %v", err)
	}
	ids, err := s.PurgeLabelledFindings()
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if len(ids) != 1 || ids[0] != "EV-H16-001" {
		t.Fatalf("purge must remove exactly the H16 row, got %v", ids)
	}
	c, err := s.Counts()
	if err != nil || c.Findings != 1 || c.Evidence != 1 {
		t.Fatalf("after purge: findings=1 (genuine), evidence=1, got %+v", c)
	}
	// Second purge is a no-op.
	ids, err = s.PurgeLabelledFindings()
	if err != nil || len(ids) != 0 {
		t.Fatalf("second purge must be a no-op, got %v, %v", ids, err)
	}
}
