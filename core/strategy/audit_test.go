package strategy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"shikari/tools"
)

func TestWriteStrategyRecord(t *testing.T) {
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	eng, err := NewEngine(profs, nil, nil, "", 0)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	ctx := InvocationContext{Tool: "nuclei", Phase: "hunt", Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0}
	s, err := eng.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	dir := t.TempDir()
	if err := WriteStrategyRecord(dir, s, ctx, "confirmed"); err != nil {
		t.Fatalf("WriteStrategyRecord: %v", err)
	}
	ctx2 := ctx
	ctx2.Index = 1
	s2, err := eng.Select("nuclei", ctx2)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if err := WriteStrategyRecord(dir, s2, ctx2, "empty"); err != nil {
		t.Fatalf("WriteStrategyRecord (2nd): %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("read strategy.json: %v", err)
	}
	var records []strategyAuditRecord
	if err := json.Unmarshal(data, &records); err != nil {
		t.Fatalf("strategy.json unparsable: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("strategy.json has %d records, want 2", len(records))
	}
	if records[0].Tool != "nuclei" || records[0].Target != "hostinger.com" ||
		records[0].TargetType != "e-commerce" || records[0].Index != 0 ||
		records[0].Outcome != "confirmed" || records[0].Seed != s.Seed ||
		len(records[0].Variants) == 0 || len(records[0].Argv) == 0 ||
		records[0].RecordedUTC == "" {
		t.Fatalf("first record wrong: %+v", records[0])
	}
	if records[1].Index != 1 || records[1].Outcome != "empty" {
		t.Fatalf("second record wrong: %+v", records[1])
	}
	// A bad outcome is refused loudly.
	if err := WriteStrategyRecord(dir, s, ctx, "bogus"); err == nil {
		t.Errorf("bad outcome passed")
	}
	// A malformed existing file is an error, never silently
	// overwritten.
	if err := os.WriteFile(filepath.Join(dir, "strategy.json"), []byte("{bad"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteStrategyRecord(dir, s, ctx, "confirmed"); err == nil {
		t.Errorf("malformed strategy.json passed")
	}
}
