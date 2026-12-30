package oast

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// NEXT143: purana JSONL bina chain field ke parse hota rahe.
func TestOASTRecordOldJSONLParsesWithoutChainFields(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := `{"token":"s1-old","class":"ssrf","hunter":"H07","endpoint":"https://lab.example/fetch","param":"url","status":"pending"}` + "\n"
	if err := os.WriteFile(StorePath(home), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	recs, err := LoadRecords(home)
	if err != nil || len(recs) != 1 {
		t.Fatalf("purana JSONL parse fail: %v %+v", err, recs)
	}
	if recs[0].ChainID != "" || recs[0].StepID != "" || recs[0].RunDir != "" {
		t.Fatalf("khaali chain field ghade gaye: %+v", recs[0])
	}
	// Naya record round-trip: pehchan Record me, token opaque.
	rec := Record{Token: "b1-aaaa1111bbbb2222", Class: "blind-xss-fetch", Hunter: "h16_payload",
		ChainID: "chain.proto-pollution", StepID: "dom-xss-shape", RunDir: "run1", Status: "pending"}
	data, _ := json.Marshal(rec)
	var back Record
	if err := json.Unmarshal(data, &back); err != nil || back.ChainID != rec.ChainID || back.RunDir != "run1" {
		t.Fatalf("round-trip fail: %v %+v", err, back)
	}
}
