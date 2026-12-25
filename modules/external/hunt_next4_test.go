package external

import (
	"testing"

	"shikari/core"
)

// Hunt-next4: percent-encoded [PAYLOAD] bhi placeholder hai
// (twin EV-H16D-001 shape). Bina placeholder ab bhi skip.
func TestHuntNext4EncodedPayloadPlaceholder(t *testing.T) {
	cd := core.Candidate{
		ID: "EV-H16D-001", Module: "h16_payload",
		URL:   "http://127.0.0.1:12787/page-style?style=%5BPAYLOAD%5D",
		Proof: "param=style kind=query scenario=reflected",
	}
	u, param, why := kxssTargetFromCandidate(cd)
	if why != "" || param != "style" || u != "http://127.0.0.1:12787/page-style?style=1" {
		t.Fatalf("kxss rebuild u=%q param=%q why=%q", u, param, why)
	}
	sqli := core.Candidate{
		ID: "EV-SQLI-001", Module: "inj_sqli",
		URL:   "http://127.0.0.1:12787/api/search?q=%5bpayload%5d",
		Proof: "param=q kind=query",
	}
	// Gate sacred: sqlmap encoded placeholder par ab bhi
	// skip (payloads-only par exploit-class confirmer nahi).
	if _, why := sqlmapTargetFromCandidate(sqli); why == "" {
		t.Fatal("sqlmap encoded placeholder par rebuild nahi hona chahiye (gate)")
	}
	bare := core.Candidate{
		URL:   "http://127.0.0.1:12787/api/search?q=1",
		Proof: "param=q kind=query",
	}
	if _, _, why := kxssTargetFromCandidate(bare); why == "" {
		t.Fatal("bina placeholder kxss rebuild nahi hona chahiye")
	}
	if _, why := sqlmapTargetFromCandidate(bare); why == "" {
		t.Fatal("bina placeholder sqlmap rebuild nahi hona chahiye")
	}
}
