package external

import (
	"strings"
	"testing"

	"shikari/core"
)

// NEXT15: encoded placeholder ka reason sach, gate held waisa hi.
// Twin EV-NOSQL-001 URL me %5BPAYLOAD%5D tha aur reason bolta
// tha "no [PAYLOAD] placeholder" -- jhooth, aur user ko config
// fix ka galat action milta tha. Rebuild ab bhi nahi hoga
// (exploit-class gate sacred, hunt-next4 faisla parent ka);
// sirf wajah ka naam sahi hai.
func TestNext15EncodedPlaceholderReasonTruth(t *testing.T) {
	enc := core.Candidate{
		ID: "EV-NOSQL-001", Module: "inj_nosql",
		URL:   "http://127.0.0.1:12799/api/export.csv?q=%5BPAYLOAD%5D",
		Proof: "param=q kind=query scenario=error",
	}
	if _, why := sqlmapTargetFromCandidate(enc); !strings.Contains(why, "percent-encoded [PAYLOAD] placeholder") ||
		!strings.Contains(why, "held") {
		t.Fatalf("encoded placeholder why = %q, want percent-encoded + held (rebuild nahi, reason sach)", why)
	}
	lower := enc
	lower.URL = "http://127.0.0.1:12799/api/export.csv?q=%5bpayload%5d"
	if _, why := sqlmapTargetFromCandidate(lower); !strings.Contains(why, "percent-encoded") {
		t.Fatalf("lowercase encoded why = %q", why)
	}
	bare := enc
	bare.URL = "http://127.0.0.1:12799/api/export.csv?q=1"
	if _, why := sqlmapTargetFromCandidate(bare); why != "query URL has no [PAYLOAD] placeholder" {
		t.Fatalf("bare why = %q, want absent-placeholder sach", why)
	}
	literal := enc
	literal.URL = "http://127.0.0.1:12799/api/export.csv?q=[PAYLOAD]"
	if tgt, why := sqlmapTargetFromCandidate(literal); why != "" || !strings.Contains(tgt.url, "q=1") {
		t.Fatalf("literal placeholder rebuild toota: %+v why=%q", tgt, why)
	}
}
