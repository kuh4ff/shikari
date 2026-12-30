package main

// Endpoint profiles in the report bundle (NEXT126, design 2
// priority 1). Offline charan hisaab: distinct profile,
// auth-state gin-ti, static named-skip bundle me inventory se
// nahi ginna (profile file me static row hai hi nahi -- woh
// gin-ti hunt headline me hai, yahan named). Absent profiles
// = named gap, purana bundle fail nahi; present profile ka
// sum judna + chain verify fail-closed.

import (
	"fmt"
	"strings"

	"shikari/discovery"
)

type profileBundleData struct {
	ledgerCommon // NEXT139
	Records      []discovery.EndpointProfile
	Summary      discovery.ProfileSummary
}

// loadProfileBundle NEXT139 loadLedgerBundle wrapper hai.
func loadProfileBundle(runDir string) profileBundleData {
	return loadLedgerBundle(runDir).Profiles
}

func assertProfileBundle(m *bundleModel) error {
	d := m.Profiles
	if !d.Present {
		return nil
	}
	if err := discovery.AssertProfileAccounting(d.Records); err != nil {
		return fmt.Errorf("bundle profile assertion: %w", err)
	}
	if !d.ChainOK {
		return fmt.Errorf("bundle profile assertion: %s", d.ChainNote)
	}
	if d.Corrupt > 0 {
		return fmt.Errorf("bundle profile assertion: %d corrupt profile line(s) in profiles.jsonl", d.Corrupt)
	}
	return nil
}

func profileSectionMD(m *bundleModel) string {
	d := m.Profiles
	var b strings.Builder
	b.WriteString("## Endpoint profiles -- offline + live enrichment (NEXT126+NEXT132)\n\n")
	if !d.Present {
		b.WriteString("- profiles: not-recorded -- profiles.jsonl absent or empty (pre-NEXT126 run); endpoint profile hisaab sabit nahi, hypothesis wajah paramroute-class tak seemit thi.\n")
		b.WriteString(ledgerPrevLine(d.ledgerCommon, "distinct profile"))
		b.WriteString("\n")
		return b.String()
	}
	s := d.Summary
	fmt.Fprintf(&b, "- Distinct endpoint profiles: %d = %d anon-ok + %d auth-required + %d mixed + %d auth-unknown (chaar-state auth boundary; anon-ok/mixed daava live baseline bina kabhi nahi). Live-enriched: %d/%d (maujooda probe observation se, extra request 0; baki offline named). Oracle gin-ti: %v. State-changing hint: %d. Params profiled: %d (secret params noted, spray route 0: %d). Empty-provenance: %d. Hash chain: %s.\n",
		s.Profiles, s.AnonOK, s.AuthRequired, s.Mixed, s.AuthUnknown, s.LiveEnriched, s.Profiles, s.OracleCounts, s.StateChanging, s.Params, s.SecretParams, s.EmptyProvenance,
		map[bool]string{true: "verified", false: "BROKEN"}[d.ChainOK])
	b.WriteString("- Profile andaza-record hai, finding nahi: har row provenance + confidence ke saath, observed value/cookie/header value kabhi nahi (shape fingerprint + key naam + hint hi). Offline row live sach bankar nahi padhna. Static endpoint profile banta hi nahi (named skip, gin-ti hunt headline me). Is cycle ke profile row gin-te hain, previous distinct named alag.\n")
	b.WriteString(ledgerPrevLine(d.ledgerCommon, "distinct profile"))
	b.WriteString("\n")
	return b.String()
}
