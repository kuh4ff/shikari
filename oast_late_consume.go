package main

// NEXT143 Seam A: OAST late-hit consumer, ek hi jagah.
// ScanLateHits ke dono caller (cmd_oast_autorestart.go tool-
// start/hunt-start late-poll, cmd_setup_external.go restart
// poll) is shared helper ko bulate hain; count-only print hata.
// Har late Record: labelled candidate mint usi run me jiska
// RunDir Record me hai; RunDir khaali/purana = unattributed
// named row, current run me ghuspaith 0. Registry-valid
// ChainID/StepID par chain loop re-run (hunt evidence fold):
// hop evidenced, confirmed kabhi nahi (ek signal two-signal
// nahi), next hop NEXT135 generation/approve gate se hi
// chalega — late hit khud probe/approve bypass/severity 0.
// OAST channel consent user-input named-baki hai; bina channel
// ye seam lab-fixture twin par band, live daava 0.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/hunters"
	"shikari/core/oast"
)

// oastLateCounts distinct-token gin-ti hai, burst gin-ti nahi.
type oastLateCounts struct {
	Resolved     int      `json:"oast_late_resolved"`
	Minted       int      `json:"oast_late_candidate_minted"`
	Reopened     int      `json:"oast_chain_reopened"`
	Unmatched    int      `json:"oast_reopen_unmatched"`
	Unattributed int      `json:"oast_late_unattributed"`
	SelfTest     int      `json:"oast_late_self_test_skipped"`
	OutOfScope   int      `json:"oast_late_out_of_scope"`
	ScopeUnknown int      `json:"oast_late_scope_unknown"`
	NextHops     []string `json:"oast_next_hops_queued,omitempty"`
}

type oastLateJournalRow struct {
	TS       string `json:"ts"`
	Event    string `json:"event"`
	TokenID  string `json:"candidate_id,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Param    string `json:"param,omitempty"`
	Hunter   string `json:"hunter,omitempty"`
	ChainID  string `json:"chain_id,omitempty"`
	StepID   string `json:"step_id,omitempty"`
	// NEXT145 pattern naam journal row me; reopen daava
	// isse nahi banta.
	PatternID string `json:"pattern_id,omitempty"`
	Note      string `json:"note"`
}

func oastLateCandidateID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "OASTLATE-" + hex.EncodeToString(sum[:])[:10]
}

func appendOASTLateJournal(dir string, row oastLateJournalRow) {
	if dir == "" {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(dir, "oast-late.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	row.TS = time.Now().UTC().Format(time.RFC3339)
	_ = json.NewEncoder(f).Encode(row)
}

// resolveOASTRunDir Record.RunDir (basename pehchan) ko asal
// run dir se jodta hai: home/runs/<basename> maujud ho tabhi.
// Pura path Record me kabhi nahi aata.
func resolveOASTRunDir(home, recRunDir string) (string, bool) {
	base := filepath.Base(strings.TrimSpace(recRunDir))
	if base == "" || base == "." || base == "/" {
		return "", false
	}
	dir := filepath.Join(home, "runs", base)
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		return dir, true
	}
	return "", false
}

// consumeOASTLateHits shared helper hai. scope nil ho to
// home/config/scope.yaml se load; scope sabit na ho to mint 0
// named (fail-closed, dusre ke host par reopen kabhi nahi).
func consumeOASTLateHits(home string, late []oast.Record, scope *core.Scope) oastLateCounts {
	counts := oastLateCounts{Resolved: len(late)}
	if scope == nil && home != "" {
		if s, err := core.LoadScope(filepath.Join(home, "config", "scope.yaml")); err == nil {
			scope = s
		}
	}
	homeJournal := filepath.Join(home, "config")
	for _, rec := range late {
		row := oastLateJournalRow{Endpoint: rec.Endpoint, Param: rec.Param, Hunter: rec.Hunter,
			ChainID: rec.ChainID, StepID: rec.StepID, PatternID: rec.PatternID, TokenID: oastLateCandidateID(rec.Token)}
		if oast.IsSelfTestToken(rec.Token) || rec.Class == "self-test" {
			counts.SelfTest++
			row.Event, row.Note = "oast-late-self-test", "self-test canary candidate kabhi nahi, skip gin-ti named"
			appendOASTLateJournal(homeJournal, row)
			continue
		}
		host := ""
		if u, err := url.Parse(rec.Endpoint); err == nil {
			host = strings.ToLower(u.Hostname())
		}
		if scope == nil {
			counts.ScopeUnknown++
			row.Event, row.Note = "oast-late-scope-unknown", "current scope sabit nahi — mint 0 fail-closed"
			appendOASTLateJournal(homeJournal, row)
			continue
		}
		if host == "" || !scope.HostAllowed(host) {
			counts.OutOfScope++
			row.Event, row.Note = "oast-late-out-of-scope", "endpoint host current scope se bahar — mint 0, reopen 0"
			appendOASTLateJournal(homeJournal, row)
			continue
		}
		runDir, ok := resolveOASTRunDir(home, rec.RunDir)
		if !ok {
			counts.Unattributed++
			row.Event, row.Note = "oast-late-unattributed", "RunDir khaali/purana record — current run me ghuspaith 0, saboot named row me"
			appendOASTLateJournal(homeJournal, row)
			continue
		}
		cand := oastLateCandidate(rec)
		minted, err := mintOASTLateCandidate(runDir, cand)
		if err != nil {
			row.Event, row.Note = "oast-late-mint-fail", core.Redact(err.Error())
			appendOASTLateJournal(runDir, row)
			continue
		}
		if !minted {
			row.Event, row.Note = "oast-late-dedup", "ek token = ek candidate, rescan par dobara mint 0"
			appendOASTLateJournal(runDir, row)
			continue
		}
		counts.Minted++
		row.Event, row.Note = "oast-late-candidate-minted", "labelled candidate, ek signal — confirmed nahi"
		appendOASTLateJournal(runDir, row)
		if rec.ChainID == "" && rec.StepID == "" {
			continue // candidate-mint raasta, chain context tha hi nahi
		}
		chainID, stepID, valid := hunters.OASTReopen(rec)
		if !valid {
			counts.Unmatched++
			row.Event, row.Note = "oast-reopen-unmatched", "ajnabi chain/step — reopen 0, spray 0, candidate mint hua"
			appendOASTLateJournal(runDir, row)
			continue
		}
		// Chain reopen: us run par chain loop re-run, hunt
		// evidence fold. Next hop queue named; probe yahan 0.
		cands := loadRunCandidates143(runDir)
		loopCounts := counts
		loopCounts.Reopened++ // ye record reopen ho raha hai, chains.json gin-ti sach
		rep, rerr := runChainLoop(chainLoopInput{
			RunDir: runDir, Target: scope.Target, Phase: "hunt",
			Candidates: cands, Inventory: chainLoopInventory(runDir),
			Sessions:     chainLoopSessions(),
			OASTEvidence: []oastHopEvidence143{{Host: host, ChainID: chainID, StepID: stepID, Endpoint: rec.Endpoint, Param: rec.Param}},
			OASTCounts:   loopCounts,
		})
		if rerr != nil {
			row.Event, row.Note = "oast-chain-reopen-fail", core.Redact(rerr.Error())
			appendOASTLateJournal(runDir, row)
			continue
		}
		counts.Reopened++
		for _, hr := range rep.Hosts {
			for _, nh := range hr.NextHops {
				counts.NextHops = append(counts.NextHops, hr.Host+"|"+nh.ChainID+"/"+nh.StepID+"("+nh.State+")")
			}
		}
		row.Event, row.Note = "oast-chain-reopened", fmt.Sprintf("hop evidenced (confirmed nahi), next hop queued %v — generation/approve gate se hi chalega, late hit probe 0", counts.NextHops)
		appendOASTLateJournal(runDir, row)
	}
	return counts
}

func oastLateCandidate(rec oast.Record) core.Candidate {
	proof := fmt.Sprintf("OAST late callback class=%s protocol=%s hit-at=%s rung=%s", rec.Class, rec.Protocol, rec.HitAt, rec.Rung)
	if rec.PatternID != "" {
		// NEXT145: late-hit candidate pattern naam ke
		// saath; chain reopen daava nahi hai.
		proof += " pattern=" + rec.PatternID + " (pattern naam hi hai, chain reopen daava nahi)"
	}
	if rec.FPTag != "" {
		proof += " fp-tag=" + rec.FPTag + " (scanner/preview fetch ho sakta hai, ceiling wahi)"
	}
	if strings.EqualFold(rec.Protocol, "dns") || strings.Contains(strings.ToLower(rec.Rung), "dns") {
		proof += " DNS rung — HTTP fetch sabit nahi"
	}
	proof += " ek signal hi hai, two-signal confirm nahi, severity daava 0"
	return core.Candidate{
		ID: oastLateCandidateID(rec.Token), Module: "oast-late",
		Title: "OAST late callback (candidate)", URL: rec.Endpoint, Param: rec.Param,
		Severity: "Info", Confidence: "Low", Proof: proof,
		Signals: []string{"oast-callback"}, Rung: rec.Rung,
	}
}

// mintOASTLateCandidate run ke candidates.json me dedup ke
// saath jodta hai. Pehle se maujud = minted false.
func mintOASTLateCandidate(runDir string, cand core.Candidate) (bool, error) {
	cands := loadRunCandidates143(runDir)
	for _, c := range cands {
		if c.ID == cand.ID {
			return false, nil
		}
	}
	cands = append(cands, cand)
	data, err := json.MarshalIndent(cands, "", "  ")
	if err != nil {
		return false, err
	}
	tmp := filepath.Join(runDir, "candidates.json.tmp143")
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, filepath.Join(runDir, "candidates.json")); err != nil {
		return false, err
	}
	return true, nil
}

func loadRunCandidates143(runDir string) []core.Candidate {
	data, err := os.ReadFile(filepath.Join(runDir, "candidates.json"))
	if err != nil {
		return nil
	}
	var cands []core.Candidate
	if json.Unmarshal(data, &cands) != nil {
		return nil
	}
	return cands
}

// pollOASTLateHits dono purane caller ka shared raasta hai:
// ScanLateHits + consumer, gin-ti named print.
func pollOASTLateHits(home string, logPaths []string, scope *core.Scope) oastLateCounts {
	late, _ := oast.ScanLateHits(home, logPaths)
	counts := consumeOASTLateHits(home, late, scope)
	if counts.Resolved > 0 {
		fmt.Printf("OAST late callback(s): resolved %d, candidate minted %d, chain reopened %d, unmatched %d, unattributed %d, self-test skipped %d, out-of-scope %d (journal oast-late.jsonl; candidate confirmed nahi)\n",
			counts.Resolved, counts.Minted, counts.Reopened, counts.Unmatched, counts.Unattributed, counts.SelfTest, counts.OutOfScope)
	}
	return counts
}
