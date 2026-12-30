package main

// Multiflow terminal accounting emission (Lane 4): one row
// per distinct seeded flow per checkpoint in
// <runDir>/multiflow-accounting.jsonl, so manual/offline/
// catalog/network/wireless flows are accounted by name
// instead of missing from the job ledger (which only ever
// held triggered variants). A row never claims execution:
// executed=true only when a ran/failed job record exists.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/tools"
)

var multiflowCheckpointIdx = map[string]int{
	"hunt-start": 0, "post-modules": 1, "pre-external": 2,
}

// multiflowProducerMissingKinds is the signal-kind form of
// the producer-missing notes the signal lanes print.
// Integration update: ip.resolved is produced by lane3
// fact producers, so it leaves this map. file.staged:* and
// cidr.in-scope stay: their producers are conditional on
// proof input (validated manifest / literal CIDR scope)
// that a bare web hunt does not carry. key:* joins: no
// producer mints key-presence signals yet.
var multiflowProducerMissingKinds = map[string]bool{
	"file.staged:*": true,
	"cidr.in-scope": true,
	// Gaps lane: key presence producer wire hai; sirf
	// passive-sources bina registry identity ke named
	// baki hai (findomain NEXT116 env producer ban gaya).
	"key:passive-sources": true,
}

type multiflowAccountRecord struct {
	TS         string   `json:"ts"`
	Checkpoint string   `json:"checkpoint"`
	Mode       string   `json:"mode"`
	FlowID     string   `json:"flow_id"`
	Tool       string   `json:"tool"`
	State      string   `json:"state"`
	Reason     string   `json:"reason"`
	Blockers   []string `json:"blockers,omitempty"`
	UserAction string   `json:"user_action,omitempty"`
	Executed   bool     `json:"executed"`
	Jobs       int      `json:"jobs"`
}

// emitMultiflowAccounting writes the accounting rows and
// prints one distinct-count summary line. It never fails
// the hunt. Platform/key facts are not known at this
// layer, so wsl/key blockers stay secondary-unverified
// instead of fake holes (KeysKnown/PlatformKnown false).
func emitMultiflowAccounting(runDir, checkpoint, mode string, sigs []multiflow.Signal, args []string, liveSessions int, oastReady bool) {
	signals := map[string]bool{}
	for _, s := range sigs {
		signals[s.Kind] = true
	}
	if oastReady {
		signals["oast.ready"] = true
	}
	if liveSessions > 0 {
		signals["session.own"] = true
	}
	ctx := multiflow.AccountContext{
		HuntKind:   "web",
		Signals:    signals,
		Approvals:  flowRoutingApprovals(args),
		SessionOwn: liveSessions > 0,
	}
	accounts := tools.SeededTerminalAccounts(multiflowWL.Records(), ctx, multiflowProducerMissingKinds)
	if runDir == "" {
		runDir = "."
	}
	if err := os.MkdirAll(runDir, 0o700); err == nil {
		if f, err := os.OpenFile(filepath.Join(runDir, "multiflow-accounting.jsonl"),
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			ts := time.Now().Format(time.RFC3339)
			enc := json.NewEncoder(f)
			for _, a := range accounts {
				_ = enc.Encode(multiflowAccountRecord{
					TS: ts, Checkpoint: checkpoint, Mode: mode,
					FlowID: a.FlowID, Tool: a.Tool, State: string(a.State),
					Reason: a.Reason, Blockers: a.Blockers,
					UserAction: a.UserAction, Executed: a.Executed, Jobs: a.Jobs,
				})
			}
			_ = f.Close()
		} else {
			fmt.Println("hunt: multiflow accounting ledger unavailable:", core.Redact(err.Error()))
		}
	}
	byState, executed := multiflow.AccountSummary(accounts)
	states := make([]string, 0, len(byState))
	for st := range byState {
		states = append(states, string(st))
	}
	sort.Strings(states)
	parts := ""
	for i, st := range states {
		if i > 0 {
			parts += ", "
		}
		parts += fmt.Sprintf("%s %d", st, byState[multiflow.State(st)])
	}
	fmt.Printf("hunt: multiflow accounting (%s): %d distinct seeded flows [%s]; executed %d (ran/failed job records only); ledger multiflow-accounting.jsonl\n",
		checkpoint, len(accounts), parts, executed)
}
