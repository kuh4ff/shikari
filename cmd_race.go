package main

// cmd_race.go — the R5 race CLI (DESIGN.md §7).
//
//   shikari race --run-dir <dir> --request <id> | --requests <id1,id2>
//     [--burst 10] [--rounds 3]
//     --state-url <url> --state-field <field> [--state-mode count|debit]
//     [--account <name>] [--session <file>] [--allow-list <file>]
//     --approve race
//
// The target list is R1 ∩ R3: the request must be recorded
// (requests.jsonl) AND a step in a learned flow (flows.json).
// The verdict comes from pre/post state reads, never from
// response statuses alone. --approve race is REQUIRED —
// bare --approve does NOT grant it (approveHas checks the
// value). Payment operations need the request ID on the
// explicit --allow-list file as well (DESIGN §7.5).
//
// Bursts do NOT go through doLimit (DESIGN §7.3): the burst
// draws from an explicit authorised budget (burst x rounds,
// caps in core/race/limits.go) and is audit-logged per
// round. State reads DO go through core.Client.DoRaw (an
// ordinary rate-limited read).

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/race"
)

const raceUsage = `shikari race — race / concurrency testing (R5, DESIGN.md §7).
Usage:
  shikari race --run-dir <dir> --request <id> | --requests <id1,id2>
    [--burst 10] [--rounds 3]
    --state-url <url> --state-field <field> [--state-mode count|debit]
    [--account <name>] [--session <file>] [--allow-list <file>]
    --approve race

  --run-dir <dir>    the R1 proxy run dir (requests.jsonl + flows.json
                     + sessions/). The target request must be recorded
                     AND a step in a learned flow (R1 ∩ R3).
  --request <id>     one recorded request id: identical-copies mode
                     (the same request sent Burst times per round).
  --requests <a,b>   2-20 recorded request ids, comma-separated:
                     different-requests (TOCTOU) mode — one copy of
                     each per round (register-then-confirm is 2).
  --burst <n>        identical-copies burst, 5-20 (default 10).
  --rounds <n>       burst rounds, 1-5 (default 3). Total per
                     operation is capped at 100 requests/run.
  --state-url <url>  read-only GET returning JSON with the numeric
                     state field (REQUIRED — no state = no verdict).
  --state-field <f>  the numeric JSON field holding the application
                     count or remaining balance (REQUIRED).
  --state-mode <m>   count (applied = post - pre, default) or debit
                     (applied = pre - post, exactly 1 unit per
                     application).
  --account <name>   session account in <run-dir>/sessions/
                     (default: first available). --session wins.
  --session <file>   explicit R1 proxy session file (0600).
  --allow-list <f>   file naming (one id per line) the payment
                     operations allowed to race. A payment-looking
                     path (payment/checkout/transfer/wallet/payout/
                     refund/purchase/billing/pay) without an
                     allow-list entry is refused with zero sends.
  --approve race     REQUIRED. A concurrent burst is never on by
                     default; bare --approve does NOT grant it.

Verdict (per round, from pre/post state): applied >= 2 is
race-won; applied == 1 is race-lost; applied == 0, negative,
or unreadable state is inconclusive. Evidence:
<run-dir>/race/races.jsonl + race-candidates.md + summary.json/.md.
` + "`shikari race`" + ` sends a concurrent burst — it is NOT
single-packet (stdlib net/http cannot control final-frame
flushing; DESIGN §7.3). Never run it against a production
money flow without the allow-list + an explicit decision.
`

type r5Flags struct {
	runDir     string
	request    string
	requests   []string
	burst      int
	rounds     int
	stateURL   string
	stateField string
	stateMode  string
	account    string
	session    string
	allowList  string
	approved   bool
}

func parseR5Flags(args []string) (r5Flags, error) {
	var f r5Flags
	f.runDir = flagVal(args, "--run-dir", "")
	if f.runDir == "" {
		return f, fmt.Errorf("race: --run-dir is required (the R1 proxy run dir holding requests.jsonl + flows.json + sessions/)")
	}
	f.request = flagVal(args, "--request", "")
	rawRequests := flagVal(args, "--requests", "")
	if f.request != "" && rawRequests != "" {
		return f, fmt.Errorf("race: --request and --requests are mutually exclusive (one request = identical-copies mode; a list = TOCTOU mode)")
	}
	if f.request == "" && rawRequests == "" {
		return f, fmt.Errorf("race: --request <id> or --requests <id1,id2> is required")
	}
	if rawRequests != "" {
		for _, id := range strings.Split(rawRequests, ",") {
			id = strings.TrimSpace(id)
			if id == "" {
				return f, fmt.Errorf("race: --requests has an empty id (comma list, no blanks)")
			}
			f.requests = append(f.requests, id)
		}
	}
	burstRaw := flagVal(args, "--burst", strconv.Itoa(race.DefaultBurstSize))
	burst, err := strconv.Atoi(burstRaw)
	if err != nil {
		return f, fmt.Errorf("race: --burst %q is not a number", burstRaw)
	}
	f.burst = burst
	roundsRaw := flagVal(args, "--rounds", strconv.Itoa(race.DefaultRounds))
	rounds, err := strconv.Atoi(roundsRaw)
	if err != nil {
		return f, fmt.Errorf("race: --rounds %q is not a number", roundsRaw)
	}
	f.rounds = rounds
	f.stateURL = flagVal(args, "--state-url", "")
	f.stateField = flagVal(args, "--state-field", "")
	f.stateMode = flagVal(args, "--state-mode", "count")
	f.account = flagVal(args, "--account", "")
	f.session = flagVal(args, "--session", "")
	f.allowList = flagVal(args, "--allow-list", "")
	// approveHas, not hasFlag: bare --approve does NOT
	// grant race — the value must name it (DESIGN §7.5).
	f.approved = approveWithConsent(args, ".", "race") // fix20261221: saved one-time consent counts here too
	return f, nil
}

// cmdRace runs the R5 race engine.
func cmdRace(args []string) error {
	if hasFlag(args, "--help") || hasFlag(args, "-h") {
		fmt.Print(raceUsage)
		return nil
	}
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	f, err := parseR5Flags(args)
	if err != nil {
		return err
	}
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	c := core.NewClient(s)
	runID := filepath.Base(filepath.Clean(f.runDir))
	eng := &race.Engine{
		RunDir:     f.runDir,
		RunID:      runID,
		Account:    f.account,
		Session:    f.session,
		RequestID:  f.request,
		RequestIDs: f.requests,
		Burst:      f.burst,
		Rounds:     f.rounds,
		State: race.StateSpec{
			URL:   f.stateURL,
			Field: f.stateField,
			Mode:  f.stateMode,
		},
		AllowList: f.allowList,
		Approved:  f.approved,
		Scope:     s,
		Client:    c,
		// The H1 handle is the client's RESOLVED value
		// (scope.yaml h1_user / $SHIKARI_H1_USER / default)
		// — the same value core.Client sends, so the burst
		// carries the identical X-Bug-Bounty header.
		H1User: c.H1User,
		Emit:   events.Emit,
	}
	sum, err := eng.Run(context.Background())
	if err != nil {
		return err
	}
	if sum.NotRunReason != "" {
		fmt.Printf("race: NOT RUN — %s\n", sum.NotRunReason)
		return nil
	}
	fmt.Printf("race: %s %s; %d race-won / %d race-lost / %d inconclusive rounds; authorised %d, sent %d; %s/race/summary.json\n",
		sum.Mode, strings.Join(sum.Operations, "+"),
		sum.RaceWon, sum.RaceLost, sum.Inconclusive,
		sum.TotalAuthorised, sum.TotalSent, f.runDir)
	// NEXT164 pul: state-delta natija cell ledger me bhi,
	// taaki hunt hypothesis closure ko variance ke alawa
	// asal state saboot mile. Fail named, chhupa nahi.
	if n, skipped, ferr := fileRaceStateDeltaCells(f.runDir); ferr != nil {
		fmt.Println("race: state-delta cell ledger me file FAIL named:", core.Redact(ferr.Error()))
	} else {
		fmt.Printf("race: %d distinct state-delta cell(s) cell ledger me file (endpoint-bina skip %d); candidate != confirmed\n", n, skipped)
	}
	return nil
}
