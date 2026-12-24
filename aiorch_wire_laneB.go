package main

// Lane B AI orchestrator wire (22 Dec 2026): the plan loop
// over the multiflow worklist at each hunt checkpoint.
//
// AI ON only when the user turned it on: config/ai.yaml
// enabled:true (aiConfigState, same switch `shikari ai`
// uses) AND a provider resolves from the environment
// (ai.NewProviderFromEnv, env-only key, Luna config shape
// endpoint/key/model). SHIKARI_AI_ORCH=off is a kill switch
// back to deterministic; env alone never turns AI on.
// AI OFF: seed + Worklist.Run, byte-for-byte the old path.
//
// Auto-approve reaches the orchestrator only as the exact
// --auto-approve argv token (combine2: sibling lane merged,
// autoApproveOn is the canonical exact-token check, same
// args the worklist was granted from). ON grants only the
// combine census 12 approve classes
// (multiflowApproveClasses); manual/session/unknown/
// deleted-tool classes stay closed, and every gate the
// token opened is audited in ai-decisions.jsonl
// (source=auto-approve) even when pre-granted upstream.
// OFF: AI-selected approve flows block + user card, the
// gate never opens. Env/config/scope/AI can never set it.
//
// Audit + cards land in the run dir: ai-decisions.jsonl
// (kyun chuna, kya signal tha, gate outcome) and
// ai-cards.jsonl (manual task cards + approve requests the
// AI prepared for the user). Console line names AI state,
// rounds/calls, fallback, blocked cards -- never a fake
// "AI ran it" claim: execution records stay in
// multiflow-jobs.jsonl from the deterministic engine.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"shikari/core"
	"shikari/core/ai"
	"shikari/core/aiorch"
	"shikari/core/multiflow"
)

// aiorchVariants is the variant table the current worklist
// was built from (set at worklist creation in
// multiflow_wire.go); the AI catalog is built from exactly
// the flows the deterministic engine can schedule.
var aiorchVariants []multiflow.Variant

// aiorchScopeOK adapts core.Scope.HostAllowed to signal/job
// targets, which may carry a scheme, port or path.
func aiorchScopeOK(s *core.Scope) func(string) bool {
	return func(target string) bool {
		host := strings.ToLower(strings.TrimSpace(target))
		if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		} else {
			host = strings.SplitN(host, "/", 2)[0]
			if !strings.HasPrefix(host, "[") {
				host = strings.SplitN(host, ":", 2)[0]
			}
		}
		return s.HostAllowed(host)
	}
}

// runMultiflowWorklist seeds and drains the checkpoint
// worklist: AI plan loop when AI is on, deterministic Run
// otherwise. Returns nothing; records are read back from
// the worklist exactly as before.
func runMultiflowWorklist(runDir, checkpoint, mode string, s *core.Scope,
	sigs []multiflow.Signal, args []string, runner multiflow.Runner) {

	opts := aiorch.Options{Mode: mode}
	orch := strings.ToLower(strings.TrimSpace(os.Getenv("SHIKARI_AI_ORCH")))
	switch orch {
	case "", "on":
		// Follow config/ai.yaml below.
	case "off":
		fmt.Println("hunt: ai-orch OFF (SHIKARI_AI_ORCH=off) -- deterministic multiflow")
	default:
		fmt.Printf("hunt: ai-orch SHIKARI_AI_ORCH=%q not recognised (on|off) -- deterministic multiflow\n", orch)
		orch = "off"
	}
	if orch != "off" {
		if enabled, state := aiConfigState(); !enabled {
			_ = state // AI off is the default; no per-checkpoint noise
		} else if prov, present, err := ai.NewProviderFromEnv(); err != nil {
			fmt.Println("hunt: ai-orch provider config error -- deterministic multiflow:", core.Redact(err.Error()))
		} else if !present {
			fmt.Println("hunt: ai-orch AI enabled in config but no provider key in env -- deterministic multiflow (named, not faked)")
		} else {
			opts.Enabled = true
			opts.Provider = aiorch.CoreAIAdapter{Provider: prov}
			opts.ScopeOK = aiorchScopeOK(s)
			// Exact user token only; see header. Spelling
			// variants (--auto-approve=true) are refused
			// upstream and never match autoApproveOn.
			opts.AutoApprove = autoApproveOn(args)
			opts.AutoApproveClasses = multiflowApproveClasses
			opts.AuditSink = aiorchAuditSink(runDir, checkpoint)
		}
	}

	res := aiorch.Run(core.HuntContext(), aiorchVariants, multiflowWL, sigs, runner, opts) // deepwave: hunt stop cancels AI rounds (was Background: unstoppable)
	if !opts.Enabled {
		return
	}
	if err := appendAiorchCards(runDir, checkpoint, res.Cards); err != nil {
		fmt.Println("hunt: ai-orch cards unavailable:", core.Redact(err.Error()))
	}
	fmt.Printf("hunt: ai-orch %s (%s): provider %s, rounds %d, calls %d, ai_used %v, fallback %q, rejected %d, approve-cards %d, manual-cards %d, oos-dropped %d, auto-approved gates [%s]; audit ai-decisions.jsonl, cards ai-cards.jsonl\n",
		mode, checkpoint, opts.Provider.Name(), res.Rounds, res.Calls, res.AIUsed,
		res.Fallback, res.Rejected, res.BlockedCards,
		len(res.Cards)-res.BlockedCards, res.OOSDropped,
		strings.Join(res.AutoApprovedGates, ","))
	for _, c := range res.Cards {
		fmt.Printf("hunt: ai-orch card [%s] %s (%s) gate=%s -- %s | user action: %s\n",
			c.Kind, c.FlowID, c.Tool, c.Gate, c.Reason, c.UserAction)
	}
}

func aiorchAuditSink(runDir, checkpoint string) func(aiorch.AuditEntry) {
	return func(e aiorch.AuditEntry) {
		row := struct {
			Checkpoint string `json:"checkpoint"`
			aiorch.AuditEntry
		}{checkpoint, e}
		appendJSONL(runDir, "ai-decisions.jsonl", row)
	}
}

func appendAiorchCards(runDir, checkpoint string, cards []aiorch.Card) error {
	for _, c := range cards {
		row := struct {
			Checkpoint string `json:"checkpoint"`
			aiorch.Card
		}{checkpoint, c}
		if err := appendJSONL(runDir, "ai-cards.jsonl", row); err != nil {
			return err
		}
	}
	return nil
}

func appendJSONL(runDir, name string, row any) error {
	if runDir == "" {
		runDir = "."
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(runDir, name),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewEncoder(f).Encode(row)
}
