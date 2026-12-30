package external

// NEXT115: multiflow nuclei flows run through the SAME ledger
// shard planner as the legacy external runner. Before this,
// multiflow pointed -t at the whole http/ template directory
// (12,465 yaml) at rate-limit 5/s, -c 1, 300s job timeout:
// dispatch alone ~2,260s, a design-guaranteed timeout
// (NEXT113 hunt-2: f5 hard-cap 450s, exposure killed, parsed
// 0, nuclei not-ran). The fix is not a longer timeout; it is
// a shard sized by summed per-template request cost against
// rate x timeout x safety(0.5) / targets, severity-priority
// packing, clean-exit-only done marks, timeout halving --
// all already proven in the legacy lane, now exported for
// the multiflow wire. A planner failure is a named block for
// the caller, NEVER a whole-dir fallback (that fallback was
// the bug).

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// NucleiShardRequest is one multiflow nuclei job's shard
// pricing inputs. Severity/Tags mirror the flow's argv
// filters exactly (exposure info,low,medium; tech tags csv;
// f5/f4 no severity filter; dast DAST=true), so the shard
// universe is the templates runnable under that argv.
type NucleiShardRequest struct {
	FlowID      string
	TemplateDir string // provision shard dir (http/ or dast/)
	TargetURL   string // the one -u target; ledger is per-target
	Rate        int    // granted rate cap (dast already capped at 2)
	Timeout     time.Duration
	Severity    string
	Tags        string // csv, tech-shard only
	DAST        bool
	Auth        bool   // own-session header rides argv (sig only, never the value)
	ListDir     string // run dir for the shard list file
}

// NucleiShardPlan is a priced shard ready to dispatch: the
// -t list file plus the honest coverage numbers. Dispatched
// is what this run sends; Runnable is the flow's whole
// universe under its filters -- the two are never conflated.
type NucleiShardPlan struct {
	ListFile   string
	Summary    string
	Dispatched int
	Runnable   int
	Raw        int
	Done       int
	Cycle      int
	Cost       int // summed per-target request cost of the shard
	Budget     int // cost budget it was packed against
	led        *nucleiLedger
}

// ErrNucleiNoRunnable is the preflight verdict: the flow's
// filter set matches zero templates in the shard dir. The
// caller blocks by name; nuclei never gets an empty set.
var ErrNucleiNoRunnable = errNucleiNoRunnable

// PlanNucleiMultiflowShard prices and writes one ledger
// shard for a multiflow nuclei job. Each flow gets its own
// ledger (filter signature carries flow + severity + tags +
// dast + auth presence), so exposure coverage never claims
// f5 coverage and vice versa.
func PlanNucleiMultiflowShard(req NucleiShardRequest) (*NucleiShardPlan, error) {
	if req.Timeout <= 0 {
		req.Timeout = 300 * time.Second
	}
	if req.Rate < 1 {
		req.Rate = 1
	}
	filter := nucleiTemplateFilter{Severity: req.Severity, DAST: req.DAST}
	for _, t := range strings.Split(req.Tags, ",") {
		if t = strings.ToLower(strings.TrimSpace(t)); t != "" {
			filter.Tags = append(filter.Tags, t)
		}
	}
	auth := "none"
	if req.Auth {
		auth = "own"
	}
	sig := fmt.Sprintf("multiflow flow=%s sev=%s tags=%s dast=%v auth=%s etags=%s ept=%s prefilter=v2",
		req.FlowID, req.Severity, strings.Join(filter.Tags, ","), req.DAST, auth,
		nucleiExcludeTagsCSV, nucleiExcludeProtocolsCSV)
	led, err := planNucleiShard(req.TemplateDir, []string{req.TargetURL}, sig,
		req.Rate, req.Timeout, filter)
	if err != nil {
		plan := &NucleiShardPlan{}
		if led != nil {
			plan.Runnable, plan.Raw = led.Total, led.RawTotal
		}
		return plan, err
	}
	// Unique list file per flow+target: sequential multiflow
	// jobs in one run dir must not overwrite each other's
	// shard (the journal argv names the exact file).
	sum := sha256.Sum256([]byte(req.FlowID + "\x00" + req.TargetURL + "\x00" + sig))
	name := "nuclei-shard-" + strings.TrimPrefix(req.FlowID, "nuclei.") +
		"-" + hex.EncodeToString(sum[:])[:8] + ".txt"
	if err := os.MkdirAll(req.ListDir, 0o755); err != nil {
		return nil, fmt.Errorf("nuclei shard list dir: %w", err)
	}
	var lines []string
	for _, rel := range led.shard {
		lines = append(lines, filepath.Join(led.TDir, filepath.FromSlash(rel)))
	}
	listFile := filepath.Join(req.ListDir, name)
	if err := os.WriteFile(listFile, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		return nil, fmt.Errorf("nuclei shard list write: %w", err)
	}
	return &NucleiShardPlan{
		ListFile:   listFile,
		Summary:    led.summary(),
		Dispatched: len(led.shard),
		Runnable:   led.Total,
		Raw:        led.RawTotal,
		Done:       len(led.Done),
		Cycle:      led.Cycles + 1,
		Cost:       led.LastShardCost,
		Budget:     led.shardBudget,
		led:        led,
	}, nil
}

// Commit records the shard outcome in the ledger: "clean"
// (exit 0) marks the shard done and earns AIMD scale back;
// "timeout"/"stalled" marks nothing done and halves the next
// shard; anything else changes no coverage. Returns the
// post-commit coverage summary for the journal.
func (p *NucleiShardPlan) Commit(outcome string) (string, error) {
	if p == nil || p.led == nil {
		return "", fmt.Errorf("nuclei shard commit: no plan")
	}
	if err := p.led.commit(outcome); err != nil {
		return p.led.summary(), err
	}
	p.Done = len(p.led.Done)
	p.Cycle = p.led.Cycles + 1
	p.Summary = p.led.summary()
	return p.Summary, nil
}
