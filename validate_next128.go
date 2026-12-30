package main

// NEXT128: validate deadline + progress + heartbeat.
// NEXT122 lab: validate ran 2630s, 11 log lines, no deadline,
// verdict files written only at the end (a 1200s timeout kill
// lost the whole first attempt). Now: --validate-timeout
// (default 30m, env SHIKARI_VALIDATE_TIMEOUT_SEC, "0"/"none"
// disables), a progress line per candidate verdict, a 30s
// heartbeat naming the current candidate, and incremental
// atomic save of findings/rejected/needs-review as verdicts
// land (cmdValidate). Deadline leftovers are needs-review
// named, never silently dropped, never rejected. Verdict
// rules themselves are unchanged.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// parseValidateTimeout mirrors parseHuntTimeout: flag first,
// then env, then the 30m default. "0"/"none" disables the
// deadline explicitly (named in the armed line either way).
func parseValidateTimeout(args []string) (time.Duration, error) {
	if v := flagVal(args, "--validate-timeout", ""); v != "" {
		if v == "0" || strings.EqualFold(v, "none") {
			return 0, nil
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			return 0, fmt.Errorf("validate: --validate-timeout %q: %w (use e.g. 90s, 10m, 2h, or 0/none to disable)", v, err)
		}
		if d <= 0 || d > 12*time.Hour {
			return 0, fmt.Errorf("validate: --validate-timeout %s out of range (1ms-12h, or 0/none to disable)", d)
		}
		return d, nil
	}
	if v := os.Getenv("SHIKARI_VALIDATE_TIMEOUT_SEC"); v != "" {
		var n int
		if _, err := fmt.Sscan(v, &n); err != nil || n < 0 || n > 12*3600 {
			return 0, fmt.Errorf("validate: SHIKARI_VALIDATE_TIMEOUT_SEC=%q out of range (0-43200 seconds)", v)
		}
		return time.Duration(n) * time.Second, nil
	}
	return 30 * time.Minute, nil
}

// validateProgress is the heartbeat-visible state of the
// candidate loop: which candidate is being re-measured, how
// many verdicts landed, and since when.
type validateProgress struct {
	mu     sync.Mutex
	idx    int // 1-based current candidate
	total  int
	id     string
	module string
	done   int
	start  time.Time
}

func (p *validateProgress) begin(idx, total int, id, module string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.idx, p.total, p.id, p.module = idx, total, id, module
}

func (p *validateProgress) verdict() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.done++
}

func (p *validateProgress) snapshot() (idx, total, done int, id, module string, elapsed time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.idx, p.total, p.done, p.id, p.module, time.Since(p.start)
}

// startValidateHeartbeat prints a stdout heartbeat every 30s
// (SHIKARI_VALIDATE_HEARTBEAT_SECONDS overrides, for tests)
// so a long validate is never silent: current candidate,
// verdicts so far, captured requests, elapsed vs deadline.
// It stops on the returned func.
func startValidateHeartbeat(p *validateProgress, deadline time.Duration, reqCount func() int) func() {
	interval := 30 * time.Second
	if v := os.Getenv("SHIKARI_VALIDATE_HEARTBEAT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 300 {
			interval = time.Duration(n) * time.Second
		}
	}
	done := make(chan struct{})
	var once sync.Once
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				idx, total, verdicts, id, module, elapsed := p.snapshot()
				eta := "unknown"
				if verdicts > 0 && total > verdicts {
					per := elapsed / time.Duration(verdicts)
					eta = (per * time.Duration(total-verdicts)).Round(time.Second).String()
				}
				deadlineStr := "none"
				if deadline > 0 {
					deadlineStr = deadline.String()
				}
				fmt.Printf("validate: heartbeat %s elapsed (deadline %s), candidate [%d/%d] %s %s, verdicts %d, captured requests %d, eta %s - partial verdicts already saved to findings.json/rejected.json/needs-review.json\n",
					elapsed.Round(time.Second), deadlineStr, idx, total, id, module,
					verdicts, reqCount(), eta)
			}
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}
