// Package checkpoint implements event-sourced resumable scans
// (plan/31): every scan step appends one JSON event to
// checkpoints.jsonl in the scan directory. A later run with
// --resume (or `shikari resume`) loads the log, skips steps already
// marked done, and continues from the first missing step — no step
// runs twice, and none is skipped silently.
//
// A step recorded as "skipped" (evaluated but not runnable —
// missing approval or input) is NOT done: a later resume
// re-evaluates it, so a flag added between runs still takes effect.
package checkpoint

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// FileName is the checkpoint log in the scan directory.
const FileName = "checkpoints.jsonl"

// Event is one scan-step outcome.
type Event struct {
	Seq    int    `json:"seq"`
	TS     string `json:"ts"`
	Step   string `json:"step"`   // e.g. "hunt"
	Item   string `json:"item"`   // e.g. module name "a01"
	Status string `json:"status"` // "done" | "skipped" | "running"
	Detail string `json:"detail,omitempty"`
}

// Log is a checkpoint log in one directory.
type Log struct {
	// mu guards seq/events/done/corrupt: the watchdog may
	// append from an abandoned step goroutine while the
	// hunt goroutine writes the skip (Resilience A2).
	mu      sync.Mutex
	path    string
	done    map[string]bool // step + "\x00" + item -> done
	events  []Event
	seq     int
	corrupt int
}

func key(step, item string) string { return step + "\x00" + item }

// Open loads the log in dir, creating the file if absent. Corrupt
// lines are counted and skipped, never fatal — a torn write (killed
// mid-append) must not brick a resume.
func Open(dir string) (*Log, error) {
	l := &Log{path: filepath.Join(dir, FileName), done: map[string]bool{}}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_RDONLY, 0o644)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev Event
		if err := json.Unmarshal(line, &ev); err != nil {
			l.corrupt++
			continue
		}
		if ev.Step == "" || ev.Item == "" {
			l.corrupt++
			continue
		}
		l.events = append(l.events, ev)
		if ev.Seq > l.seq {
			l.seq = ev.Seq
		}
		if ev.Status == "done" {
			l.done[key(ev.Step, ev.Item)] = true
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return l, nil
}

// Reset truncates the log: a fresh (non-resume) run starts a new
// scan, and stale checkpoints from an older inventory must not
// leak into it. Lane B (19 Dec 2026): history is append-only --
// Reset archives the previous non-empty log first (see
// ResetArchiving), it never silently destroys it.
func (l *Log) Reset() error {
	_, err := l.ResetArchiving()
	return err
}

// ResetArchiving archives the previous non-empty log verbatim to
// checkpoints-archive-<ts>.jsonl in the same directory, then
// truncates. Returns the archive file name ("" when the previous
// log was empty/missing, so no empty archive is minted).
func (l *Log) ResetArchiving() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	archive := ""
	if data, err := os.ReadFile(l.path); err == nil && len(data) > 0 {
		dir := filepath.Dir(l.path)
		stamp := time.Now().UTC().Format("20060102-150405")
		archive = "checkpoints-archive-" + stamp + ".jsonl"
		for i := 2; ; i++ {
			if _, err := os.Stat(filepath.Join(dir, archive)); os.IsNotExist(err) {
				break
			}
			archive = fmt.Sprintf("checkpoints-archive-%s-%d.jsonl", stamp, i)
		}
		if err := os.WriteFile(filepath.Join(dir, archive), data, 0o644); err != nil {
			return "", err
		}
	}
	l.events = nil
	l.done = map[string]bool{}
	l.seq = 0
	l.corrupt = 0
	if err := os.WriteFile(l.path, nil, 0o644); err != nil {
		return archive, err
	}
	return archive, nil
}

// Append records an event durably (append + sync).
func (l *Log) Append(step, item, status, detail string) error {
	return l.AppendEvent(Event{
		TS:   time.Now().UTC().Format(time.RFC3339),
		Step: step, Item: item, Status: status, Detail: detail,
	})
}

// AppendEvent records a pre-built event durably, preserving its
// original TS (Lane B: kept discover events survive a hunt reset
// with their original timestamps, never re-stamped). Seq is
// reassigned monotonically in append order; an empty TS is stamped
// now.
func (l *Log) AppendEvent(ev Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	ev.Seq = l.seq
	if ev.TS == "" {
		ev.TS = time.Now().UTC().Format(time.RFC3339)
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	l.events = append(l.events, ev)
	if ev.Status == "done" {
		l.done[key(ev.Step, ev.Item)] = true
	}
	return nil
}

// Done records a completed step.
func (l *Log) Done(step, item, detail string) error {
	return l.Append(step, item, "done", detail)
}

// Skipped records an evaluated-but-not-run step (missing approval
// or input). It does NOT mark the step done, so a later resume
// re-evaluates it.
func (l *Log) Skipped(step, item, detail string) error {
	return l.Append(step, item, "skipped", detail)
}

// Running records a step that has started but not finished yet
// (plan/82 #4). It does NOT mark the step done, so a later resume
// re-runs it — and the live screen can show the step as currently
// running instead of only done/queued.
func (l *Log) Running(step, item, detail string) error {
	return l.Append(step, item, "running", detail)
}

// IsDone reports whether step+item completed.
func (l *Log) IsDone(step, item string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.done[key(step, item)]
}

// Events returns a copy of all loaded and appended events, in order.
func (l *Log) Events() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Event, len(l.events))
	copy(out, l.events)
	return out
}

// DoneCount counts events with status "done".
func (l *Log) DoneCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, ev := range l.events {
		if ev.Status == "done" {
			n++
		}
	}
	return n
}

// CorruptLines returns the number of unreadable lines skipped on load.
func (l *Log) CorruptLines() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.corrupt
}

// DoneItems returns the items marked done for a step, in log order.
func (l *Log) DoneItems(step string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	seen := map[string]bool{}
	for _, ev := range l.events {
		if ev.Step == step && ev.Status == "done" && !seen[ev.Item] {
			seen[ev.Item] = true
			out = append(out, ev.Item)
		}
	}
	return out
}
