package external

// scheduler.go — next20261222 external scheduler shard
// checkpoint-resume. External tail was one block: kill or
// deadline lost shard accounting and resume re-ran done
// work. Shards are priority-ordered tool groups; each
// start/done/partial appends to scheduler.jsonl in the run
// dir. Resume reads it: done shards never re-run, partial
// shards resume, deadline-deferred shards are named.

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type Shard struct {
	Tool     string  `json:"tool"`
	Priority float64 `json:"priority"` // yield/cost, higher first
	Status   string  `json:"status"`   // pending|running|done|partial|deferred
	Detail   string  `json:"detail,omitempty"`
	TS       string  `json:"ts"`
}

// DefaultShardPriority is the static yield table.
var DefaultShardPriority = map[string]float64{
	"nuclei": 10, "dalfox": 9, "gxss": 7, "airixss": 6,
	"trufflehog": 6, "jsluice": 5, "jsleak": 5, "jsubfinder": 4,
	"gitleaks": 5, "afrog": 4, "xsser": 3, "arjun": 8,
}

type Scheduler struct {
	path   string
	done   map[string]bool
	shards []Shard
}

// OpenScheduler loads checkpoint state from dir (resume) or
// starts fresh. Corrupt lines are ignored, never fatal.
func OpenScheduler(dir string) *Scheduler {
	s := &Scheduler{done: map[string]bool{}}
	if dir == "" {
		return s
	}
	s.path = filepath.Join(dir, "scheduler.jsonl")
	f, err := os.Open(s.path)
	if err != nil {
		return s
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var sh Shard
		if json.Unmarshal(sc.Bytes(), &sh) == nil && sh.Tool != "" {
			s.shards = append(s.shards, sh)
			// NEXT21: latest shard verdict wins. Any-history
			// done meant a shard once marked done (incl. the
			// old nuclei not-installed skip marked done) could
			// never retry in this run dir, even after a later
			// partial. Summary() already counts latest-per-tool.
			s.done[sh.Tool] = sh.Status == "done"
		}
	}
	return s
}

// Done reports a shard completed in a previous (resumed) run.
func (s *Scheduler) Done(tool string) bool { return s != nil && s.done[tool] }

// Mark appends a shard checkpoint.
func (s *Scheduler) Mark(tool, status, detail string) {
	if s == nil {
		return
	}
	sh := Shard{Tool: tool, Priority: DefaultShardPriority[tool], Status: status,
		Detail: detail, TS: time.Now().UTC().Format(time.RFC3339)}
	s.shards = append(s.shards, sh)
	s.done[tool] = status == "done" // NEXT21 latest verdict wins
	if s.path == "" {
		return
	}
	if f, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		data, _ := json.Marshal(sh)
		_, _ = f.Write(append(data, '\n'))
		_ = f.Close()
	}
}

// Order returns tools priority-sorted (yield first), stable
// for equal priority by name.
func OrderShards(tools []string) []string {
	out := append([]string{}, tools...)
	sort.SliceStable(out, func(i, j int) bool {
		if DefaultShardPriority[out[i]] != DefaultShardPriority[out[j]] {
			return DefaultShardPriority[out[i]] > DefaultShardPriority[out[j]]
		}
		return out[i] < out[j]
	})
	return out
}

// Summary counts distinct shard states (latest per tool).
func (s *Scheduler) Summary() map[string]int {
	latest := map[string]string{}
	for _, sh := range s.shards {
		latest[sh.Tool] = sh.Status
	}
	out := map[string]int{}
	for _, st := range latest {
		out[st]++
	}
	return out
}
