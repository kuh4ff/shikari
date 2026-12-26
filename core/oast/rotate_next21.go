package oast

// NEXT21: interactions JSONL rotation. The managed client
// appends to config/oast-interactions.jsonl forever
// (append-only was deliberate: late callbacks survive the
// stdout-log truncation a restart needs), but unbounded
// growth meant every harvest/FindInLogs tail-read scanned a
// file that only ever grew, and disk quota died on it.
// Rotation is size+age bounded with a small keep count, and
// rotated files stay in the harvest log list
// (oastInteractionsLogs) so a callback that landed before
// rotation still resolves after it.
//
// Safety: rotation runs only BEFORE a new client spawns
// (startManagedOASTTimeout). Renaming the file under a live
// client would send its writes to the renamed inode and the
// fresh path would stay empty -- a silent callback black
// hole. A live oversized file is named in doctor/setup and
// rotates on the next restart instead.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

// Rotation defaults: 8 MiB matches the FindInLogs tail read,
// so one file is always fully searchable; keep 3 rotated
// (<=32 MiB total worst case); rotated evidence older than
// 30 days is pruned (correlation records keep the verdict).
const (
	InteractionsMaxBytes = 8 << 20
	InteractionsMaxAge   = 30 * 24 * time.Hour
	InteractionsKeep     = 3
)

// RotateOpts bounds one rotation. Zero fields take defaults.
type RotateOpts struct {
	MaxBytes int64
	MaxAge   time.Duration
	Keep     int
	Now      time.Time
}

func (o RotateOpts) withDefaults() RotateOpts {
	if o.MaxBytes <= 0 {
		o.MaxBytes = InteractionsMaxBytes
	}
	if o.MaxAge <= 0 {
		o.MaxAge = InteractionsMaxAge
	}
	if o.Keep <= 0 {
		o.Keep = InteractionsKeep
	}
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	return o
}

// RotatedPaths lists existing rotated siblings newest-first
// (path.1, path.2, ...), bounded by keep.
func RotatedPaths(path string, keep int) []string {
	if keep <= 0 {
		keep = InteractionsKeep
	}
	var out []string
	for i := 1; i <= keep; i++ {
		p := path + "." + strconv.Itoa(i)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			out = append(out, p)
		}
	}
	return out
}

// RotateInteractions prunes stale/excess rotated files and,
// when the live file exceeds the size bound or is older than
// the age bound, shifts it to path.1 (older shifts up, the
// oldest beyond keep is removed). Returns a human note (""
// when nothing rotated). The caller must guarantee no client
// holds the file open (pre-spawn only, see header).
func RotateInteractions(path string, opts RotateOpts) (string, error) {
	opts = opts.withDefaults()
	// Prune: rotated files beyond keep or past max age.
	// Glob catches stray .4/.5 from an older keep setting.
	matches, _ := filepath.Glob(path + ".*")
	var rotated []string
	for _, m := range matches {
		suffix := m[len(path)+1:]
		if _, err := strconv.Atoi(suffix); err == nil {
			rotated = append(rotated, m)
		}
	}
	sort.Strings(rotated)
	for _, p := range rotated {
		n, _ := strconv.Atoi(p[len(path)+1:])
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if n > opts.Keep || opts.Now.Sub(fi.ModTime()) > opts.MaxAge {
			_ = os.Remove(p)
		}
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", nil // nothing to rotate; prune already done
	}
	if fi.Size() == 0 {
		return "", nil
	}
	age := opts.Now.Sub(fi.ModTime())
	if fi.Size() <= opts.MaxBytes && age <= opts.MaxAge {
		return "", nil
	}
	// Shift oldest-first so no rename clobbers a sibling.
	for i := opts.Keep - 1; i >= 1; i-- {
		src := path + "." + strconv.Itoa(i)
		dst := path + "." + strconv.Itoa(i+1)
		if i+1 > opts.Keep {
			_ = os.Remove(src)
			continue
		}
		_ = os.Remove(dst) // Windows rename cannot overwrite
		_ = os.Rename(src, dst)
	}
	if opts.Keep == 1 {
		_ = os.Remove(path + ".1")
	}
	if err := os.Rename(path, path+".1"); err != nil {
		return "", fmt.Errorf("rotate interactions log: %w", err)
	}
	reason := fmt.Sprintf("%d bytes over %d bound", fi.Size(), opts.MaxBytes)
	if fi.Size() <= opts.MaxBytes {
		reason = fmt.Sprintf("age %s over %s bound", age.Round(time.Hour), opts.MaxAge)
	}
	return fmt.Sprintf("interactions log rotated (%s -> %s.1, keep %d, rotated files stay harvestable)", reason, filepath.Base(path), opts.Keep), nil
}
