package external

// Lane C toolwatch wiring (22 Dec 2026): every external exec
// choke point runs under the shared core/toolwatch watcher
// instead of a flat context.WithTimeout. Soft = the runner's
// old flat timeout (now the extension judgement time);
// progress = output bytes + output-file growth + child CPU;
// stall = named kill past normal+window; hard cap bounds
// extensions (budget-bound callers pass HardCap=remaining).
//
// runWatchedCmd owns Start/Attach/Wait/Close so the watcher
// gets the child PID for the CPU signal (procguard.RunContext
// hides it). Tree lifetime is unchanged: PrepareContext
// makes ctx cancel kill the whole tree, Close reaps daemon
// grandchildren, WaitDelay (boundToolCmd) bounds the pipe
// wait. Approve gates are upstream and untouched: the
// watcher can keep an approved tool alive on evidence, it
// can never start or re-approve one.

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"shikari/core/events"
	"shikari/core/procguard"
	"shikari/core/toolwatch"
)

// watchedRun is one watched exec outcome. Out/Stderr are the
// partial harvest on a watcher kill, exactly as on a clean
// exit — callers parse them either way, never discard.
type watchedRun struct {
	Out     []byte
	Stderr  []byte
	Err     error
	Verdict toolwatch.Verdict
}

// TimedOut reports a watcher kill (stall/timeout/hard-cap)
// in the bool shape existing callers already consume; the
// verdict reason stays available for the named note.
func (r watchedRun) TimedOut() bool { return r.Verdict.Killed() }

// runWatchedCmd runs cmd (built with a cancellable ctx the
// caller owns; cancel is the watcher's kill lever) under
// toolwatch. stdout/stderr writers may be pre-set by the
// caller (progressWriter/streaming); when nil, counting
// writers are installed and returned in the result. When
// pre-set writers are not counting writers, byte progress
// is sampled from their Len() when available.
func runWatchedCmd(ctx context.Context, cancel context.CancelFunc, cmd *exec.Cmd,
	tool string, argv []string, soft, hardCap time.Duration, outputFiles []string) watchedRun {
	return runWatchedProfile(ctx, cancel, cmd, toolwatch.Profile{
		Tool: tool, Argv: argv, Soft: soft, HardCap: hardCap,
		OutputFiles: outputFiles,
	})
}

// runWatchedProfile is runWatchedCmd with a full profile
// (e.g. interactsh poll: stall disabled, hard=window).
func runWatchedProfile(ctx context.Context, cancel context.CancelFunc, cmd *exec.Cmd,
	profile toolwatch.Profile) watchedRun {
	tool := profile.Tool
	stdoutW, _ := cmd.Stdout.(*toolwatch.CountingWriter)
	if cmd.Stdout == nil {
		stdoutW = &toolwatch.CountingWriter{}
		cmd.Stdout = stdoutW
	}
	stderrW, _ := cmd.Stderr.(*toolwatch.CountingWriter)
	if cmd.Stderr == nil {
		stderrW = &toolwatch.CountingWriter{}
		cmd.Stderr = stderrW
	}
	guard := procguard.PrepareContext(cmd)
	var childPID atomic.Int64
	stop := toolwatch.Watch(ctx, cancel, profile, func() toolwatch.Sample {
		var bytesTotal int64
		if stdoutW != nil {
			bytesTotal += stdoutW.Total()
		}
		if stderrW != nil {
			bytesTotal += stderrW.Total()
		}
		return toolwatch.Sample{
			Bytes:     bytesTotal,
			CPUMillis: toolwatch.CPUMillis(int(childPID.Load())),
		}
	})
	var runErr error
	if startErr := cmd.Start(); startErr != nil {
		runErr = startErr
	} else {
		childPID.Store(int64(cmd.Process.Pid))
		_ = guard.Attach() // tree-kill fallback armed on cancel regardless
		runErr = cmd.Wait()
	}
	_ = guard.Close() // reap leftover grandchildren, always
	verdict := stop()
	res := watchedRun{Err: runErr, Verdict: verdict}
	if stdoutW != nil {
		res.Out = stdoutW.Bytes()
	}
	if stderrW != nil {
		res.Stderr = stderrW.Bytes()
	}
	if verdict.Killed() {
		// Partial harvest is first-class in the journal at
		// every choke point, not only discovery.
		parsed := 0
		for _, line := range strings.Split(string(res.Out), "\n") {
			if strings.TrimSpace(line) != "" {
				parsed++
			}
		}
		events.Emit(events.ToolPartial(tool, verdict.Reason, len(res.Out), parsed))
	}
	return res
}

// reasonOr names a kill verdict, defaulting a hunt-cancel
// (no verdict) to "timeout" for caller failure strings.
func reasonOr(v toolwatch.Verdict) string {
	if v.Reason != "" {
		return v.Reason
	}
	return "timeout"
}

// watchNote names a watcher kill for ToolDone/journal notes:
// verdict + elapsed + which signals moved/went flat. Never
// a bare "timed out" when the truth is stalled/hard-cap.
func watchNote(tool string, soft time.Duration, v toolwatch.Verdict) string {
	return tool + " " + v.Reason + " after " + v.Elapsed.Round(time.Second).String() +
		" (soft " + soft.String() + ", extensions " + strconv.Itoa(v.Extensions) +
		", last progress " + v.LastProgressAgo.Round(time.Second).String() +
		" ago; " + v.Signals + ") - partial output kept"
}
