package toolwatch

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// Stall fixture: silent past normal+window, no signal at
// all, must die named "stalled" well before hard cap.
func TestStallKillNamedLaneC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := WatchBound(ctx, cancel, "generictool",
		5*time.Second, 100*time.Millisecond, 100*time.Millisecond,
		func() Sample { return Sample{Bytes: 0, CPUMillis: 0} })
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("silent tool was not stall-killed")
	}
	v := stop()
	if v.Reason != "stalled" {
		t.Fatalf("reason=%q want stalled", v.Reason)
	}
	if v.Elapsed > time.Second {
		t.Fatalf("stall kill too late: %s", v.Elapsed)
	}
}

// Healthy-slow: output keeps growing past soft; extension
// must carry it, no kill while progress continues.
func TestHealthySlowExtensionLaneC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var bytesN atomic.Int64
	stop := WatchBound(ctx, cancel, "generictool",
		200*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond,
		func() Sample { return Sample{Bytes: bytesN.Load(), CPUMillis: -1} })
	deadline := time.Now().Add(280 * time.Millisecond) // past soft 200ms
	for time.Now().Before(deadline) {
		bytesN.Add(10)
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case <-ctx.Done():
		t.Fatal("progressing tool killed at/after soft")
	default:
	}
	v := stop()
	if !v.Extended || v.Extensions < 1 {
		t.Fatalf("extension not granted: %+v", v)
	}
	if v.Reason != "" {
		t.Fatalf("reason=%q want empty", v.Reason)
	}
}

// Silent kill at soft: no progress, normal already passed,
// window large — soft judgement kills as timeout, not stall.
func TestSilentTimeoutAtSoftLaneC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := WatchBound(ctx, cancel, "generictool",
		200*time.Millisecond, 50*time.Millisecond, 10*time.Second,
		func() Sample { return Sample{Bytes: 0, CPUMillis: 0} })
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("silent tool not killed at soft")
	}
	if v := stop(); v.Reason != "timeout" {
		t.Fatalf("reason=%q want timeout", v.Reason)
	}
}

// Silent-by-design exemption: unknown tool with -silent argv
// gets normal=soft, so no stall kill inside the soft bound.
func TestSilentByDesignExemptionLaneC(t *testing.T) {
	if got := NormalSilentFor("unknowntool", []string{"-silent", "-json"}, 120*time.Second); got != 120*time.Second {
		t.Fatalf("normal=%s want soft 120s", got)
	}
	if got := NormalSilentFor("unknowntool", []string{"-json"}, 120*time.Second); got != 60*time.Second {
		t.Fatalf("normal=%s want soft/2 60s", got)
	}
	if got := EarliestStallKill("naabu", nil, 120*time.Second); got != 160*time.Second {
		t.Fatalf("naabu earliest stall=%s want 160s", got)
	}
}

// File growth is progress: stdout silent, -o file grows past
// soft, extension granted; argv parsing finds the file.
func TestFileGrowthExtensionLaneC(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "nuclei.jsonl")
	if err := os.WriteFile(out, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := ParseOutputFiles([]string{"nuclei", "-silent", "-o", out, "-u", "https://x.test"}); len(got) != 1 || got[0] != out {
		t.Fatalf("ParseOutputFiles=%v", got)
	}
	if got := ParseOutputFiles([]string{"arjun", "-oJ", out}); len(got) != 1 {
		t.Fatalf("arjun -oJ parse=%v", got)
	}
	if got := ParseOutputFiles([]string{"nmap", "-oX", "-"}); len(got) != 0 {
		t.Fatalf("stdout -oX - must not parse as file: %v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := Watch(ctx, cancel, Profile{
		Tool: "nuclei", Argv: []string{"nuclei", "-silent", "-o", out},
		Soft: 200 * time.Millisecond, NormalSilent: 50 * time.Millisecond,
		StallWindow: 100 * time.Millisecond, HeartbeatEvery: -1,
	}, func() Sample { return Sample{Bytes: 0, CPUMillis: -1} })
	deadline := time.Now().Add(280 * time.Millisecond)
	for time.Now().Before(deadline) {
		f, _ := os.OpenFile(out, os.O_APPEND|os.O_WRONLY, 0o644)
		_, _ = f.WriteString("{}\n")
		_ = f.Close()
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case <-ctx.Done():
		t.Fatal("file-progressing tool killed")
	default:
	}
	if v := stop(); !v.Extended {
		t.Fatalf("file growth earned no extension: %+v", v)
	}
}

// Hard cap bounds even a progressing tool, named hard-cap;
// budget HardCap=soft means no extension past soft.
func TestHardCapBoundsProgressLaneC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var bytesN atomic.Int64
	stop := Watch(ctx, cancel, Profile{
		Tool: "generictool", Soft: 200 * time.Millisecond,
		HardCap: 300 * time.Millisecond, NormalSilent: 50 * time.Millisecond,
		StallWindow: 100 * time.Millisecond, HeartbeatEvery: -1,
	}, func() Sample { return Sample{Bytes: bytesN.Add(1), CPUMillis: -1} })
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("hard cap did not bound progressing tool")
	}
	v := stop()
	if v.Reason != "hard-cap" || !v.Extended {
		t.Fatalf("verdict=%+v want hard-cap after extension", v)
	}
}

// CPU-only progress: silent output, CPU delta resets clock.
func TestCPUOnlyProgressLaneC(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var cpu atomic.Int64
	stop := WatchBound(ctx, cancel, "generictool",
		200*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond,
		func() Sample { return Sample{Bytes: 0, CPUMillis: cpu.Add(20)} })
	time.Sleep(280 * time.Millisecond)
	select {
	case <-ctx.Done():
		t.Fatal("cpu-progressing tool killed")
	default:
	}
	if v := stop(); !v.Extended {
		t.Fatalf("cpu progress earned no extension: %+v", v)
	}
}
