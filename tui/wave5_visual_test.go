package tui

import (
	"strings"
	"testing"
	"time"

	"shikari/core/events"
)

func TestWave5HumanEventNoRawSpam(t *testing.T) {
	exit := 0
	ev := events.Event{Ts: time.Now(), Type: events.TypeToolStart, Item: "katana",
		Argv: []string{"katana", "-u", "https://x:8080", "-seed", "abc123hash"}}
	line := humanEvent(ev)
	if strings.Contains(line, "seed") || strings.Contains(line, "abc123") || strings.Contains(line, "-u") {
		t.Fatalf("human line leaks raw argv: %s", line)
	}
	done := events.Event{Ts: time.Now(), Type: events.TypeToolDone, Item: "katana", Exit: &exit, Ms: 42}
	if !strings.Contains(humanEvent(done), "finished") {
		t.Fatal("tool done human line wrong")
	}
}

func TestWave5DedupeFindingsNever(t *testing.T) {
	var evs []events.Event
	for i := 0; i < 5; i++ {
		evs = append(evs, events.Event{Ts: time.Now(), Type: events.TypeStepHeartbeat, Step: "discover", Probes: 3})
	}
	for i := 0; i < 3; i++ {
		evs = append(evs, events.Event{Ts: time.Now(), Type: events.TypeValidateVerdict, Item: "h07", Verdict: "candidate"})
	}
	lines := dedupeHumanLines(evs)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "x5") {
		t.Fatalf("heartbeat dedupe x5 missing: %s", joined)
	}
	if strings.Count(joined, "validate h07") != 3 {
		t.Fatalf("findings must never dedupe: %s", joined)
	}
}

func TestWave5ProgressAndStepperAndHeader(t *testing.T) {
	if !strings.Contains(progressBar(3, 10, 10, "hunters"), "3/10") {
		t.Fatal("real-total bar wrong")
	}
	if !strings.Contains(progressBar(0, 0, 10, "discover"), "total unknown") {
		t.Fatal("unknown total must be spinner+action, not fake bar")
	}
	s := stepperLine("hunt", map[string]bool{"discover": true})
	if !strings.Contains(s, "✓ discover") || !strings.Contains(s, "▸ HUNT") {
		t.Fatalf("stepper: %s", s)
	}
	h := headerLineW5("zerodha.com", "discover", 12, 0, false, 120)
	if strings.Count(h, "AI off") != 1 {
		t.Fatalf("AI state must appear once: %s", h)
	}
	if len(headerLineW5("verylongtarget.example.com", "discover", 12, 0, false, 40)) > 40 {
		t.Fatal("header must fit width")
	}
}

func TestWave5GoldenFrames(t *testing.T) {
	var evs []events.Event
	for i := 0; i < 20; i++ {
		evs = append(evs, events.Event{Ts: time.Now(), Type: events.TypeHunterStart, Item: "h07_ssrf"})
	}
	for _, size := range [][2]int{{80, 24}, {120, 40}, {160, 50}} {
		frame := renderFrameW5(size[0], size[1], "zerodha.com", "discover", evs, 0, 121)
		for _, line := range strings.Split(frame, "\n") {
			// strip ANSI for width check
			plain := line
			for strings.Contains(plain, "\x1b[") {
				i := strings.Index(plain, "\x1b[")
				j := strings.Index(plain[i:], "m")
				if j < 0 {
					break
				}
				plain = plain[:i] + plain[i+j+1:]
			}
			if len([]rune(plain)) > size[0]+4 {
				t.Fatalf("frame %dx%d line too wide: %q", size[0], size[1], plain)
			}
		}
		if !strings.Contains(frame, "x20") {
			t.Fatalf("frame %dx%d missing dedupe: %s", size[0], size[1], frame)
		}
	}
	t.Setenv("NO_COLOR", "1")
	if activePalette().Name != "mono" {
		t.Fatal("NO_COLOR must select mono palette")
	}
	if !strings.Contains(activePalette().tag("fail"), "FAIL") {
		t.Fatal("tag must carry word without colour")
	}
}
