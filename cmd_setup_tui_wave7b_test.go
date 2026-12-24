package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

// Bridge: printf/ask/secret round-trip through the TUI model
// without a terminal; secret input is masked in the frame.
func TestWave7BSetupBridgeAndModel(t *testing.T) {
	home := t.TempDir()
	bridge := newSetupBridge()
	sio := &setupIO{interactive: true, bridge: bridge}
	st := newSetupState()
	m := newSetupTUIModel(home, bridge, st)
	m.w, m.h = 120, 40

	done := make(chan string, 1)
	go func() {
		sio.printf("hello log line\n")
		ans := sio.askKind("gate", "do it?")
		sec, _ := sio.askSecret("cookie (hidden):")
		done <- ans + "|" + sec
	}()
	// log event
	ev := <-bridge.events
	next, _ := m.Update(setupBridgeMsg{ev: ev})
	m = next.(setupTUIModel)
	// gate prompt: press s (skip)
	ev = <-bridge.events
	next, _ = m.Update(setupBridgeMsg{ev: ev})
	m = next.(setupTUIModel)
	if m.prompt == nil || m.prompt.kind != "gate" {
		t.Fatalf("gate prompt not set: %+v", m.prompt)
	}
	next, _ = m.Update(tea.KeyPressMsg{Text: "s"})
	m = next.(setupTUIModel)
	// secret prompt: type + enter; frame must mask
	ev = <-bridge.events
	next, _ = m.Update(setupBridgeMsg{ev: ev})
	m = next.(setupTUIModel)
	for _, r := range "session=xyz" {
		next, _ = m.Update(tea.KeyPressMsg{Text: string(r)})
		m = next.(setupTUIModel)
	}
	if strings.Contains(m.View().Content, "session=xyz") {
		t.Fatal("secret visible in TUI frame")
	}
	next, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = next.(setupTUIModel)
	select {
	case got := <-done:
		if got != "s|session=xyz" {
			t.Fatalf("bridge answers wrong: %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("bridge goroutine stuck")
	}
	if len(m.log) == 0 || !strings.Contains(m.log[0], "hello log") {
		t.Fatalf("log not captured: %v", m.log)
	}
}

// Fresh-home sim: skip every step at the gate via the bridged
// runner (no external calls: skips never run step functions),
// state persists, summary complete with SKIP cards.
func TestWave7BSetupFreshHomeSkipWalkthrough(t *testing.T) {
	home := t.TempDir()
	bridge := newSetupBridge()
	sio := &setupIO{interactive: true, bridge: bridge}
	st := newSetupState()
	opts := setupOpts{skip: map[string]bool{}, only: map[string]bool{}, keyFromEnv: map[string]string{}}
	resCh := make(chan setupTUIRunResult, 1)
	go func() { resCh <- runSetupStepsBridged(home, opts, sio, st, bridge) }()
	gates, signals := 0, 0
	for {
		select {
		case ev := <-bridge.events:
			switch ev.kind {
			case "gate":
				gates++
				ev.reply <- "s"
			case "signal":
				signals++
				if ev.signal.Status != "SKIP" {
					t.Fatalf("skip walkthrough signal not SKIP: %+v", ev.signal)
				}
				if !strings.Contains(ev.signal.Detail, "skipped by operator") {
					t.Fatalf("skip consequence missing: %+v", ev.signal)
				}
			}
		case res := <-resCh:
			if res.err != nil || res.failures != 0 {
				t.Fatalf("skip walkthrough result: %+v", res)
			}
			// wave8-A: 8 gates - sessions step removed; Lane F 19 Dec: +noskip step = 9 gates
			if gates != 9 || signals != 9 {
				t.Fatalf("gates=%d signals=%d want 9/9", gates, signals)
			}
			if !st.Complete {
				t.Fatal("all-skip state must be complete (operator choices)")
			}
			if _, err := os.Stat(filepath.Join(home, "config", "setup-state.json")); err != nil {
				t.Fatalf("state not saved: %v", err)
			}
			return
		case <-time.After(20 * time.Second):
			t.Fatal("skip walkthrough stuck")
		}
	}
}

// Quit at first gate saves state, runs nothing.
func TestWave7BSetupQuitAtGate(t *testing.T) {
	home := t.TempDir()
	bridge := newSetupBridge()
	sio := &setupIO{interactive: true, bridge: bridge}
	st := newSetupState()
	opts := setupOpts{skip: map[string]bool{}, only: map[string]bool{}, keyFromEnv: map[string]string{}}
	resCh := make(chan setupTUIRunResult, 1)
	go func() { resCh <- runSetupStepsBridged(home, opts, sio, st, bridge) }()
	for {
		select {
		case ev := <-bridge.events:
			if ev.kind == "gate" {
				ev.reply <- "q"
			}
		case res := <-resCh:
			if !res.quit {
				t.Fatalf("expected quit result: %+v", res)
			}
			if st.Complete {
				t.Fatal("quit-early state must stay incomplete")
			}
			return
		case <-time.After(20 * time.Second):
			t.Fatal("quit walkthrough stuck")
		}
	}
}

// Guided sessions paste capture in-TUI (bridged): paste distinct
// cookies for test-a/test-b, skip optional roles; signal PASS,
// values never in log lines.
func TestWave7BSetupSessionsPasteCapture(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	bridge := newSetupBridge()
	sio := &setupIO{interactive: true, bridge: bridge}
	sigCh := make(chan setupSignal, 1)
	go func() { sigCh <- setupStepSessions(home, setupOpts{}, sio) }()
	cookies := []string{"session=aaa111", "session=bbb222"}
	ci := 0
	var logs []string
	for {
		select {
		case ev := <-bridge.events:
			switch ev.kind {
			case "log":
				logs = append(logs, ev.text)
			case "choice":
				if ci < 2 {
					ev.reply <- "p"
				} else {
					ev.reply <- "s"
				}
			case "secret":
				ev.reply <- cookies[ci]
				ci++
			default:
				if ev.reply != nil {
					ev.reply <- ""
				}
			}
		case sig := <-sigCh:
			if sig.Status != "PASS" {
				t.Fatalf("sessions paste signal: %+v logs=%v", sig, logs)
			}
			for _, l := range logs {
				if strings.Contains(l, "aaa111") || strings.Contains(l, "bbb222") {
					t.Fatalf("cookie value leaked to log: %s", l)
				}
			}
			return
		case <-time.After(20 * time.Second):
			t.Fatal("sessions paste stuck")
		}
	}
}

func TestWave7BParsePlainFlag(t *testing.T) {
	opts, err := parseSetupArgs([]string{"--plain"})
	if err != nil || !opts.plain {
		t.Fatalf("--plain parse: %+v %v", opts, err)
	}
}
