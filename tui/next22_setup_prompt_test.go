package tui

// NEXT22: at 80x24 the compact setup frame shed its tail
// (prompt + footer) once a step logged lines, so an in-step
// yes/no (CA trust install, OAST restart) was invisible and
// the wizard looked hung. The prompt must always render.

import (
	"strings"
	"testing"
	"time"
)

func TestNext22SetupPromptVisible80x24WithLog(t *testing.T) {
	var steps []SetupStepView
	for _, id := range []string{"target", "chrome", "ca", "oast", "keys", "ai", "wsl", "tools", "noskip"} {
		steps = append(steps, SetupStepView{ID: id, Title: id + " step title here", Status: "PENDING",
			Consequence: "consequence text that wraps over more than one line at eighty columns wide"})
	}
	steps[2].Status = "RUNNING"
	var log []string
	for i := 0; i < 12; i++ {
		log = append(log, "  CA cert: /home/user/.config/shikari/config/shikari-ca.pem (DER path also long)")
	}
	st := SetupFrameState{
		Home: "/home/user/.config/shikari", Steps: steps, Current: 2,
		Elapsed: time.Second, Log: log,
		Prompt: "install CA trust now? [y/N]:   (press y or n - no Enter needed; Enter = default)",
	}
	frame := stripANSI(RenderSetupFrame(st, 80, 24))
	if !strings.Contains(frame, "install CA trust now?") {
		t.Fatalf("yes/no prompt invisible at 80x24:\n%s", frame)
	}
	if !strings.Contains(frame, "enter do/confirm") {
		t.Fatalf("footer invisible at 80x24:\n%s", frame)
	}
	if n := len(strings.Split(frame, "\n")); n > 24 {
		t.Fatalf("frame %d lines > 24:\n%s", n, frame)
	}
}
