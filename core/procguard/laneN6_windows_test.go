//go:build windows

package procguard

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Lane N6: xsstrike .bat URL with & must be quoted so cmd.exe
// does not split it into commands.
func TestLaneNBatQuoting(t *testing.T) {
	cmd := exec.Command(`D:\tools\bin\xsstrike.bat`, "-u", "https://muse.ai/x?protocol=shikari&r=shikari&v=shikari", "--skip")
	Prepare(cmd)
	// fix20261221 matrix-proven: pre-quoted Args, no CmdLine pin
	// (Go re-wraps a pinned CmdLine and the & splits again).
	if cmd.SysProcAttr != nil && cmd.SysProcAttr.CmdLine != "" {
		t.Fatal("CmdLine must not be pinned for .bat")
	}
	if cmd.Args[2] != `"https://muse.ai/x?protocol=shikari&r=shikari&v=shikari"` {
		t.Fatalf("URL arg not pre-quoted: %q", cmd.Args)
	}
	exe := exec.Command(`D:\tools\bin\httpx.exe`, "-u", "https://x/?a=1&b=2")
	Prepare(exe)
	if exe.SysProcAttr != nil && exe.SysProcAttr.CmdLine != "" {
		t.Fatal(".exe must not get CmdLine override")
	}
}

// Lane N6 execution proof: fake .bat actually runs through
// procguard and receives the & URL as ONE arg.
func TestLaneNBatExecution(t *testing.T) {
	dir := t.TempDir()
	bat := "@echo off\r\necho ARG2=%~2\r\necho ARG3=%~3\r\n"
	p := dir + `\fake.bat`
	if err := os.WriteFile(p, []byte(bat), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(context.Background(), p, "-u", "https://x.example/?a=1&r=2&v=3", "--skip")
	out, err := Output(cmd)
	if err != nil {
		t.Fatalf("bat exec: %v out=%s path=%s args=%q", err, out, cmd.Path, cmd.Args)
	}
	if !strings.Contains(string(out), "https://x.example/?a=1&r=2&v=3") {
		t.Fatalf("URL split or lost: %s", out)
	}
	if !strings.Contains(string(out), "ARG3=--skip") {
		t.Fatalf("third arg lost: %s", out)
	}
}
