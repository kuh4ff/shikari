package external

import (
	"os/exec"
	"time"

	"shikari/core/procguard"
)

// toolWaitDelay bounds how long a tool runner may block in
// Wait/Output after the tool process has exited or its context
// timeout has fired. A context timeout alone is NOT a bound:
// exec.CommandContext kills the direct child, but Output/Run
// still waits for the stdout/stderr pipes to reach EOF, and a
// grandchild that inherited those pipes (a tool that daemonises
// a helper, a shell wrapper's surviving child, a browser the
// tool spawned) can hold them open indefinitely. That is
// exactly how the 15 Dec 2026 full suite hung for the whole
// 60m go-test timeout inside RunDalfox's cmd.Output()
// (TestEventsStreamTwinHunt): dalfox's own 240s context fired,
// the pipe never closed, and nothing returned.
//
// WaitDelay is the standard-library backstop for this (the
// same lesson tools/install.go and tools/verify.go already
// apply): after the process exits or the context is cancelled,
// Wait gives the pipes this long to drain, then closes them
// and returns. 5s is generous for a tool flushing its last
// output and far below every runner timeout in this package,
// so a healthy run never notices it. It is a var, not a const,
// so tests can shrink it.
var toolWaitDelay = 5 * time.Second

// boundToolCmd applies toolWaitDelay to cmd and returns it, so
// every external-tool exec site in this package is bounded the
// same way: ctx timeout kills the tool, WaitDelay bounds the
// pipe wait afterwards. Wrap the CommandContext /
// WSLCommandContext result at construction, before Output/Run.
//
// Lane C zombie fix: WaitDelay bounds the WAIT, it never
// killed the tree. Execution must go through runBoundCmd /
// outputBoundCmd below (procguard tree lifetime: Job Object
// on Windows, process group on Unix, ctx cancel = tree kill,
// run-end reap of daemon grandchildren). A site still calling
// cmd.Run()/cmd.Output() directly is unguarded -- the apply
// list in LANE-REPORT names every site.
func boundToolCmd(cmd *exec.Cmd) *exec.Cmd {
	if cmd != nil {
		cmd.WaitDelay = toolWaitDelay
	}
	return cmd
}

// runBoundCmd is cmd.Run with tree lifetime, for
// CommandContext cmds built via boundToolCmd.
func runBoundCmd(cmd *exec.Cmd) error {
	return procguard.RunContext(cmd)
}

// outputBoundCmd is cmd.Output with tree lifetime, for
// CommandContext cmds built via boundToolCmd. Mirrors
// os/exec Output semantics (ExitError.Stderr captured when
// cmd.Stderr is nil).
func outputBoundCmd(cmd *exec.Cmd) ([]byte, error) {
	return procguard.Output(cmd)
}
