//go:build !windows

package procguard

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
)

var errNoPID = errors.New("procguard: KillTreePID with no pid")

func readProcCmdline(pid int) (string, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " ")), nil
}

// Non-Windows platform state: the child's process-group id
// (= child PID, set by Setpgid in preparePlatform).
type platformState struct {
	pgid int
}

// preparePlatform starts the child in its own process group
// so the whole tree can be signalled with a negative PID.
// This is the named non-Windows fallback for the Windows
// Job Object: a grandchild that calls setsid itself escapes
// the group (documented residual; the Windows job has no
// such escape).
func preparePlatform(cmd *exec.Cmd, g *Guard) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func attachPlatform(g *Guard) error {
	g.plat.pgid = g.pid
	return nil
}

func killTreePlatform(g *Guard) error {
	if g.plat.pgid > 0 && g.plat.pgid == syscall.Getpgrp() {
		return errors.New("procguard: KillTree refused: pgid is this process's own group")
	}
	if g.plat.pgid > 0 {
		// Negative PID = whole process group.
		if err := syscall.Kill(-g.plat.pgid, syscall.SIGKILL); err != nil {
			if err == syscall.ESRCH {
				return nil // group already gone
			}
			return err
		}
		return nil
	}
	if g.cmd != nil && g.cmd.Process != nil {
		return g.cmd.Process.Kill()
	}
	return nil
}

// closePlatform reaps leftover group members after the
// leader exits (daemon grandchild case). ESRCH (group
// empty) is success.
func closePlatform(g *Guard) error {
	if g.plat.pgid > 0 && g.plat.pgid == syscall.Getpgrp() {
		return errors.New("procguard: Close refused: pgid is this process's own group")
	}
	if g.plat.pgid > 0 {
		if err := syscall.Kill(-g.plat.pgid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
			return err
		}
	}
	return nil
}

// LiveCmdline returns (exists, command line) for pid from
// /proc (Linux). Without /proc it falls back to existence
// only with an empty cmdline, which CheckOrphans treats as
// pid-recycled -- conservative: never a kill candidate.
func LiveCmdline(pid int) (bool, string) {
	if pid <= 0 {
		return false, ""
	}
	if err := syscall.Kill(pid, 0); err != nil && err != syscall.EPERM {
		return false, ""
	}
	data, err := readProcCmdline(pid)
	if err != nil {
		return true, ""
	}
	return true, data
}

// KillTreePID kills pid's process group, falling back to
// the pid alone. Only for registry-matched orphans after
// explicit confirm -- see SweepOrphans.
func KillTreePID(pid int) error {
	if pid <= 0 {
		return errNoPID
	}
	if err := refuseSelfPID(pid, "KillTreePID"); err != nil {
		return err
	}
	if pid == syscall.Getpgrp() {
		return errors.New("procguard: KillTreePID refused: pid is this process's own group")
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
		return nil
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}

// quoteBatPlatform is a no-op off Windows (laneN6): .bat/.cmd
// cmd.exe metachar splitting does not exist here.
func quoteBatPlatform(cmd *exec.Cmd) {}
