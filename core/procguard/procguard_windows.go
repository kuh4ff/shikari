//go:build windows

package procguard

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows platform state: the kill-on-close Job Object handle
// (0 until Attach creates it).
type platformState struct {
	job windows.Handle
}

// preparePlatform is a no-op on Windows: there is no process
// group to set; the Job Object is created and assigned in
// Attach, immediately after Start.
func preparePlatform(cmd *exec.Cmd, g *Guard) {}

// attachPlatform creates a Job Object with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE and assigns the child.
// Every descendant the child spawns after assignment joins
// the job automatically; closing the handle (Close, or
// shikari exiting for any reason) terminates them all.
func attachPlatform(g *Guard) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return fmt.Errorf("procguard: CreateJobObject: %w", err)
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job,
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info))); err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("procguard: SetInformationJobObject(kill-on-close): %w", err)
	}
	proc, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE,
		false, uint32(g.pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("procguard: OpenProcess(%d): %w", g.pid, err)
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		_ = windows.CloseHandle(job)
		return fmt.Errorf("procguard: AssignProcessToJobObject(%d): %w", g.pid, err)
	}
	g.plat.job = job
	return nil
}

// killTreePlatform terminates the whole job. Without a job
// (Attach failed or never ran) it falls back to
// taskkill /T /F, which walks the live parent chain --
// weaker than a job (a reparented daemon escapes it) but
// strictly better than killing only the direct child.
func killTreePlatform(g *Guard) error {
	if g.plat.job != 0 {
		if err := windows.TerminateJobObject(g.plat.job, 1); err != nil {
			return fmt.Errorf("procguard: TerminateJobObject: %w", err)
		}
		return nil
	}
	if g.pid > 0 {
		out, err := exec.Command("taskkill", "/PID", strconv.Itoa(g.pid), "/T", "/F").CombinedOutput()
		if err != nil {
			return fmt.Errorf("procguard: taskkill /T %d: %v: %s", g.pid, err, out)
		}
		return nil
	}
	if g.cmd != nil && g.cmd.Process != nil {
		return g.cmd.Process.Kill()
	}
	return nil
}

// closePlatform closes the job handle; kill-on-close reaps
// any grandchild still in the job (the amass-engine case:
// enum exited 0, engine daemon left behind).
func closePlatform(g *Guard) error {
	if g.plat.job != 0 {
		job := g.plat.job
		g.plat.job = 0
		if err := windows.CloseHandle(job); err != nil {
			return fmt.Errorf("procguard: CloseHandle(job): %w", err)
		}
	}
	return nil
}

// LiveCmdline returns (exists, command line) for pid via
// CIM -- the orphan identity check needs the real cmdline,
// tasklist's image name alone is not identity.
func LiveCmdline(pid int) (bool, string) {
	if pid <= 0 {
		return false, ""
	}
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-CimInstance Win32_Process -Filter \"ProcessId="+strconv.Itoa(pid)+"\").CommandLine").Output()
	cmdline := string(out)
	// Trim trailing CRLF without importing strings here.
	for len(cmdline) > 0 && (cmdline[len(cmdline)-1] == '\n' || cmdline[len(cmdline)-1] == '\r' || cmdline[len(cmdline)-1] == ' ') {
		cmdline = cmdline[:len(cmdline)-1]
	}
	if err != nil || cmdline == "" {
		return false, ""
	}
	return true, cmdline
}

// KillTreePID kills pid's whole tree (taskkill /T /F). Only
// for registry-matched orphans after explicit confirm --
// see SweepOrphans.
func KillTreePID(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("procguard: KillTreePID with no pid")
	}
	if err := refuseSelfPID(pid, "KillTreePID"); err != nil {
		return err
	}
	out, err := exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/T", "/F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("procguard: taskkill /T %d: %v: %s", pid, err, out)
	}
	return nil
}

// quoteBatPlatform (laneN6, fix20261221 matrix-proven): Go exec
// of a .bat/.cmd goes through cmd.exe, but Go only quotes args
// containing space/quote, so an unquoted & in a URL arg splits
// the command. Pinning SysProcAttr.CmdLine does NOT work (Go
// re-wraps it; matrix variants A/B/C/E/G all split). What works
// (variant D): pre-quote metachar args in Args and let Go build
// the command line; cmd receives the quoted arg as one token
// and %* forwarding to python strips the quotes in the CRT.
func quoteBatPlatform(cmd *exec.Cmd) {
	if cmd == nil || len(cmd.Args) == 0 {
		return
	}
	low := strings.ToLower(cmd.Args[0])
	if !strings.HasSuffix(low, ".bat") && !strings.HasSuffix(low, ".cmd") {
		return
	}
	for i := 1; i < len(cmd.Args); i++ {
		a := cmd.Args[i]
		if strings.ContainsAny(a, "&|<>^()") && !strings.ContainsAny(a, " \t\"") {
			cmd.Args[i] = "\"" + a + "\""
		}
	}
}

func quoteBatArg(a string) string {
	if a != "" && !strings.ContainsAny(a, " \t\"&|<>^%()") {
		return a
	}
	return "\"" + strings.ReplaceAll(a, "\"", "\\\"") + "\""
}
