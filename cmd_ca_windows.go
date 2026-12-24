//go:build windows

package main

// Windows platform seams for the CA trust store, interactive
// session detection and no-echo secret input (wave3-W1).
// Stdlib syscall only - no new dependencies.

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procProcessIdToSessionId = kernel32.NewProc("ProcessIdToSessionId")
	procGetConsoleMode       = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode       = kernel32.NewProc("SetConsoleMode")
)

// interactiveSession reports whether this process runs in the
// user's interactive Windows session. Session 0 (services, SSH
// non-interactive shells) cannot show the CurrentUser Root
// consent UI - the add fails ERROR_NOT_SUPPORTED there (W2
// live evidence), so the wizard must FAIL with the exact
// command instead of claiming success.
func interactiveSession() (bool, string) {
	var sessionID uint32
	r1, _, err := procProcessIdToSessionId.Call(
		uintptr(syscall.Getpid()),
		uintptr(unsafe.Pointer(&sessionID)),
	)
	if r1 == 0 {
		return false, fmt.Sprintf("Windows session could not be determined (%v)", err)
	}
	if sessionID == 0 {
		return false, "this is a non-interactive session (session 0 / SSH) - no consent UI can appear here"
	}
	if !stdinIsTTY() && !stdoutIsTTY() {
		return false, fmt.Sprintf("session %d but no terminal attached (piped stdin/stdout)", sessionID)
	}
	return true, fmt.Sprintf("interactive session %d", sessionID)
}

func stdoutIsTTY() bool {
	info, err := os.Stdout.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func runPowerShell(script string, env map[string]string, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-Command", script)
	cmd.Env = os.Environ()
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// platformCATrustStatus queries Cert:\CurrentUser\Root for the
// thumbprint. Read-only; works from any session.
func platformCATrustStatus(info caInfo) (trusted, known bool, detail string) {
	script := `$c = Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $env:SHIKARI_CA_THUMBPRINT }; if ($c) { 'SHIKARI_CA_TRUSTED=1' } else { 'SHIKARI_CA_TRUSTED=0' }`
	out, err := runPowerShell(script, map[string]string{"SHIKARI_CA_THUMBPRINT": info.Thumbprint}, 30*time.Second)
	if err != nil {
		return false, false, "store query failed: " + tailLine(out, 160)
	}
	return caStoreContains(out, info.Thumbprint), true, "CurrentUser\\Root query by thumbprint"
}

func platformCAInstall(info caInfo) error {
	script := `Import-Certificate -FilePath $env:SHIKARI_CA_CER -CertStoreLocation Cert:\CurrentUser\Root | Out-Null; 'SHIKARI_CA_INSTALL_OK'`
	out, err := runPowerShell(script, map[string]string{"SHIKARI_CA_CER": info.CERPath}, 120*time.Second)
	if err != nil || !strings.Contains(out, "SHIKARI_CA_INSTALL_OK") {
		return fmt.Errorf("Import-Certificate failed: %s", tailLine(out, 240))
	}
	return nil
}

func platformCARemove(info caInfo) error {
	script := `Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $env:SHIKARI_CA_THUMBPRINT } | Remove-Item; 'SHIKARI_CA_REMOVE_OK'`
	out, err := runPowerShell(script, map[string]string{"SHIKARI_CA_THUMBPRINT": info.Thumbprint}, 60*time.Second)
	if err != nil || !strings.Contains(out, "SHIKARI_CA_REMOVE_OK") {
		return fmt.Errorf("Remove-Item from CurrentUser\\Root failed: %s", tailLine(out, 240))
	}
	return nil
}

const enableEchoInput = 0x0004

// readSecretNoEcho reads one line from the terminal with echo
// disabled via the console mode. The value is never printed.
// Falls back to a plain read when stdin is not a console (pipe:
// nothing echoes anyway).
func readSecretNoEcho(prompt string) (string, error) {
	fmt.Fprint(os.Stdout, prompt)
	if !stdinIsTTY() {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.TrimSpace(line), err
	}
	handle, err := syscall.GetStdHandle(syscall.STD_INPUT_HANDLE)
	if err != nil {
		return "", err
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(uintptr(handle), uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.TrimSpace(line), err
	}
	_, _, _ = procSetConsoleMode.Call(uintptr(handle), uintptr(mode&^enableEchoInput))
	line, rerr := bufio.NewReader(os.Stdin).ReadString('\n')
	_, _, _ = procSetConsoleMode.Call(uintptr(handle), uintptr(mode))
	fmt.Fprintln(os.Stdout)
	return strings.TrimSpace(line), rerr
}
