//go:build !windows

package main

// Non-Windows platform seams. NEXT21: Linux trust is no
// longer "unknown, import manually" -- Chrome/Chromium on
// Linux reads the per-user NSS DB (~/.pki/nssdb), so status
// queries it by thumbprint and install/remove use certutil
// against that same DB (own user store only, explicit
// confirm upstream, undo named). Without certutil the state
// stays honestly unknown with the exact install step.
// macOS: login keychain query via `security`; install stays
// a named manual step (trust-settings UI cannot be faked).

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func interactiveSession() (bool, string) {
	if !stdinIsTTY() {
		return false, "stdin is not a terminal (non-interactive session)"
	}
	return true, "interactive terminal"
}

// nssDBDir is Chrome/Chromium's per-user NSS database on Linux.
func nssDBDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".pki", "nssdb")
}

func runCertutil(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "certutil", args...).CombinedOutput()
	return string(out), err
}

// nssThumbprints exports every cert in the NSS DB and returns
// their SHA-1 thumbprints (bounded). known=false when the DB
// or certutil is absent -- never a claimed state.
func nssThumbprints() (prints []string, known bool, detail string) {
	if _, err := exec.LookPath("certutil"); err != nil {
		return nil, false, "certutil not installed (Debian/Ubuntu: `sudo apt install libnss3-tools`; Fedora: `sudo dnf install nss-tools`; Arch: `sudo pacman -S nss`)"
	}
	db := nssDBDir()
	if db == "" {
		return nil, false, "home directory unknown, NSS DB path cannot be resolved"
	}
	if _, err := os.Stat(filepath.Join(db, "cert9.db")); err != nil {
		// No DB yet = Chrome has never created one = CA is
		// definitely not trusted there. That is known.
		return nil, true, "no NSS DB at " + db + " yet (Chrome trust store empty)"
	}
	out, err := runCertutil("-d", "sql:"+db, "-L")
	if err != nil {
		return nil, false, "certutil list failed: " + tailLine(out, 160)
	}
	var nicknames []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Certificate Nickname") || strings.HasPrefix(line, "Trust Attributes") {
			continue
		}
		// Nickname may contain spaces; trust flags are the
		// last field (e.g. "CT,C,C" / "C,,").
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		nick := strings.TrimSpace(strings.TrimSuffix(line, fields[len(fields)-1]))
		if nick != "" {
			nicknames = append(nicknames, nick)
		}
		if len(nicknames) >= 64 {
			break
		}
	}
	for _, nick := range nicknames {
		pemOut, err := runCertutil("-d", "sql:"+db, "-L", "-n", nick, "-a")
		if err != nil {
			continue
		}
		if info, err := caInfoFromPEM([]byte(pemOut), "", ""); err == nil {
			prints = append(prints, info.Thumbprint)
		}
	}
	return prints, true, "NSS DB " + db + " queried by thumbprint (Chrome/Chromium trust store)"
}

func platformCATrustStatus(info caInfo) (trusted, known bool, detail string) {
	if runtime.GOOS == "darwin" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "security", "find-certificate", "-a", "-Z",
			filepath.Join(os.Getenv("HOME"), "Library", "Keychains", "login.keychain-db")).CombinedOutput()
		if err != nil {
			return false, false, "login keychain query failed: " + tailLine(string(out), 160)
		}
		return caStoreContains(string(out), info.Thumbprint), true, "login keychain queried by SHA-1 hash"
	}
	prints, known, detail := nssThumbprints()
	if !known {
		return false, false, detail
	}
	for _, p := range prints {
		if strings.EqualFold(p, info.Thumbprint) {
			return true, true, detail
		}
	}
	return false, true, detail
}

func platformCAInstall(info caInfo) error {
	if runtime.GOOS == "darwin" {
		return fmt.Errorf("macOS trust install needs the keychain trust UI: run `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db %s` in your terminal and approve, then verify `shikari ca status` (thumbprint %s)", info.PEMPath, info.Thumbprint)
	}
	if _, err := exec.LookPath("certutil"); err != nil {
		return fmt.Errorf("certutil missing - install it first (Debian/Ubuntu: `sudo apt install libnss3-tools`; Fedora: `sudo dnf install nss-tools`; Arch: `sudo pacman -S nss`), then re-run `shikari ca install`")
	}
	db := nssDBDir()
	if db == "" {
		return fmt.Errorf("home directory unknown, NSS DB path cannot be resolved")
	}
	if err := os.MkdirAll(db, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(db, "cert9.db")); err != nil {
		if out, err := runCertutil("-d", "sql:"+db, "-N", "--empty-password"); err != nil {
			return fmt.Errorf("create NSS DB: %s", tailLine(out, 200))
		}
	}
	// Refuse to clobber a different cert under our nickname.
	if prints, known, _ := nssThumbprints(); known {
		for _, p := range prints {
			if strings.EqualFold(p, info.Thumbprint) {
				return nil // already trusted
			}
		}
	}
	out, err := runCertutil("-d", "sql:"+db, "-A", "-t", "C,,", "-n", "shikari-ca", "-i", info.PEMPath)
	if err != nil {
		return fmt.Errorf("certutil import into %s failed: %s (if nickname shikari-ca exists for a different cert, remove it first: `certutil -d sql:%s -D -n shikari-ca`)", db, tailLine(out, 200), db)
	}
	return nil
}

func platformCARemove(info caInfo) error {
	if runtime.GOOS == "darwin" {
		return fmt.Errorf("macOS trust remove is manual: `security delete-certificate -Z %s ~/Library/Keychains/login.keychain-db`, then verify `shikari ca status`", info.Thumbprint)
	}
	if _, err := exec.LookPath("certutil"); err != nil {
		return fmt.Errorf("certutil missing - install libnss3-tools (apt) / nss-tools (dnf) / nss (pacman), then re-run `shikari ca remove`")
	}
	db := nssDBDir()
	// Only remove when the stored cert IS ours (thumbprint).
	trusted, known, _ := platformCATrustStatus(info)
	if known && !trusted {
		return nil
	}
	out, err := runCertutil("-d", "sql:"+db, "-D", "-n", "shikari-ca")
	if err != nil {
		return fmt.Errorf("certutil remove from %s failed: %s (manual: `certutil -d sql:%s -L` to find the nickname holding thumbprint %s, then `-D -n <nickname>`)", db, tailLine(out, 200), db, info.Thumbprint)
	}
	return nil
}

// readSecretNoEcho disables terminal echo via stty when a TTY
// is attached; a pipe never echoes. The value is never printed.
func readSecretNoEcho(prompt string) (string, error) {
	fmt.Fprint(os.Stdout, prompt)
	if stdinIsTTY() {
		off := exec.Command("stty", "-echo")
		off.Stdin = os.Stdin
		if err := off.Run(); err == nil {
			defer func() {
				on := exec.Command("stty", "echo")
				on.Stdin = os.Stdin
				_ = on.Run()
				fmt.Fprintln(os.Stdout)
			}()
		}
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimSpace(line), err
}
