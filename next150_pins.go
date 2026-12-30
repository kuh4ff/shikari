package main

// NEXT150 secret-route pins (30 Dec 2026 IST): teen raaste,
// secret chat/file se bahar. (a) Tool keys: user apne
// terminal me `shikari keys add` masked TTY / --from-env ->
// live validate -> config/keys.yaml 0600, print sirf last-4.
// (b) AI/Luna env-only (SHIKARI_AI_API_KEY), disk par kabhi
// nahi, wapas render kabhi nahi. (c) Session: capture khud
// padhta hai, store 0600 hash-only. Vault material agent
// chat me nahi mangega, file me nahi likhega, wapas nahi
// dikhayega, SHIKARI me khud nahi dalega — sirf command +
// status. Chat-exposed key = vendor par rotate.

import (
	"fmt"
	"strings"

	"shikari/core/luna"
	"shikari/tools"
)

// lunaOffLine is the one Luna OFF line for every surface.
func lunaOffLine() string { return luna.OffLine }

// secretScanSurface is the NEXT150 pin over journal export /
// TUI dump / doctor / keys list-test / report bundle text:
// fixture secret ghuse to scan pakde, scan value print na
// kare (scanBundleBytes value withheld rakhta hai).
func secretScanSurface(name, text string) error {
	return scanBundleBytes(name, []byte(text))
}

// secretRedactSurface redacts before a surface renders.
func secretRedactSurface(text string) string {
	return redactBundleText(text)
}

// cmdAuthLabShape prints the Auth5 lab-login argv shape
// (hash placeholder only, nothing runs). Approve-gated
// classes (cewl brute-force, cloud write/enumeration,
// zaproxy bahar bind) bina per-run approve ran 0.
func cmdAuthLabShape(args []string) error {
	tool := ""
	if len(args) > 0 {
		tool = args[0]
	}
	base := flagVal(args, "--target", "http://127.0.0.1")
	argv, note, ok := tools.Auth5LabShape(tool, base)
	if !ok {
		return fmt.Errorf("auth lab-shape: tool must be one of %s", strings.Join(tools.Auth5Tools, ", "))
	}
	fmt.Printf("auth lab-shape %s: %s\n  note: %s\n  lab shape only — live/auth daava nahi, distinct +0, approve bina ran 0\n",
		tool, strings.Join(argv, " "), note)
	return nil
}
