package main

// `shikari ca status|install|remove` (wave3-W1): the intercept
// CA trust lifecycle. The CA cert lives at config/shikari-ca.pem
// (+ DER config/shikari-ca.cer for Import-Certificate); the key
// never leaves config/ and is never printed. Install/remove
// touch the CurrentUser Trusted Root store ONLY with explicit
// confirmation, show subject + thumbprint first, and document
// the undo. On Windows the trust add requires the interactive
// consent UI: from a non-interactive session (SSH/session-0)
// it FAILs with the exact command to run in the user's own
// terminal instead of claiming success (W2 live evidence:
// session-0 fails ERROR_NOT_SUPPORTED).

import (
	"bufio"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"shikari/core"
	"shikari/core/intercept"
)

type caInfo struct {
	Subject    string
	Thumbprint string // SHA-1, the Windows store identity
	SHA256     string
	PEMPath    string
	CERPath    string
	NotAfter   string
}

// caInfoFromPEM parses a CA cert PEM into display identity.
func caInfoFromPEM(pemBytes []byte, pemPath, cerPath string) (caInfo, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return caInfo{}, fmt.Errorf("ca: %s is not a PEM certificate", pemPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return caInfo{}, fmt.Errorf("ca: parse %s: %w", pemPath, err)
	}
	sha1Sum := sha1.Sum(cert.Raw)
	sha256Sum := sha256.Sum256(cert.Raw)
	return caInfo{
		Subject:    cert.Subject.String(),
		Thumbprint: strings.ToUpper(hex.EncodeToString(sha1Sum[:])),
		SHA256:     strings.ToUpper(hex.EncodeToString(sha256Sum[:])),
		PEMPath:    pemPath,
		CERPath:    cerPath,
		NotAfter:   cert.NotAfter.Format("2006-01-02"),
	}, nil
}

// loadCAInfo reads the existing CA identity without creating
// anything (status must not silently generate a trust root).
func loadCAInfo(home string) (caInfo, error) {
	pemPath := filepath.Join(home, "config", "shikari-ca.pem")
	cerPath := filepath.Join(home, "config", "shikari-ca.cer")
	data, err := os.ReadFile(pemPath)
	if err != nil {
		return caInfo{}, err
	}
	return caInfoFromPEM(data, pemPath, cerPath)
}

// ensureCAInfo loads or creates the CA (same generator the
// proxy uses) and writes the DER .cer beside it for
// Import-Certificate. The .cer is the public cert only.
func ensureCAInfo(home string) (caInfo, error) {
	configDir := filepath.Join(home, "config")
	ca, err := intercept.LoadOrCreateCA(configDir, false)
	if err != nil {
		return caInfo{}, err
	}
	pemPath := filepath.Join(configDir, "shikari-ca.pem")
	cerPath := filepath.Join(configDir, "shikari-ca.cer")
	info, err := caInfoFromPEM(ca.CertPEM(), pemPath, cerPath)
	if err != nil {
		return caInfo{}, err
	}
	block, _ := pem.Decode(ca.CertPEM())
	if block != nil {
		if _, err := os.Stat(cerPath); err != nil {
			_ = os.WriteFile(cerPath, block.Bytes, 0o644)
		}
	}
	return info, nil
}

// caStoreContains parses trust-store query output: either the
// PowerShell marker (SHIKARI_CA_TRUSTED=1/0) or certutil text
// with a (possibly space-separated, any-case) SHA-1 thumbprint.
func caStoreContains(output, thumbprint string) bool {
	if strings.Contains(output, "SHIKARI_CA_TRUSTED=1") {
		return true
	}
	if strings.Contains(output, "SHIKARI_CA_TRUSTED=0") {
		return false
	}
	normalize := func(s string) string {
		s = strings.ToUpper(s)
		replacer := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "")
		return replacer.Replace(s)
	}
	return thumbprint != "" && strings.Contains(normalize(output), normalize(thumbprint))
}

// caTrustGuidance is the exact per-OS trust step (NEXT21).
// Before, Linux/macOS got "import into your browser/OS trust
// store manually" -- no command, no store name, no undo --
// and the setup wizard never even offered install there
// (known=false skipped the prompt), so a Yes-everywhere user
// still landed on a browser rejecting MITM leafs with no
// named next step. Consequence is stated plainly: auth
// capture itself does NOT need the CA (direct login, no
// proxy); recorded-traffic browsing through the intercept
// proxy does.
func caTrustGuidance(goos string, info caInfo) string {
	switch goos {
	case "windows":
		return "run `shikari ca install` in your own interactive terminal (CurrentUser Trusted Root, consent UI; undo: `shikari ca remove`)"
	case "darwin":
		return "run `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db " + info.PEMPath + "` and approve, then `shikari ca status` (undo: `security delete-certificate -Z " + info.Thumbprint + " ~/Library/Keychains/login.keychain-db`)"
	default: // linux + other unix: Chrome/Chromium NSS DB
		return "run `shikari ca install` (imports into your Chrome/Chromium NSS DB ~/.pki/nssdb via certutil; needs libnss3-tools/nss-tools; undo: `shikari ca remove`); Firefox uses its own store: Settings > Privacy & Security > Certificates > Import " + info.PEMPath
	}
}

const caConsequence = "browser rejects in-scope HTTPS MITM leafs, so proxy-recorded browsing (R6/recorded traffic for IDOR replay) is degraded; auth capture login itself is direct and unaffected"

// caTrustStatus is the platform seam: (trusted, known, detail).
var caTrustStatus = platformCATrustStatus

// caPlatformInstall is the install seam (NEXT23): tests stub
// it so a wizard-consent pin never touches a real trust store.
var caPlatformInstall = platformCAInstall

func cmdCA(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	if len(args) == 0 {
		printCommandHelp("ca")
		return fmt.Errorf("usage: shikari ca status|install|remove [--confirm]")
	}
	confirm := hasFlag(args, "--confirm")
	switch args[0] {
	case "status":
		return caStatus(home)
	case "install":
		return caInstall(home, confirm, os.Stdin, os.Stdout)
	case "remove":
		return caRemove(home, confirm, os.Stdin, os.Stdout)
	default:
		return fmt.Errorf("unknown ca subcommand %q (status, install, remove)", args[0])
	}
}

func printCAInfo(info caInfo) {
	fmt.Printf("ca subject:    %s\n", info.Subject)
	fmt.Printf("ca thumbprint: %s (SHA-1, Windows store identity)\n", info.Thumbprint)
	fmt.Printf("ca sha256:     %s\n", info.SHA256)
	fmt.Printf("ca cert:       %s (DER: %s, expires %s)\n", info.PEMPath, info.CERPath, info.NotAfter)
}

func caStatus(home string) error {
	info, err := loadCAInfo(home)
	if err != nil {
		fmt.Println("[WARN] ca       no intercept CA generated yet")
		fmt.Println("       fix: run `shikari setup` or `shikari ca install` (generates config/shikari-ca.pem + key, owner-only)")
		return nil
	}
	printCAInfo(info)
	trusted, known, detail := caTrustStatus(info)
	switch {
	case known && trusted:
		fmt.Printf("[PASS] ca       trusted in the user trust store (%s)\n", detail)
		fmt.Println("       undo: `shikari ca remove` (explicit confirm; removes only this thumbprint)")
	case known && !trusted:
		fmt.Printf("[WARN] ca       NOT trusted in the user trust store (%s) - %s\n", detail, caConsequence)
		fmt.Println("       fix: " + caTrustGuidance(runtime.GOOS, info))
	default:
		fmt.Printf("[WARN] ca       trust state unknown on %s (%s) - %s\n", runtime.GOOS, detail, caConsequence)
		fmt.Println("       fix: " + caTrustGuidance(runtime.GOOS, info))
	}
	return nil
}

// confirmCAAction requires an explicit typed confirmation in an
// interactive terminal, or --confirm from automation. It never
// defaults to yes.
func confirmCAAction(verb string, info caInfo, confirm bool, stdin *os.File) bool {
	printCAInfo(info)
	if confirm {
		fmt.Printf("ca %s: --confirm given, proceeding\n", verb)
		return true
	}
	if !stdinIsTTY() {
		fmt.Printf("ca %s: refusing without confirmation - re-run interactively or pass --confirm\n", verb)
		return false
	}
	fmt.Printf("ca %s will %s this certificate in your user trust store (Windows CurrentUser Root / Linux Chrome NSS DB).\n", verb,
		map[string]string{"install": "ADD", "remove": "REMOVE"}[verb])
	return confirmTypedWord(bufio.NewReader(stdin), os.Stdout, verb)
}

// confirmTypedWord accepts the verb, "yes" or "y" in any case
// (trimmed). One re-prompt with the exact expected input is given
// before refusing, so a lowercase "install" never hard-errors.
func confirmTypedWord(reader *bufio.Reader, out io.Writer, verb string) bool {
	word := strings.ToUpper(verb)
	for attempt := 0; attempt < 2; attempt++ {
		fmt.Fprintf(out, "type %s to proceed (or yes/y, any case): ", word)
		line, _ := reader.ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans == strings.ToLower(verb) || ans == "yes" || ans == "y" {
			return true
		}
		if attempt == 0 {
			fmt.Fprintf(out, "not recognised - type exactly %s (or yes/y), or anything else to cancel.\n", word)
		}
	}
	return false
}

func caInstall(home string, confirm bool, stdin *os.File, stdout *os.File) error {
	info, err := ensureCAInfo(home)
	if err != nil {
		return fmt.Errorf("ca install: %s", core.Redact(err.Error()))
	}
	if trusted, known, _ := caTrustStatus(info); known && trusted {
		printCAInfo(info)
		fmt.Println("[PASS] ca       already trusted in the user trust store - nothing to do")
		fmt.Println("       undo: `shikari ca remove`")
		return nil
	}
	if ok, why := interactiveSession(); !ok && !confirm {
		printCAInfo(info)
		return fmt.Errorf("ca install: FAIL - %s; run this in your own terminal: `shikari ca install` (then confirm). Exact step: %s", why, caTrustGuidance(runtime.GOOS, info))
	}
	if !confirmCAAction("install", info, confirm, stdin) {
		return fmt.Errorf("ca install: not confirmed - nothing changed")
	}
	if err := caPlatformInstall(info); err != nil {
		return fmt.Errorf("ca install: FAIL - %v; exact step: %s", err, caTrustGuidance(runtime.GOOS, info))
	}
	trusted, known, detail := caTrustStatus(info)
	if !known || !trusted {
		return fmt.Errorf("ca install: FAIL - store does not show thumbprint %s after install (%s); do not trust a success claim - check `shikari ca status`", info.Thumbprint, detail)
	}
	fmt.Printf("[PASS] ca       trusted in the user trust store, thumbprint %s verified in store\n", info.Thumbprint)
	fmt.Println("       undo: `shikari ca remove` (removes only this thumbprint)")
	return nil
}

func caRemove(home string, confirm bool, stdin *os.File, stdout *os.File) error {
	info, err := loadCAInfo(home)
	if err != nil {
		return fmt.Errorf("ca remove: no CA cert at config/shikari-ca.pem - nothing to remove by thumbprint")
	}
	if trusted, known, _ := caTrustStatus(info); known && !trusted {
		printCAInfo(info)
		fmt.Println("[PASS] ca       not in the user trust store - nothing to remove")
		return nil
	}
	if ok, why := interactiveSession(); !ok && !confirm {
		printCAInfo(info)
		return fmt.Errorf("ca remove: FAIL - %s; run this in your own terminal: `shikari ca remove` (then confirm)", why)
	}
	if !confirmCAAction("remove", info, confirm, stdin) {
		return fmt.Errorf("ca remove: not confirmed - nothing changed")
	}
	if err := platformCARemove(info); err != nil {
		return fmt.Errorf("ca remove: FAIL - %v", err)
	}
	trusted, known, _ := caTrustStatus(info)
	if known && trusted {
		return fmt.Errorf("ca remove: FAIL - thumbprint %s still in store after remove; check `shikari ca status`", info.Thumbprint)
	}
	fmt.Printf("[PASS] ca       removed thumbprint %s from the user trust store (cert files kept in config/)\n", info.Thumbprint)
	return nil
}
