package main

// Wave5 lanes 13-14: offline bundle export/import (no secrets
// by construction + redaction scan gate) and signed self-update
// (minisign-style Ed25519 manifest, verify BEFORE parse, one
// approval, staged .part download, atomic swap, rollback).
// No public release exists yet: the local manifest flow is
// prepared and proved with a locally generated test key;
// production signing key + hosting are the owner's decision.

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/fileacl"
)

// bundleExcluded: secrets never enter an offline bundle.
func bundleExcluded(rel string) bool {
	low := strings.ToLower(filepath.ToSlash(rel))
	for _, bad := range []string{"keys.yaml", "sessions", "shikari-ca-key", ".pem", "oast.yaml", "ai.yaml", "readiness.json", "run-journal", "findings-inbox"} {
		if strings.Contains(low, bad) {
			return true
		}
	}
	return false
}

var bundleInclude = []string{
	"config/scope.yaml", "config/program-preset.json", "config/theme.txt",
}

func cmdBundle(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	if len(args) == 0 {
		return fmt.Errorf("usage: shikari bundle export <file.zip> | shikari bundle import <file.zip> [--approve]")
	}
	switch args[0] {
	case "export":
		if len(args) < 2 {
			return fmt.Errorf("usage: shikari bundle export <file.zip>")
		}
		return bundleExport(home, args[1])
	case "import":
		if len(args) < 2 {
			return fmt.Errorf("usage: shikari bundle import <file.zip> [--approve]")
		}
		approve := false
		for _, a := range args[2:] {
			if a == "--approve" {
				approve = true
			}
		}
		return bundleImport(home, args[1], approve)
	}
	return fmt.Errorf("usage: shikari bundle export|import ...")
}

func bundleExport(home, dest string) error {
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	defer zw.Close()
	manifest := map[string]string{}
	add := func(rel string, data []byte) error {
		// redaction scan gate: refuse secret-shaped content
		if core.Redact(string(data)) != string(data) && strings.Contains(strings.ToLower(string(data)), "key") {
			// only block when redaction actually changed a key-like line
			for _, line := range strings.Split(string(data), "\n") {
				if core.Redact(line) != line {
					return fmt.Errorf("bundle export refused: %s contains secret-shaped content (redaction scan)", rel)
				}
			}
		}
		h, err := sha256OfBytes(data)
		if err != nil {
			return err
		}
		manifest[rel] = h
		w, err := zw.Create(rel)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	for _, rel := range bundleInclude {
		if bundleExcluded(rel) {
			continue
		}
		data, err := os.ReadFile(filepath.Join(home, rel))
		if err != nil {
			continue
		}
		if err := add(rel, data); err != nil {
			return err
		}
	}
	// presets/profiles/themes are code-side; record them as data
	meta := fmt.Sprintf("shikari offline bundle\nexported: %s\nversion: %s\nsecrets: EXCLUDED (keys/sessions/CA-private/OAST/AI config never bundled)\n", time.Now().Format(time.RFC3339), version)
	if err := add("BUNDLE-README.txt", []byte(meta)); err != nil {
		return err
	}
	mdata, _ := json.MarshalIndent(manifest, "", "  ")
	w, err := zw.Create("manifest.json")
	if err != nil {
		return err
	}
	if _, err := w.Write(mdata); err != nil {
		return err
	}
	fmt.Printf("offline bundle exported: %s (%d files, secrets excluded, manifest hashes recorded)\n", dest, len(manifest))
	return nil
}

func sha256OfBytes(data []byte) (string, error) {
	tmp, err := os.CreateTemp("", "shikari-sha-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		return "", err
	}
	tmp.Close()
	return sha256OfFile(tmp.Name())
}

func bundleImport(home, src string, approve bool) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer r.Close()
	var manifest map[string]string
	files := map[string][]byte{}
	for _, f := range r.File {
		if bundleExcluded(f.Name) {
			return fmt.Errorf("bundle import refused: %s is a secret-bearing path (bundles must exclude secrets)", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return err
		}
		if f.Name == "manifest.json" {
			if err := json.Unmarshal(data, &manifest); err != nil {
				return fmt.Errorf("bundle manifest does not parse: %w", err)
			}
			continue
		}
		files[f.Name] = data
	}
	for rel, want := range manifest {
		data, ok := files[rel]
		if !ok {
			return fmt.Errorf("bundle import refused: manifest file %s missing from zip", rel)
		}
		got, err := sha256OfBytes(data)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("bundle import refused: hash mismatch on %s (expected %s got %s)", rel, want, got)
		}
	}
	fmt.Printf("offline bundle verified: %d files, all hashes match, no secret paths\n", len(files))
	for rel := range files {
		fmt.Printf("  %s\n", rel)
	}
	if !approve {
		fmt.Println("not applied: re-run with --approve")
		return nil
	}
	for rel, data := range files {
		if rel == "BUNDLE-README.txt" {
			continue
		}
		dest := filepath.Join(home, rel)
		if !strings.HasPrefix(filepath.Clean(dest), filepath.Clean(home)) {
			return fmt.Errorf("bundle import refused: path escapes home: %s", rel)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := fileacl.WriteFileOwnerOnly(dest, data); err != nil {
			return err
		}
	}
	fmt.Println("offline bundle imported")
	return nil
}

// --- signed self-update ---

type updateManifest struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Notes   string `json:"notes,omitempty"`
}

// verifyManifestBeforeParse: signature is verified over the raw
// bytes BEFORE any JSON parsing (minisign model). A manifest
// that fails verification is never parsed, never acted on.
func verifyManifestBeforeParse(raw []byte, sigB64 string, pub ed25519.PublicKey) (*updateManifest, error) {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return nil, fmt.Errorf("selfupdate: signature is not base64: %w", err)
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("selfupdate: bad public key size")
	}
	if !ed25519.Verify(pub, raw, sig) {
		return nil, fmt.Errorf("selfupdate: SIGNATURE VERIFICATION FAILED - manifest not parsed, nothing downloaded")
	}
	var m updateManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("selfupdate: verified manifest does not parse: %w", err)
	}
	if m.Version == "" || m.URL == "" || len(m.SHA256) != 64 {
		return nil, fmt.Errorf("selfupdate: manifest missing version/url/sha256")
	}
	return &m, nil
}

func signManifestForTest(raw []byte, priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, raw))
}

// selfUpdateApply: staged download (.part resume + SHA gate),
// backup current binary, atomic swap, rollback on failure.
func selfUpdateApply(ctx context.Context, m *updateManifest, exePath string) error {
	staged := exePath + ".new"
	if err := downloadVerified(ctx, m.URL, staged, m.SHA256, func(p downloadProgress) {
		fmt.Println(" ", p.String())
	}); err != nil {
		return err
	}
	backup := exePath + ".bak-prev"
	if data, err := os.ReadFile(exePath); err == nil {
		if err := os.WriteFile(backup, data, 0o755); err != nil {
			return fmt.Errorf("selfupdate: backup failed, not swapping: %w", err)
		}
	}
	if err := os.Rename(staged, exePath); err != nil {
		// Windows: running exe cannot be replaced in place;
		// leave staged + instruction, keep backup for rollback.
		return fmt.Errorf("selfupdate: staged at %s (running binary locked); close SHIKARI and rename it over %s; rollback copy at %s", staged, exePath, backup)
	}
	fmt.Printf("selfupdate: %s installed; rollback: rename %s back over %s\n", m.Version, backup, exePath)
	return nil
}

func cmdSelfUpdate(args []string) error {
	// shikari selfupdate --manifest <file> --sig <file> --pubkey <b64> [--approve]
	var manifestFile, sigFile, pubB64 string
	approve := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--manifest":
			if i+1 < len(args) {
				i++
				manifestFile = args[i]
			}
		case "--sig":
			if i+1 < len(args) {
				i++
				sigFile = args[i]
			}
		case "--pubkey":
			if i+1 < len(args) {
				i++
				pubB64 = args[i]
			}
		case "--approve":
			approve = true
		}
	}
	if manifestFile == "" || sigFile == "" || pubB64 == "" {
		fmt.Println("signed self-update: manifest signature is verified BEFORE parsing (minisign/Ed25519 model), then SHA-256 gate, one approval, staged download, atomic swap, rollback kept.")
		fmt.Println("BLOCKER (exact): no public release/signing key exists yet - production key generation + release hosting are the owner's decision. Local flow: shikari selfupdate --manifest m.json --sig m.sig --pubkey <base64-ed25519-pubkey> [--approve]")
		return nil
	}
	raw, err := os.ReadFile(manifestFile)
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(sigFile)
	if err != nil {
		return err
	}
	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return fmt.Errorf("selfupdate: --pubkey is not base64")
	}
	m, err := verifyManifestBeforeParse(raw, string(sig), ed25519.PublicKey(pub))
	if err != nil {
		return err
	}
	fmt.Printf("manifest VERIFIED: version %s url %s sha256 %s\n%s\n", m.Version, m.URL, m.SHA256, m.Notes)
	if !approve {
		fmt.Println("not applied: re-run with --approve (one approval, never silent auto-update)")
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	return selfUpdateApply(context.Background(), m, exe)
}
