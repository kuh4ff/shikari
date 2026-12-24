package keys

// Batch 9 tests (cred-lane): readCloudlistConfig captures
// EVERY credential line of the chosen provider block into
// Entry.Extra, so the block can be rebuilt exactly by the
// cloudlist generated-config channel (cloud.go). Synthetic
// credentials only.

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBatch9ReadCloudlistConfigCapturesAllCredentialLines(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "provider-config.yaml")
	body := "- provider: aws\n  access_key: AKIAIOSFODNN7ABCDEF12\n  secret_key: wJalrXUtnFEMI/K7MDENG/bPxRfiCY0123456789\n  region: us-east-1\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	e, ok := readCloudlistConfig(path)
	if !ok {
		t.Fatal("readCloudlistConfig did not find the aws block")
	}
	if e.Value != "AKIAIOSFODNN7ABCDEF12" || e.Note != "provider: aws" {
		t.Errorf("entry = %+v, want first value AKIAIOSFODNN7ABCDEF12 + provider: aws", e)
	}
	// BOTH credential lines captured; the non-credential
	// line (region) is not.
	if e.Extra["credential_access_key"] != "AKIAIOSFODNN7ABCDEF12" {
		t.Errorf("Extra access_key = %q", e.Extra["credential_access_key"])
	}
	if e.Extra["credential_secret_key"] != "wJalrXUtnFEMI/K7MDENG/bPxRfiCY0123456789" {
		t.Errorf("Extra secret_key = %q", e.Extra["credential_secret_key"])
	}
	if _, ok := e.Extra["credential_region"]; ok {
		t.Error("region (non-credential line) was captured into Extra")
	}
	if len(e.Extra) != 2 {
		t.Errorf("Extra = %v, want exactly 2 credential lines", e.Extra)
	}
}

func TestBatch9ReadCloudlistConfigFirstBlockWins(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "provider-config.yaml")
	// First block (digitalocean, token:) wins over the later
	// aws block. (A gcp service_account line is NOT
	// credential-shaped under the Batch 3 fragment rule —
	// token/secret/access_key/api_key/password — so a
	// service_account-only block is not picked up; that is
	// pre-existing Batch 3 behaviour, not a Batch 9 change.)
	body := "- provider: digitalocean\n  token: 0123456789abcdef0123456789abcdef\n- provider: aws\n  access_key: AKIAIOSFODNN7ABCDEF12\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	e, ok := readCloudlistConfig(path)
	if !ok || e.Note != "provider: digitalocean" {
		t.Errorf("entry = %+v ok=%v, want the first (digitalocean) block", e, ok)
	}
	if e.Extra["credential_token"] != "0123456789abcdef0123456789abcdef" {
		t.Errorf("Extra = %v, want the digitalocean token line", e.Extra)
	}
}

func TestBatch9ReadCloudlistConfigNoCredentialBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "provider-config.yaml")
	// A provider block with no credential-shaped line, and
	// a commented-out credential, must not produce an entry.
	body := "- provider: aws\n  region: us-east-1\n  # secret_key: commented-out-value\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := readCloudlistConfig(path); ok {
		t.Error("readCloudlistConfig returned an entry for a block with no credential line")
	}
}
