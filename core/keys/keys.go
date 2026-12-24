// Package keys is SHIKARI's credential store (cred-lane Phase 2,
// Batch 1; DESIGN.md §3.1–§3.2, PLAN.md Batch 1).
//
// One entry per credential identity (14 identities, registry.go).
// The store lives at config/keys.yaml next to scope.yaml and
// sessions.json, resolved against the working directory (same
// convention as sessions.DefaultPath). A missing file means "no
// stored keys", not an error.
//
// Security (non-negotiable, same posture as core/sessions):
//   - The file is written 0600 (atomic temp-file + rename). On
//     Windows, where Go reports 0666 for every file and mode bits
//     do not exist, owner-only is a protected DACL instead: Save
//     and FixPerms run icacls to drop inheritance and every broad
//     principal, leaving only the current user (wave-2 Worker L;
//     before this, FixPerms was a Windows no-op and the store
//     inherited Authenticated Users: Modify). A file found with
//     wider permissions is NOT refused — unlike sessions, which
//     refuses — because DESIGN.md §3.1 says warn loudly and offer
//     `keys fix-perms`; a hunt must never hard-fail for a
//     permissions bit the platform may not express.
//   - Credential VALUES never appear in any output of this
//     package: Mask shows last-4 only ("••••abcd"), exactly like
//     the sessions.json masked display, and every validator
//     Result.Detail is sanitised against the credential values
//     before it leaves validate.go.
//   - Tokens reach tools via env vars for the child process only,
//     never argv, never logs, never events (Batch 3 wires the
//     runners; this batch only stores, resolves and validates).
//
// Precedence (DESIGN.md §3.1, documented here because Batch 2
// and Batch 3 build on it):
//
//	stored keys.yaml value  >  env var  >  tool's own config file
//
// Batch 1 implements store → env. The tool-config leg is Batch 3
// (it needs per-tool config parsing); Resolve reports "missing"
// when neither store nor env holds a usable value, never a
// tool-config value it has not verified.
//
// YAML: the format is a small fixed subset and this package parses
// and emits it by hand (yaml.go), following the core/scope.go
// precedent. No YAML library is in go.mod and adding one would
// make the laptop build depend on a network fetch at ship time;
// the hand-rolled parser is strict (malformed lines are errors,
// like LoadScope) and round-trips unknown fields verbatim.
package keys

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"shikari/core/fileacl"
	"sort"
	"strings"
	"time"
)

// Status is a credential validation state. The five DESIGN §3.1
// values are the only ones a validator may write; the other two
// are store/list states, never validator output.
type Status string

const (
	StatusOK             Status = "ok"
	StatusInvalid        Status = "invalid"
	StatusExpired        Status = "expired"
	StatusQuotaExhausted Status = "quota_exhausted"
	StatusUnknown        Status = "unknown"
	// StatusNeverValidated is the initial state of a stored entry
	// that has never been live-validated.
	StatusNeverValidated Status = "never-validated"
	// StatusMissing is a list-display state for an identity with
	// no stored entry at all. It is never written to the file.
	StatusMissing Status = "missing"
)

// Entry is one credential identity's stored record (DESIGN §3.1).
// Single-token identities use Value; pair identities
// (censys_legacy, fofa) use ID + Secret:
//   - censys_legacy: ID = API ID, Secret = API Secret.
//   - fofa:          ID = account email, Secret = API key.
//
// Previous* holds the pre-rotation value (DESIGN §3.6): keys
// rotate keeps the old value until the new one has one successful
// use; Batch 2/3 pre-flight clears it (ClearPrevious) after that
// first successful use. Extra round-trips fields this version
// does not know, so a newer file never loses data on save.
type Entry struct {
	Value          string
	ID             string
	Secret         string
	Added          string // RFC3339, set on save
	LastValidated  string // RFC3339, set on each validation
	LastStatus     Status
	Note           string
	Scopes         []string
	Expires        string // RFC3339, from the vendor when observed
	PreviousValue  string
	PreviousID     string
	PreviousSecret string
	PreviousAdded  string
	Extra          map[string]string
}

// HasMaterial reports whether the entry holds any credential
// material at all (a bare metadata row does not count). A pair
// identity needs both halves; a lone email/ID without its secret
// is not a usable credential.
func (e Entry) HasMaterial() bool {
	return e.Value != "" || (e.ID != "" && e.Secret != "")
}

// Masked returns the only printable form of a credential value:
// last-4 only, "••••abcd". Values of 4 characters or fewer show
// as "••••" alone, so nothing usable leaks. Never print Value,
// ID or Secret raw.
func Mask(v string) string {
	if len(v) <= 4 {
		return "••••"
	}
	return "••••" + v[len(v)-4:]
}

// MaskedEntry is the safe-to-print view of an entry: masked
// credential, status, timestamps, never the value.
func (e Entry) Masked() string {
	if e.Value != "" {
		return Mask(e.Value)
	}
	if e.ID != "" || e.Secret != "" {
		return Mask(e.ID) + " / " + Mask(e.Secret)
	}
	return "—"
}

// Store is the on-disk credential store (config/keys.yaml).
type Store struct {
	Path      string
	Entries   map[string]*Entry
	WidePerms bool        // file found with permissions wider than 0600
	FoundMode os.FileMode // mode observed on load (0 when missing)
}

// storeBaseOverride is the TUI's captured base directory
// (3 Dec 2026, F1): the --dir value / launch CWD, recorded
// BEFORE runSessionScan chdirs into the session dir. When set,
// DefaultPath(".") resolves to the base store instead of the
// (post-chdir) working directory, so the TUI, the hunt's
// pre-flight and the detached pipeline child all read the one
// real store. The CLI never sets it.
var storeBaseOverride string

// SetStoreBase records the base directory for DefaultPath(".").
// An empty dir clears the override. The value is stored
// absolute, so a later chdir cannot move it.
func SetStoreBase(dir string) {
	if dir == "" {
		storeBaseOverride = ""
		return
	}
	if abs, err := filepath.Abs(dir); err == nil {
		storeBaseOverride = abs
	}
}

// StoreBase returns the override, or "" when unset.
func StoreBase() string { return storeBaseOverride }

// DefaultPath is the keys file path in a run directory.
func DefaultPath(dir string) string {
	if dir == "." && storeBaseOverride != "" {
		return filepath.Join(storeBaseOverride, "config", "keys.yaml")
	}
	return filepath.Join(dir, "config", "keys.yaml")
}

// NewStore builds a store for path (DefaultPath when empty).
func NewStore(path string) *Store {
	if path == "" {
		path = DefaultPath(".")
	}
	return &Store{Path: path, Entries: map[string]*Entry{}}
}

// Load reads the store. A missing file is not an error — it means
// no stored keys (DESIGN §3.1). A file with wider-than-0600
// permissions sets WidePerms and is still read: the CLI warns
// loudly and offers `keys fix-perms` instead of refusing the run.
// A malformed file is an error, like a malformed scope file.
func (st *Store) Load() error {
	info, err := os.Stat(st.Path)
	if err != nil {
		if os.IsNotExist(err) {
			st.Entries = map[string]*Entry{}
			st.WidePerms = false
			st.FoundMode = 0
			return nil
		}
		return err
	}
	st.FoundMode = info.Mode().Perm()
	// Unix permission bits do not exist on Windows (Go reports
	// 0666 for every regular file), so the mode check would warn
	// on every file there. On Windows the DACL is checked instead:
	// a broad principal (Everyone / BUILTIN\Users / Authenticated
	// Users) in the icacls output means any local account can
	// read the store, which is exactly the wide-perms warning.
	if runtime.GOOS == "windows" {
		if windowsACLIsBroad(st.Path) {
			st.WidePerms = true
		}
	} else if info.Mode().Perm()&0o077 != 0 {
		st.WidePerms = true
	}
	data, err := os.ReadFile(st.Path)
	if err != nil {
		return err
	}
	entries, err := parseKeysYAML(data)
	if err != nil {
		return err
	}
	st.Entries = entries
	return nil
}

// PermsWarning renders the loud wide-permissions warning (empty
// when the file is fine or missing). Callers print it on every
// read that finds wide perms — loud, not silent (DESIGN §3.1).
func (st *Store) PermsWarning() string {
	if !st.WidePerms {
		return ""
	}
	return fmt.Sprintf("WARNING: credential store %s is readable by others (mode %o) — run `shikari keys fix-perms` to tighten it to owner-only (0600)", st.Path, st.FoundMode)
}

// Save writes the store atomically (temp file + rename) with mode
// 0600, stamping Added on entries that lack it. The temp file is
// created in the same directory so the rename stays on one
// filesystem; it is removed on any error. (Same pattern as
// core/sessions Store.Save.)
func (st *Store) Save() error {
	if err := os.MkdirAll(filepath.Dir(st.Path), 0o755); err != nil {
		return err
	}
	now := time.Now().Format(time.RFC3339)
	for _, e := range st.Entries {
		if e.Added == "" {
			e.Added = now
		}
		if e.LastStatus == "" {
			e.LastStatus = StatusNeverValidated
		}
	}
	data := emitKeysYAML(st.Entries)
	// Atomic owner-only write via a random CreateTemp name: the
	// old deterministic st.Path+".tmp" let a pre-planted symlink/
	// junction redirect the secret write, and the temp inherited
	// the config dir's broad Windows DACL until protect ran.
	// WriteFileOwnerOnly protects BEFORE rename, so the store
	// never exists at its final path with a broad ACL; a failure
	// leaves the old store intact.
	if err := fileacl.WriteFileOwnerOnly(st.Path, data); err != nil {
		return err
	}
	st.WidePerms = false
	st.FoundMode = 0o600
	return nil
}

// FixPerms tightens the store file to owner-only: mode 0600 on
// Unix, a protected owner-only DACL on Windows (see
// protectOwnerOnly). It reports an error when the tightening
// cannot be applied or verified, so callers never print
// "owner-only" for a file that is still readable by others.
func (st *Store) FixPerms() error {
	if _, err := os.Stat(st.Path); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		if err := protectOwnerOnly(st.Path); err != nil {
			return err
		}
	} else if err := os.Chmod(st.Path, 0o600); err != nil {
		return err
	}
	st.WidePerms = false
	st.FoundMode = 0o600
	return nil
}

// The Windows DACL recipe lives in core/fileacl (shared with
// sessions and the intercept CA since wave-2 Worker S); these
// wrappers keep the keys-local names the tests use.
func icaclsPath() string { return fileacl.IcaclsPath() }

func windowsACLIsBroad(path string) bool { return fileacl.IsBroad(path) }

func protectOwnerOnly(path string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	return fileacl.ProtectOwnerOnly(path)
}

// Get returns the stored entry for an identity, or false when
// absent. The returned pointer aliases the store; callers that
// mutate it must Save.
func (st *Store) Get(id string) (*Entry, bool) {
	e, ok := st.Entries[id]
	return e, ok
}

// Put inserts or replaces the entry for an identity (identities
// are unique) and saves.
func (st *Store) Put(id string, e *Entry) error {
	if st.Entries == nil {
		st.Entries = map[string]*Entry{}
	}
	if e.Added == "" {
		e.Added = time.Now().Format(time.RFC3339)
	}
	if e.LastStatus == "" {
		e.LastStatus = StatusNeverValidated
	}
	st.Entries[id] = e
	return st.Save()
}

// Remove deletes the entry for an identity. Removing an identity
// that is not stored is not an error — the result is still "no
// such identity". This deletes locally only; it never revokes
// vendor-side (DESIGN §3.6 — the CLI prints the vendor revoke
// URL and the user revokes there).
func (st *Store) Remove(id string) (bool, error) {
	if _, ok := st.Entries[id]; !ok {
		return false, nil
	}
	delete(st.Entries, id)
	return true, st.Save()
}

// ClearPrevious drops the kept pre-rotation value after the new
// value has had one successful use (DESIGN §3.6). Batch 2/3
// pre-flight calls this; Batch 1 only stores the value.
func (st *Store) ClearPrevious(id string) error {
	e, ok := st.Entries[id]
	if !ok {
		return nil
	}
	if e.PreviousValue == "" && e.PreviousID == "" && e.PreviousSecret == "" {
		return nil
	}
	e.PreviousValue, e.PreviousID, e.PreviousSecret, e.PreviousAdded = "", "", "", ""
	return st.Save()
}

// IDs returns the stored identity IDs in registry order, then any
// unknown (forward-compatible) IDs sorted.
func (st *Store) IDs() []string {
	out := make([]string, 0, len(st.Entries))
	for _, ident := range Registry {
		if _, ok := st.Entries[ident.ID]; ok {
			out = append(out, ident.ID)
		}
	}
	var rest []string
	for id := range st.Entries {
		if _, known := Lookup(id); !known {
			rest = append(rest, id)
		}
	}
	sort.Strings(rest)
	out = append(out, rest...)
	return out
}

// UpdateValidation records a validator result on a stored entry:
// last_validated now, last_status, and scopes/expires when the
// vendor supplied them. It does not save by itself — callers
// batch updates and Save once (keys test --all).
func (e *Entry) UpdateValidation(r Result) {
	e.LastValidated = time.Now().Format(time.RFC3339)
	e.LastStatus = r.Status
	if len(r.Scopes) > 0 {
		e.Scopes = r.Scopes
	}
	if r.Expires != nil {
		e.Expires = r.Expires.Format(time.RFC3339)
	}
}

// ExpiredByStored reports whether the entry's stored expiry is in
// the past. A key past its stored expires is pre-flighted
// immediately (cache TTL ignored, DESIGN §3.5); Batch 2 uses this.
func (e Entry) ExpiredByStored() bool {
	return e.ExpiredByStoredAt(time.Now())
}

// ExpiredByStoredAt is ExpiredByStored judged relative to now
// instead of the wall clock. Callers that already carry an
// injected now (the tui's BuildKeyRows) must use this: judging
// a fixed-now row by the wall clock flipped it to "expired"
// once real time crossed the fixture expiry (2026-12-04), the
// same defect class FormatExpiry documents. Empty or
// unparseable expiry is never expired (no expiry is invented);
// expiry exactly at now is not yet expired (After semantics,
// unchanged from ExpiredByStored).
func (e Entry) ExpiredByStoredAt(now time.Time) bool {
	if e.Expires == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, e.Expires)
	if err != nil {
		return false
	}
	return now.After(t)
}

// Secrets returns every credential value in the entry, for
// sanitising validator output. The values never leave this
// package except into sanitizeDetail.
func (e Entry) Secrets() []string {
	var out []string
	for _, v := range []string{e.Value, e.ID, e.Secret} {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// redactSecrets removes every occurrence of each secret from s.
// Defense in depth: validators never format a secret into a
// Detail in the first place; this catches a vendor error message
// that echoes the credential back.
func redactSecrets(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		s = strings.ReplaceAll(s, sec, "[REDACTED]")
	}
	return s
}
