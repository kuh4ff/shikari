package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"shikari/core"

	_ "modernc.org/sqlite"
)

// NEXT22 Lane C: the store must never use WAL/mmap again. WAL's
// mmap'd -shm index turned a quota-full hunt into an unrecoverable
// SIGBUS (walIndexAppend, EXIT:2). Pin the DSN and the live pragmas.
func TestNext22StoreNoWALNoMmap(t *testing.T) {
	dsn := dsnForPath(filepath.Join("/", "tmp", "shikari.db"))
	if strings.Contains(dsn, "journal_mode(WAL)") || !strings.Contains(dsn, "journal_mode(DELETE)") {
		t.Fatalf("DSN journal mode = %q, want DELETE, never WAL", dsn)
	}
	if !strings.Contains(dsn, "mmap_size(0)") {
		t.Fatalf("DSN = %q, want mmap_size(0)", dsn)
	}
	s, path := tempStore(t)
	var mode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "delete" {
		t.Fatalf("live journal_mode = %q, want delete", mode)
	}
	var mmap int64
	if err := s.db.QueryRow(`PRAGMA mmap_size`).Scan(&mmap); err != nil {
		t.Fatal(err)
	}
	if mmap != 0 {
		t.Fatalf("live mmap_size = %d, want 0", mmap)
	}
	if err := s.RecordTarget("127.0.0.1", "cli"); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); !os.IsNotExist(err) {
			t.Fatalf("%s exists (err=%v): mmap WAL sidecar must never be created", path+suffix, err)
		}
	}
}

// A database file created by an older WAL build converts on Open:
// data survives, journal_mode becomes delete, sidecars go away.
func TestNext22StoreConvertsLegacyWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shikari.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE legacy(v TEXT); INSERT INTO legacy VALUES('keep-me')`); err != nil {
		t.Fatal(err)
	}
	// Keep the WAL un-checkpointed-ish: close normally (checkpoints),
	// the file header still says WAL until converted.
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatalf("Open legacy WAL db: %v", err)
	}
	defer s.Close()
	var mode, v string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		t.Fatal(err)
	}
	if mode != "delete" {
		t.Fatalf("converted journal_mode = %q, want delete", mode)
	}
	if err := s.db.QueryRow(`SELECT v FROM legacy`).Scan(&v); err != nil || v != "keep-me" {
		t.Fatalf("legacy row = %q err=%v, want keep-me", v, err)
	}
}

// Disk-full classification: sentinel, raw errnos, SQLite message.
func TestNext22IsDiskFull(t *testing.T) {
	for _, err := range []error{
		ErrDiskFull,
		fmt.Errorf("write: %w", syscall.ENOSPC),
		fmt.Errorf("write: %w", syscall.EDQUOT),
		errors.New("database or disk is full (13)"),
		errors.New("no space left on device"),
	} {
		if !IsDiskFull(err) {
			t.Fatalf("IsDiskFull(%v) = false, want true", err)
		}
	}
	for _, err := range []error{nil, errors.New("no such table"), errors.New("disk I/O error (778)")} {
		if IsDiskFull(err) {
			t.Fatalf("IsDiskFull(%v) = true, want false (not hidden as full)", err)
		}
	}
	if got := wrapDiskFull("store: RecordCandidate", errors.New("boom")); got.Error() != "boom" {
		t.Fatalf("non-full error changed: %v", got)
	}
}

// Deterministic full-disk write: cap the page count, then a big
// candidate must come back as named ErrDiskFull — not a crash,
// not a silent nil.
func TestNext22WriteFullNamedError(t *testing.T) {
	s, _ := tempStore(t)
	var pages int64
	if err := s.db.QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(fmt.Sprintf(`PRAGMA max_page_count=%d`, pages+2)); err != nil {
		t.Fatal(err)
	}
	err := s.RecordCandidate("127.0.0.1", core.Candidate{
		ID: "cand-full", Module: "lab", Title: "t", URL: "http://127.0.0.1/",
		Severity: "Info", Confidence: "low", Proof: strings.Repeat("A", 256*1024),
	}, "cli")
	if err == nil {
		t.Fatal("write past max_page_count returned nil — full disk swallowed")
	}
	if !errors.Is(err, ErrDiskFull) {
		t.Fatalf("err = %v, want ErrDiskFull named", err)
	}
	if !strings.Contains(err.Error(), "free disk space") {
		t.Fatalf("err = %v, want recovery guidance named", err)
	}
}
