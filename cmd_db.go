package main

// `shikari db` — commands for the shared store (core/store).
//
//   shikari db status [--dir <run-dir>] [--db <path>]
//   shikari db import <dir> [--db <path>] [--source <surface>]
//
// status never creates a store file: an absent file is reported as
// "not initialized". import creates the store (default
// <dir>/shikari.db) and loads the run directory's JSON exports into
// it without modifying or deleting them.
//
// NOTE: this file registers nothing by itself. main.go dispatches on
// a plain switch statement (there is no command map and no init()
// hook), so the integration step must add one line to main.go — see
// core/store/WIRING.md for the exact snippet.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"shikari/core/store"
)

func cmdDB(args []string) error {
	if len(args) == 0 {
		fmt.Print(dbHelp)
		return nil
	}
	switch args[0] {
	case "status":
		return cmdDBStatus(args[1:])
	case "import":
		return cmdDBImport(args[1:])
	case "purge-labelled":
		return cmdDBPurgeLabelled(args[1:])
	case "--help", "-h", "help":
		fmt.Print(dbHelp)
		return nil
	default:
		return fmt.Errorf("unknown db subcommand %q (use: status | import | purge-labelled)", args[0])
	}
}

const dbHelp = `Usage: shikari db status [--dir <run-dir>] [--db <path>]
       shikari db import <dir> [--db <path>] [--source <surface>]
       shikari db purge-labelled [--dir <run-dir>] [--db <path>]

status  shows the store path, backend, row counts per collection and
        which surface last wrote each collection (and when). Never
        creates the store file.
import  loads a run directory's JSON exports (inventory.json,
        candidates.json, findings.json, auto-summary.json) into the
        store (default <dir>/shikari.db). The JSON files are only
        read, never modified or deleted. --source names the writing
        surface (default "cli").
purge-labelled
        deletes findings rows (and their evidence) that are labelled
        candidates — "(candidate)" in the title/proof, or h16
        reflection-only rows (plan/81). The rows stay in the
        candidates table; only the false "confirmed" rows go.
        One-shot cleanup for the Wave 6 H16 withdrawal.
`

// dbPath resolves the store path: --db wins, else --dir, else
// <defaultDir>/shikari.db. defaultDir is "." for status and the
// positional import dir for import (plan/45: the first version
// ignored the import dir and wrote to the cwd's store instead of
// <dir>/shikari.db — the documented default).
func dbPath(args []string, defaultDir string) string {
	if p := flagVal(args, "--db", ""); p != "" {
		return p
	}
	dir := flagVal(args, "--dir", defaultDir)
	return store.DefaultPath(dir)
}

func cmdDBStatus(args []string) error {
	st, err := store.StatusFile(dbPath(args, "."))
	if err != nil {
		return err
	}
	fmt.Print(store.FormatStatus(st))
	return nil
}

func cmdDBImport(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: shikari db import <dir> [--db <path>] [--source <surface>]")
	}
	dir := args[0]
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return fmt.Errorf("db import: %q is not a directory", dir)
	}
	dbp := dbPath(args, dir)
	source := flagVal(args, "--source", "cli")
	s, err := store.Open(dbp)
	if err != nil {
		return err
	}
	defer s.Close()
	res, err := s.Import(dir, source)
	if err != nil {
		return err
	}
	fmt.Printf("db import: %s -> %s\n", dir, dbp)
	fmt.Printf("  targets=%d endpoints=%d candidates=%d findings=%d runs=%d\n",
		res.Targets, res.Endpoints, res.Candidates, res.Findings, res.Runs)
	if len(res.Missing) > 0 {
		fmt.Printf("  missing (not an error): %s\n", strings.Join(res.Missing, ", "))
	}
	abs, err := filepath.Abs(dbp)
	if err == nil {
		fmt.Printf("  store: %s\n", abs)
	}
	return nil
}

// cmdDBPurgeLabelled deletes findings rows labelled candidates
// (plan/81, Wave 6 H16 withdrawal). The rows stay in candidates;
// only the false "confirmed" findings/evidence rows go. It never
// creates a store: an absent store file is an error, not an
// empty purge.
func cmdDBPurgeLabelled(args []string) error {
	dbp := dbPath(args, ".")
	if _, err := os.Stat(dbp); err != nil {
		return fmt.Errorf("db purge-labelled: no store at %s (nothing to purge)", dbp)
	}
	s, err := store.Open(dbp)
	if err != nil {
		return err
	}
	defer s.Close()
	ids, err := s.PurgeLabelledFindings()
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		fmt.Println("db purge-labelled: no labelled-candidate findings — store already clean")
		return nil
	}
	fmt.Printf("db purge-labelled: removed %d labelled-candidate finding(s) from %s:\n", len(ids), dbp)
	for _, id := range ids {
		fmt.Printf("  %s\n", id)
	}
	fmt.Println("  (rows stay in candidates — demoted, not deleted)")
	return nil
}
