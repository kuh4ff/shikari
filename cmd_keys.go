// `shikari keys` — credential store CLI (cred-lane Phase 2,
// Batch 1; DESIGN.md §3.2, PLAN.md Batch 1).
//
//	keys list [--show-sources]
//	keys test <identity> | --all
//	keys add <identity> [--from-env VAR] [--from-env-id VAR] [--value-file <path>]
//	keys remove <identity> [--revoke-note <text>]
//	keys rotate <identity>
//	keys fix-perms
//
// Security: credential VALUES are never printed, logged or
// returned by any path here — list/test/add/rotate show the masked
// last-4 form only (keys.Mask). On a TTY each secret line is
// read with golang.org/x/term ReadPassword (NEXT150; x/term is
// already a module dependency, go.mod) so the value never
// echoes; pipe/file/--from-env routes are unchanged for
// scripts/CI. The TUI popup masked field is NEXT151 audit.
// A key is saved ONLY after live validation passes, except for
// identities whose validator is unknown-by-design (PDCP needs the
// asnmap binary, Netlas is unverified, cloud/recon need tool
// calls): those save with last_status unknown and a printed
// warning, because refusing to save would make them un-addable
// at all. A network failure never saves and never marks invalid.
//
// Wiring (main.go) is NOT in this file: the integration step adds
// the `case "keys"` line to main's switch and the "keys" usage
// entry. This file only defines cmdKeys; it does not touch hunt,
// discover, auth or tools.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"shikari/core/keys"
)

const keysUsage = `Usage: shikari keys <list|test|add|remove|rotate|fix-perms|import>

Credential store (cred-lane Batch 1): one entry per identity in
config/keys.yaml (0600). Values are NEVER printed — list/test
show the masked last-4 form (••••abcd) only. A key is saved
only after live validation passes (10s timeout, 1 retry).
  keys list [--show-sources]
            one row per identity: name, status
            (ok/invalid/expired/quota_exhausted/unknown/
            never-validated/missing), source (store/env/missing),
            masked value, last_validated, expiry when known.
            Exit 0 even when keys are missing; missing is a
            state, not an error. --show-sources also prints the
            signup URL for each identity.
  keys test <identity> | --all
            live-validate one stored key or all stored keys,
            update last_validated/last_status in keys.yaml,
            print a table. Exit non-zero if any tested key is
            invalid/expired. Missing keys are listed, not failed;
            unknown (no verifier / network) is not a failure.
  keys add <identity> [--from-env VAR] [--from-env-id VAR]
            [--value-file <path>]
            prints the signup link, reads the paste on stdin
            (masked — SHIKARI never prints it back), validates
            LIVE, saves only on success. Refuses placeholders
            and wrong-shaped values before any network call.
            --from-env imports an existing env var after
            validating it; --value-file reads a file the user
            prepared (0600 recommended). Pair identities
            (censys_legacy, fofa) need two values: --from-env-id
            names the ID/email var, --from-env the secret/key
            var; a --value-file holds the ID/email on line 1
            and the secret/key on line 2; stdin takes two lines.
  keys remove <identity> [--revoke-note <text>]
            prints the vendor revoke URL and deletes the entry
            locally. SHIKARI cannot revoke vendor-side — revoke
            the key at the vendor first, then remove it here.
  keys rotate <identity>
            guided rotation: read the new value, validate it
            live, swap it in, keep the old value under
            previous_value until the new one has one successful
            use (Batch 2/3 pre-flight clears it). The old key
            stays live if the new one fails validation — rotation
            never leaves the user keyless. Prints the vendor
            revoke URL for the old key.
  keys fix-perms
            tightens config/keys.yaml to owner-only (0600).
  keys import <identity> | --all
            one-time consolidation (cred-lane Batch 3): reads the
            value from the tool's own config file (wpscan
            scan.yml, pdcp.yaml, uncover/cloudlist
            provider-config.yaml), shows the source (e.g.
            source: wpscan-config), validates it LIVE, stores it
            in keys.yaml. A value that fails validation is NOT
            stored (the reason is printed); no tool-config value
            is a clean message, not an error. Never overwrites a
            stored key — use keys rotate to replace one.
`

// keysValidator is the live validator used by the CLI. It is a
// package variable (not a constant) so tests can point it at fake
// HTTP servers; production always uses keys.DefaultClient().
var keysValidator = keys.DefaultClient()

// NEXT150 masked-TTY seams (tests inject; production is the
// real terminal). keysStdinIsTTY decides the route,
// keysReadPassword is term.ReadPassword on stdin's fd.
var keysStdinIsTTY = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
var keysReadPassword = func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) }

// keysStorePath resolves the store path: --store when given, else
// config/keys.yaml in the working directory (same convention as
// the sessions store).
func keysStorePath(args []string) string {
	return flagVal(args, "--store", keys.DefaultPath("."))
}

// loadKeysStore loads the store for a command, printing the loud
// wide-permissions warning when it fires. A missing file loads
// as an empty store, not an error.
func loadKeysStore(args []string) (*keys.Store, error) {
	st := keys.NewStore(keysStorePath(args))
	if err := st.Load(); err != nil {
		return nil, err
	}
	if w := st.PermsWarning(); w != "" {
		fmt.Println(w)
	}
	return st, nil
}

// cmdKeys dispatches `shikari keys <subcommand>`.
func cmdKeys(args []string) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Print(keysUsage)
		return nil
	}
	switch args[0] {
	case "list":
		return cmdKeysList(args[1:])
	case "test":
		return cmdKeysTest(args[1:])
	case "add":
		return cmdKeysAdd(args[1:], false)
	case "remove":
		return cmdKeysRemove(args[1:])
	case "rotate":
		return cmdKeysAdd(args[1:], true)
	case "fix-perms":
		return cmdKeysFixPerms(args[1:])
	case "import":
		return cmdKeysImport(args[1:])
	default:
		return fmt.Errorf("unknown keys subcommand %q (list, test, add, remove, rotate, fix-perms, import)", args[0])
	}
}

func cmdKeysList(args []string) error {
	fmt.Fprintln(os.Stderr, "keys list: reading key store (values never shown)...")
	st, err := loadKeysStore(args)
	if err != nil {
		return fmt.Errorf("keys list: %v", err)
	}
	showSources := hasFlag(args, "--show-sources")
	fmt.Printf("keys: %d stored entr%s in %s (values never shown, last-4 only):\n",
		len(st.Entries), pluralS(len(st.Entries), "y", "ies"), st.Path)
	fmt.Printf("%-14s %-16s %-16s %-12s %-20s %s\n", "identity", "status", "source", "value", "last_validated", "expires")
	for _, ident := range keys.Registry {
		// Batch 3: the source column resolves through the full
		// §3.1 chain, so a tool-config value shows its source
		// (e.g. wpscan-config) instead of "missing".
		res, _ := keys.ToolConfigResolver{Store: st}.Resolve(ident.ID)
		status := keys.StatusMissing
		masked := "—"
		lastValidated := "—"
		expires := "—"
		if e, ok := st.Get(ident.ID); ok && e.HasMaterial() {
			masked = e.Masked()
			status = e.LastStatus
			if status == "" {
				status = keys.StatusNeverValidated
			}
			if e.LastValidated != "" {
				lastValidated = e.LastValidated
			}
			if e.Expires != "" {
				expires = e.Expires
			}
		} else if res.Source != "missing" {
			status = keys.StatusNeverValidated
			masked = res.Entry.Masked() + " (" + res.Source + ")"
		}
		fmt.Printf("%-14s %-16s %-16s %-12s %-20s %s\n", ident.ID, status, res.Source, masked, lastValidated, expires)
		if showSources && ident.SignupURL != "" {
			fmt.Printf("%-14s signup: %s\n", "", ident.SignupURL)
		}
	}
	if len(st.Entries) == 0 {
		fmt.Println("keys: no stored keys — add one with `shikari keys add <identity>` (see `shikari keys list --show-sources` for signup links)")
	}
	return nil
}

func pluralS(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// cmdKeysTest live-validates stored keys. Exit non-zero (error)
// if any tested key is invalid/expired. Missing keys are listed,
// not failed; unknown is not a failure. Updates
// last_validated/last_status (+scopes/expires) and saves once.
func cmdKeysTest(args []string) error {
	st, err := loadKeysStore(args)
	if err != nil {
		return fmt.Errorf("keys test: %v", err)
	}
	var targets []string
	if hasFlag(args, "--all") {
		targets = st.IDs()
		if len(targets) == 0 {
			fmt.Println("keys test: no stored keys — nothing to test (all 14 identities missing; see `shikari keys list`)")
			return nil
		}
	} else {
		id := ""
		if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
			id = args[0]
		}
		if id == "" {
			return fmt.Errorf("usage: shikari keys test <identity> | --all")
		}
		if _, ok := keys.Lookup(id); !ok {
			return fmt.Errorf("keys test: unknown identity %q (see `shikari keys list`)", id)
		}
		targets = []string{id}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	bad := []string{}
	fmt.Printf("%-14s %-16s %s\n", "identity", "status", "detail")
	for _, id := range targets {
		e, ok := st.Get(id)
		if !ok || !e.HasMaterial() {
			fmt.Printf("%-14s %-16s %s\n", id, keys.StatusMissing, "no stored key — add with `shikari keys add "+id+"`")
			continue
		}
		r := keysValidator.Validate(ctx, id, *e)
		e.UpdateValidation(r)
		fmt.Printf("%-14s %-16s %s\n", id, r.Status, r.Detail)
		if r.Status == keys.StatusInvalid || r.Status == keys.StatusExpired {
			bad = append(bad, id)
		}
	}
	if err := st.Save(); err != nil {
		return fmt.Errorf("keys test: could not save validation results: %v", err)
	}
	if len(bad) > 0 {
		return fmt.Errorf("keys test: %d key(s) invalid/expired (%s) — rotate with `shikari keys rotate <identity>`", len(bad), strings.Join(bad, ", "))
	}
	fmt.Println("keys test: all tested keys ok (or unknown — see details above)")
	return nil
}

// readSecretLines reads n non-empty lines from r (stdin paste or
// a value file). The values are never printed by this function.
func readSecretLines(r io.Reader, n int) ([]string, error) {
	br := bufio.NewReader(r)
	var out []string
	for len(out) < n {
		line, err := br.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
		if err != nil {
			if err == io.EOF && len(out) > 0 {
				break
			}
			if err == io.EOF {
				return nil, fmt.Errorf("no value pasted — paste the key on stdin (or use --from-env / --value-file)")
			}
			return nil, err
		}
	}
	if len(out) < n {
		return nil, fmt.Errorf("expected %d value(s), got %d", n, len(out))
	}
	return out, nil
}

// gatherAddValues collects the credential value(s) for an add /
// rotate: --from-env (+ --from-env-id for pairs), --value-file,
// else stdin. Returns value, id, secret (single-token identities
// use value only).
func gatherAddValues(ident keys.Identity, args []string) (value, id, secret string, err error) {
	n := 1
	if ident.Pair {
		n = 2
	}
	if file := flagVal(args, "--value-file", ""); file != "" {
		data, rerr := os.ReadFile(file)
		if rerr != nil {
			return "", "", "", fmt.Errorf("cannot read value file: %w", rerr)
		}
		lines, lerr := readSecretLines(strings.NewReader(string(data)), n)
		if lerr != nil {
			return "", "", "", fmt.Errorf("value file: %v", lerr)
		}
		if ident.Pair {
			return "", lines[0], lines[1], nil
		}
		return lines[0], "", "", nil
	}
	if envVar := flagVal(args, "--from-env", ""); envVar != "" {
		v := strings.TrimSpace(os.Getenv(envVar))
		if v == "" {
			return "", "", "", fmt.Errorf("env var %s is empty or unset", envVar)
		}
		if ident.Pair {
			idVar := flagVal(args, "--from-env-id", "")
			if idVar == "" {
				return "", "", "", fmt.Errorf("pair identity %s needs --from-env-id <VAR> for the %s as well as --from-env for the %s", ident.ID, ident.IDLabel, ident.SecretLabel)
			}
			idVal := strings.TrimSpace(os.Getenv(idVar))
			if idVal == "" {
				return "", "", "", fmt.Errorf("env var %s is empty or unset", idVar)
			}
			return "", idVal, v, nil
		}
		return v, "", "", nil
	}
	if hasFlag(args, "--non-interactive") {
		return "", "", "", fmt.Errorf("keys add: --non-interactive needs --from-env or --value-file (masked prompt never runs non-interactively); nothing saved")
	}
	labels := []string{ident.Name + " key"}
	if ident.Pair {
		labels = []string{ident.IDLabel, ident.SecretLabel}
	}
	var lines []string
	if keysStdinIsTTY() {
		// Masked TTY route: every line (pair ID/email too —
		// email is PII) via ReadPassword, echo off, value
		// never on screen. Ctrl-C/EOF: save nothing, exact
		// re-run line.
		for i := 0; i < n; i++ {
			fmt.Printf("paste the %s (line %d of %d; input hidden, SHIKARI never prints it back): ", labels[i], i+1, n)
			raw, rerr := keysReadPassword()
			fmt.Println()
			if rerr != nil {
				return "", "", "", fmt.Errorf("keys add: masked input interrupted (%v) — nothing saved; re-run: `shikari keys add %s`", rerr, ident.ID)
			}
			line := strings.TrimSpace(string(raw))
			if line == "" {
				return "", "", "", fmt.Errorf("no value pasted for %s — nothing saved; re-run: `shikari keys add %s`", labels[i], ident.ID)
			}
			lines = append(lines, line)
		}
	} else {
		br := bufio.NewReader(os.Stdin)
		for i := 0; i < n; i++ {
			fmt.Printf("paste the %s (line %d of %d; SHIKARI never prints it back — pipe stdin to avoid terminal echo):\n", labels[i], i+1, n)
			line, lerr := br.ReadString('\n')
			line = strings.TrimSpace(line)
			if lerr != nil && lerr != io.EOF {
				return "", "", "", lerr
			}
			if line == "" {
				return "", "", "", fmt.Errorf("no value pasted for %s — paste the key on stdin (or use --from-env / --value-file)", labels[i])
			}
			lines = append(lines, line)
			if lerr == io.EOF {
				break
			}
		}
	}
	if len(lines) < n {
		return "", "", "", fmt.Errorf("expected %d value(s), got %d", n, len(lines))
	}
	if ident.Pair {
		return "", lines[0], lines[1], nil
	}
	return lines[0], "", "", nil
}

// cmdKeysAdd implements both `keys add` and `keys rotate`
// (rotate=true). Add saves only after live validation passes;
// rotate additionally keeps the old value under previous_* and
// never leaves the user keyless.
func cmdKeysAdd(args []string, rotate bool) error {
	verb := "add"
	if rotate {
		verb = "rotate"
	}
	id := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		id = args[0]
	}
	if id == "" {
		return fmt.Errorf("usage: shikari keys %s <identity> [--from-env VAR] [--value-file <path>]", verb)
	}
	ident, ok := keys.Lookup(id)
	if !ok {
		return fmt.Errorf("keys %s: unknown identity %q (see `shikari keys list`)", verb, id)
	}
	st, err := loadKeysStore(args)
	if err != nil {
		return fmt.Errorf("keys %s: %v", verb, err)
	}
	var old *keys.Entry
	if rotate {
		old, ok = st.Get(id)
		if !ok || !old.HasMaterial() {
			return fmt.Errorf("keys rotate: no stored key for %s — add one first with `shikari keys add %s`", id, id)
		}
	}
	if ident.SignupURL != "" {
		fmt.Printf("keys %s %s: get a key at %s\n  unlocks: %s\n", verb, ident.Name, ident.SignupURL, ident.Unlocks)
	} else {
		fmt.Printf("keys %s %s: %s\n", verb, ident.Name, ident.Unlocks)
	}
	value, idVal, secretVal, err := gatherAddValues(ident, args)
	if err != nil {
		return fmt.Errorf("keys %s: %v", verb, err)
	}
	ent := &keys.Entry{Value: value, ID: idVal, Secret: secretVal}
	if old != nil {
		ent.Added = old.Added // keep the original Added until the swap succeeds
	}
	if err := keys.ValidateShape(id, *ent); err != nil {
		return fmt.Errorf("keys %s: refused — %v (nothing saved)", verb, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := keysValidator.Validate(ctx, id, *ent)
	switch r.Status {
	case keys.StatusOK:
		// Save below.
	case keys.StatusInvalid, keys.StatusExpired, keys.StatusQuotaExhausted:
		return fmt.Errorf("keys %s: live validation failed (%s: %s) — nothing saved; fix the value and try again", verb, r.Status, r.Detail)
	case keys.StatusUnknown:
		if r.NetworkError {
			return fmt.Errorf("keys %s: could not validate (network): %s — nothing saved; try again when the vendor is reachable", verb, r.Detail)
		}
		// Unknown-by-design (no verifier / needs a tool call):
		// save as unknown with a loud warning — refusing would
		// make the identity un-addable at all.
		fmt.Printf("keys %s: warning — %s\n", verb, r.Detail)
	default:
		return fmt.Errorf("keys %s: unexpected validation status %q — nothing saved", verb, r.Status)
	}
	ent.UpdateValidation(r)
	if old != nil {
		ent.PreviousValue = old.Value
		ent.PreviousID = old.ID
		ent.PreviousSecret = old.Secret
		ent.PreviousAdded = old.Added
		ent.Added = time.Now().Format(time.RFC3339)
		ent.Note = old.Note
	}
	if err := st.Put(id, ent); err != nil {
		return fmt.Errorf("keys %s: could not save: %v", verb, err)
	}
	if rotate {
		revoke := ident.RevokeURL
		if revoke == "" {
			revoke = ident.SignupURL
		}
		fmt.Printf("keys rotate: %s rotated — new key %s (%s). Old key kept under previous_value until the new one has one successful use; revoke the old key at the vendor: %s\n",
			ident.Name, ent.Masked(), r.Status, revoke)
		return nil
	}
	fmt.Printf("keys add: %s saved (%s) — %s\n", ident.Name, ent.Masked(), r.Detail)
	return nil
}

// cmdKeysRemove deletes the entry locally only. It prints the
// vendor revoke URL first: SHIKARI cannot revoke vendor-side.
func cmdKeysRemove(args []string) error {
	id := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
		id = args[0]
	}
	if id == "" {
		return fmt.Errorf("usage: shikari keys remove <identity> [--revoke-note <text>]")
	}
	ident, ok := keys.Lookup(id)
	if !ok {
		return fmt.Errorf("keys remove: unknown identity %q (see `shikari keys list`)", id)
	}
	st, err := loadKeysStore(args)
	if err != nil {
		return fmt.Errorf("keys remove: %v", err)
	}
	revoke := ident.RevokeURL
	if revoke == "" {
		revoke = ident.SignupURL
	}
	if revoke != "" {
		fmt.Printf("keys remove: revoke the key at the vendor first (SHIKARI cannot revoke vendor-side): %s\n", revoke)
	} else {
		fmt.Println("keys remove: revoke the key on the vendor's account / API-keys page first (SHIKARI cannot revoke vendor-side)")
	}
	if note := flagVal(args, "--revoke-note", ""); note != "" {
		fmt.Printf("keys remove: revoke note: %s\n", note)
	}
	found, err := st.Remove(id)
	if err != nil {
		return fmt.Errorf("keys remove: %v", err)
	}
	if !found {
		fmt.Printf("keys remove: no stored key for %s — nothing removed\n", id)
		return nil
	}
	fmt.Printf("keys remove: %s removed from the local store\n", ident.Name)
	return nil
}

func cmdKeysFixPerms(args []string) error {
	st, err := loadKeysStore(args)
	if err != nil {
		return fmt.Errorf("keys fix-perms: %v", err)
	}
	if _, err := os.Stat(st.Path); os.IsNotExist(err) {
		fmt.Println("keys fix-perms: no stored keys file yet — nothing to tighten")
		return nil
	}
	if err := st.FixPerms(); err != nil {
		return fmt.Errorf("keys fix-perms: %v", err)
	}
	fmt.Printf("keys fix-perms: %s is now owner-only (0600)\n", st.Path)
	return nil
}

// cmdKeysImport implements `keys import <identity> | --all`:
// the one-time consolidation (DESIGN §3.1, PLAN.md Batch 3).
// It reads the value from the tool's own config file (never
// from stdin/env), shows the source (e.g. `source:
// wpscan-config`), validates it LIVE with the same validator
// `keys add` uses, and stores it in keys.yaml.
//   - No tool-config value → a clean message, NOT an error
//     (nothing to consolidate).
//   - Invalid/expired/quota, or a network failure → the value
//     is NOT stored, and the reason is printed.
//   - Unknown-by-design (PDCP needs the asnmap binary, Netlas
//     unverified, cloud needs a tool call) → saved as unknown
//     with a loud warning, exactly like `keys add` (refusing
//     would make the identity un-importable at all).
//   - Already stored → skipped with a note (import never
//     overwrites; use `keys rotate` to replace a stored key).
//
// Values are never printed — the masked last-4 form only.
// With --all, every identity is attempted; failures are
// collected and reported at the end (exit non-zero when any
// found value failed validation), while no-value identities
// stay clean messages.
func cmdKeysImport(args []string) error {
	var targets []string
	if hasFlag(args, "--all") {
		targets = keys.IDs()
	} else {
		id := ""
		if len(args) > 0 && !strings.HasPrefix(args[0], "--") {
			id = args[0]
		}
		if id == "" {
			return fmt.Errorf("usage: shikari keys import <identity> | --all")
		}
		if _, ok := keys.Lookup(id); !ok {
			return fmt.Errorf("keys import: unknown identity %q (see `shikari keys list`)", id)
		}
		targets = []string{id}
	}
	st, err := loadKeysStore(args)
	if err != nil {
		return fmt.Errorf("keys import: %v", err)
	}
	var failed []string
	for _, id := range targets {
		if err := importOneKey(st, id); err != nil {
			failed = append(failed, id)
			fmt.Printf("keys import: %s: %v\n", id, err)
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("keys import: %d identit%s failed (%s) — nothing was stored for %s; fix the value in the tool config and try again",
			len(failed), pluralS(len(failed), "y", "ies"), strings.Join(failed, ", "), strings.Join(failed, ", "))
	}
	return nil
}

func importOneKey(st *keys.Store, id string) error {
	ident, _ := keys.Lookup(id)
	ent, src, found := keys.ReadToolConfig(id)
	if src == "" {
		fmt.Printf("keys import: %s — no tool-config file for this identity (it has no tool-owned config); nothing to import\n", ident.Name)
		return nil
	}
	if !found {
		fmt.Printf("keys import: %s — no value in %s (source: %s); nothing to import\n", ident.Name, keys.ToolConfigPath(id), src)
		return nil
	}
	if old, ok := st.Get(id); ok && old.HasMaterial() {
		fmt.Printf("keys import: %s — already stored (source: store, %s); nothing to import — use `keys rotate %s` to replace it\n", ident.Name, old.Masked(), id)
		return nil
	}
	if err := keys.ValidateShape(id, ent); err != nil {
		return fmt.Errorf("%s: value in %s (source: %s) refused — %v (nothing saved)", ident.Name, keys.ToolConfigPath(id), src, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r := keysValidator.Validate(ctx, id, ent)
	switch r.Status {
	case keys.StatusOK:
		// Save below.
	case keys.StatusInvalid, keys.StatusExpired, keys.StatusQuotaExhausted:
		return fmt.Errorf("%s: live validation failed (%s: %s) — nothing saved; fix the value in %s and try again", ident.Name, r.Status, r.Detail, keys.ToolConfigPath(id))
	case keys.StatusUnknown:
		if r.NetworkError {
			return fmt.Errorf("%s: could not validate (network): %s — nothing saved; try again when the vendor is reachable", ident.Name, r.Detail)
		}
		// Unknown-by-design (no verifier / needs a tool call):
		// save as unknown with a loud warning — refusing would
		// make the identity un-importable at all.
		fmt.Printf("keys import: warning — %s\n", r.Detail)
	default:
		return fmt.Errorf("%s: unexpected validation status %q — nothing saved", ident.Name, r.Status)
	}
	ent.UpdateValidation(r)
	if err := st.Put(id, &ent); err != nil {
		return fmt.Errorf("%s: could not save: %v", ident.Name, err)
	}
	fmt.Printf("keys import: %s imported from %s (source: %s) — %s (%s)\n", ident.Name, keys.ToolConfigPath(id), src, ent.Masked(), r.Status)
	return nil
}
