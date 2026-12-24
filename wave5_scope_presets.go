package main

// Wave5 lanes 4,5,10: scope import (paste -> diff -> approval),
// program presets (rate/excluded/headers per program, never a
// universal identification header), profile presets
// (beginner/pro/aggressive; aggressive never disables scope
// guard, rate hard-cap, or exploitation approval).

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/fileacl"
)

var hostTokenRe = regexp.MustCompile(`(?i)(?:https?://)?(\*\.)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d+)?(?:/[^\s]*)?`)

// parseScopeImport extracts candidate hosts from pasted text.
// Wildcards are flagged, never silently expanded. Lines marked
// out-of-scope / excluded flip following hosts to out list.
var scopeMarkerRe = regexp.MustCompile(`(?i)(out[ -]of[ -]scope|excluded|in[ -]scope)`)

func parseScopeImport(text string) (in, out, wildcards []string) {
	seenIn, seenOut := map[string]bool{}, map[string]bool{}
	// split into mode segments so a single line carrying both
	// "In scope: a Out of scope: b" parses correctly
	locs := scopeMarkerRe.FindAllStringIndex(text, -1)
	type seg struct{ mode, body string }
	var segs []seg
	if len(locs) == 0 {
		segs = append(segs, seg{"in", text})
	} else {
		if locs[0][0] > 0 {
			segs = append(segs, seg{"in", text[:locs[0][0]]})
		}
		for i, loc := range locs {
			end := len(text)
			if i+1 < len(locs) {
				end = locs[i+1][0]
			}
			marker := strings.ToLower(text[loc[0]:loc[1]])
			mode := "in"
			if strings.Contains(marker, "out") || marker == "excluded" {
				mode = "out"
			}
			segs = append(segs, seg{mode, text[loc[1]:end]})
		}
	}
	for _, sg := range segs {
		for _, m := range hostTokenRe.FindAllStringSubmatch(sg.body, -1) {
			host := strings.ToLower(m[2])
			if strings.HasSuffix(host, ".md") || strings.HasSuffix(host, ".txt") || strings.HasSuffix(host, ".json") {
				continue
			}
			if norm, err := core.NormalizeTargetInput(host); err == nil {
				host = norm
			}
			if m[1] == "*." {
				wildcards = append(wildcards, "*."+host)
				continue
			}
			if sg.mode == "out" {
				if !seenOut[host] {
					seenOut[host] = true
					out = append(out, host)
				}
			} else if !seenIn[host] {
				seenIn[host] = true
				in = append(in, host)
			}
		}
	}
	sort.Strings(in)
	sort.Strings(out)
	sort.Strings(wildcards)
	return in, out, wildcards
}

type scopeDiff struct {
	Added, Removed, Unchanged, AddedOut, Wildcards []string
}

func diffScope(currentIn, currentOut, newIn, newOut, wildcards []string) scopeDiff {
	cur := map[string]bool{}
	for _, h := range currentIn {
		cur[h] = true
	}
	nw := map[string]bool{}
	for _, h := range newIn {
		nw[h] = true
	}
	var d scopeDiff
	for h := range nw {
		if cur[h] {
			d.Unchanged = append(d.Unchanged, h)
		} else {
			d.Added = append(d.Added, h)
		}
	}
	for h := range cur {
		if !nw[h] {
			d.Removed = append(d.Removed, h)
		}
	}
	curOut := map[string]bool{}
	for _, h := range currentOut {
		curOut[h] = true
	}
	for _, h := range newOut {
		if !curOut[h] {
			d.AddedOut = append(d.AddedOut, h)
		}
	}
	d.Wildcards = wildcards
	sort.Strings(d.Added)
	sort.Strings(d.Removed)
	sort.Strings(d.Unchanged)
	sort.Strings(d.AddedOut)
	return d
}

func renderScopeDiff(d scopeDiff) string {
	var b strings.Builder
	fmt.Fprintf(&b, "scope import diff: +%d added, -%d removed, %d unchanged, +%d out-of-scope, %d wildcard(s) held for separate confirm\n",
		len(d.Added), len(d.Removed), len(d.Unchanged), len(d.AddedOut), len(d.Wildcards))
	for _, h := range d.Added {
		fmt.Fprintf(&b, "  + %s\n", h)
	}
	for _, h := range d.Removed {
		fmt.Fprintf(&b, "  - %s (kept unless --replace)\n", h)
	}
	for _, h := range d.AddedOut {
		fmt.Fprintf(&b, "  out: %s\n", h)
	}
	for _, h := range d.Wildcards {
		fmt.Fprintf(&b, "  wildcard held: %s (never auto-expanded; add exact hosts)\n", h)
	}
	return b.String()
}

// cmdScopeImport: shikari scope import [--file f] [--approve]
// [--replace]. Without --approve it only prints the diff.
func cmdScopeImport(home string, args []string) error {
	approve, replace := false, false
	var text string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--approve":
			approve = true
		case "--replace":
			replace = true
		case "--file":
			if i+1 < len(args) {
				i++
				data, err := os.ReadFile(args[i])
				if err != nil {
					return err
				}
				text = string(data)
			}
		default:
			text += " " + args[i]
		}
	}
	if strings.TrimSpace(text) == "" {
		data, err := readAllStdin()
		if err != nil {
			return err
		}
		text = data
	}
	newIn, newOut, wild := parseScopeImport(text)
	if len(newIn) == 0 && len(newOut) == 0 {
		return fmt.Errorf("scope import: no hosts found in input (paste program scope text or host list)")
	}
	scopePath := filepath.Join(home, "config", "scope.yaml")
	var curIn, curOut []string
	target := ""
	if s, err := core.LoadScope(scopePath); err == nil {
		curIn, curOut, target = s.InScope, s.OutOfScope, s.Target
	}
	d := diffScope(curIn, curOut, newIn, newOut, wild)
	fmt.Print(renderScopeDiff(d))
	if !approve {
		fmt.Println("not applied: re-run with --approve (scope is never auto-expanded)")
		return nil
	}
	if len(newIn) == 0 && len(curIn) == 0 {
		return fmt.Errorf("scope import refused: no in-scope hosts (a scope with zero in-scope hosts is invalid)")
	}
	finalIn := append([]string{}, curIn...)
	if replace {
		finalIn = nil
	}
	seen := map[string]bool{}
	for _, h := range finalIn {
		seen[h] = true
	}
	for _, h := range newIn {
		if !seen[h] {
			finalIn = append(finalIn, h)
			seen[h] = true
		}
	}
	if target == "" && len(finalIn) > 0 {
		target = finalIn[0]
	}
	finalOut := append([]string{}, curOut...)
	seenOut := map[string]bool{}
	for _, h := range finalOut {
		seenOut[h] = true
	}
	for _, h := range newOut {
		if !seenOut[h] {
			finalOut = append(finalOut, h)
		}
	}
	// backup then atomic write
	if data, err := os.ReadFile(scopePath); err == nil {
		_ = fileacl.WriteFileOwnerOnly(scopePath+".bak-import", data)
	}
	var b strings.Builder
	b.WriteString("# SHIKARI scope.yaml - OWN/AUTHORIZED HOSTS ONLY. Accounts are NAMES ONLY.\n")
	b.WriteString("target: " + target + "\nin_scope:\n")
	for _, h := range finalIn {
		b.WriteString("  - " + h + "\n")
	}
	b.WriteString("out_of_scope:\n")
	for _, h := range finalOut {
		b.WriteString("  - " + h + "\n")
	}
	b.WriteString("rate_limit: 5\naccounts:\n  - test-a\n  - test-b\n  - test-admin\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\nblocked_paths:\n  - /api/payment/complete\n  - /api/user/delete\n")
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		return err
	}
	// Direct atomic owner-only write (random temp inside):
	// scope.yaml integrity decides what may be tested, and a
	// deterministic scopePath+".tmp" was symlink-plantable.
	if err := fileacl.WriteFileOwnerOnly(scopePath, []byte(b.String())); err != nil {
		return err
	}
	fmt.Printf("scope updated: %d in-scope, %d out-of-scope (backup: scope.yaml.bak-import)\n", len(finalIn), len(finalOut))
	return nil
}

func readAllStdin() (string, error) {
	data, err := os.ReadFile("/dev/stdin")
	if err != nil {
		// Windows fallback: read via os.Stdin
		buf := make([]byte, 0, 8192)
		tmp := make([]byte, 4096)
		for {
			n, rerr := os.Stdin.Read(tmp)
			buf = append(buf, tmp[:n]...)
			if rerr != nil {
				break
			}
		}
		return string(buf), nil
	}
	return string(data), nil
}

// --- program presets ---

type programPreset struct {
	ID       string
	Name     string
	Rate     int
	Excluded []string
	Headers  map[string]string // per-program ONLY, never universal
	Notes    string
}

var programPresets = []programPreset{
	{ID: "generic", Name: "Generic (own site)", Rate: 5,
		Excluded: []string{}, Headers: map[string]string{},
		Notes: "no identification header; your own authorized target"},
	{ID: "hackerone", Name: "HackerOne program", Rate: 2,
		Excluded: []string{"rate-limit", "missing-headers", "tabnabbing", "self-xss"},
		Headers:  map[string]string{"X-HackerOne-Handle": "<your-handle>"},
		Notes:    "handle header ONLY on HackerOne programs that ask for it"},
	{ID: "com-olho", Name: "Com Olho program", Rate: 2,
		Excluded: []string{"rate-limit", "missing-headers", "tabnabbing", "self-xss", "clickjacking-no-impact"},
		Headers:  map[string]string{},
		Notes:    "no universal header; add only what the specific program page states"},
	{ID: "bugcrowd", Name: "Bugcrowd program", Rate: 2,
		Excluded: []string{"rate-limit", "missing-headers", "self-xss"},
		Headers:  map[string]string{},
		Notes:    "check program brief for required header before adding any"},
	{ID: "yeswehack", Name: "YesWeHack program", Rate: 2,
		Excluded: []string{"rate-limit", "missing-headers", "self-xss"},
		Headers:  map[string]string{},
		Notes:    "check program rules; re-check scope/rules before filing (programs update)"},
}

func cmdProgramPreset(args []string) error {
	if len(args) == 0 || args[0] == "list" {
		for _, p := range programPresets {
			fmt.Printf("%-10s rate=%d/s excluded=%s headers=%v\n  %s\n", p.ID, p.Rate, strings.Join(p.Excluded, ","), p.Headers, p.Notes)
		}
		fmt.Println("apply: shikari preset <id> --approve  (shows diff first; headers are per-program, never universal)")
		return nil
	}
	for _, p := range programPresets {
		if p.ID == args[0] {
			approve := false
			for _, a := range args[1:] {
				if a == "--approve" {
					approve = true
				}
			}
			fmt.Printf("preset %s: rate -> %d/s, excluded classes -> %s, headers -> %v\nnotes: %s\n",
				p.ID, p.Rate, strings.Join(p.Excluded, ","), p.Headers, p.Notes)
			if !approve {
				fmt.Println("not applied: re-run with --approve")
				return nil
			}
			home := resolvedHome
			if home == "" {
				home, _ = os.Getwd()
			}
			path := filepath.Join(home, "config", "program-preset.json")
			data := fmt.Sprintf("{\"preset\":%q,\"rate\":%d,\"excluded\":%q}\n", p.ID, p.Rate, strings.Join(p.Excluded, ","))
			if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
				return err
			}
			if err := fileacl.WriteFileOwnerOnly(path, []byte(data)); err != nil {
				return err
			}
			fmt.Println("preset recorded at config/program-preset.json (excluded classes are note-only in hunts, never silently dropped)")
			return nil
		}
	}
	return fmt.Errorf("unknown preset %q (list: generic, hackerone, com-olho, bugcrowd, yeswehack)", args[0])
}

// --- profile presets ---

type profilePreset struct {
	ID        string
	Rate      int
	Modules   string
	Payloads  string
	Verbosity string
	Notes     string
}

var profilePresets = []profilePreset{
	{"beginner", 2, "a01,a05", "off (safe mode)", "normal", "headers/access only, no payload probes"},
	{"pro", 5, "all", "approve-gated", "normal", "full module set, payloads only after your approval"},
	{"aggressive", 5, "all+deep", "approve-gated", "verbose", "deeper per-endpoint testing; scope guard, rate hard-cap and exploitation approval STAY ON"},
}

func cmdProfile(args []string) error {
	if len(args) == 0 || args[0] == "list" {
		for _, p := range profilePresets {
			fmt.Printf("%-10s rate=%d/s modules=%s payloads=%s verbosity=%s\n  %s\n", p.ID, p.Rate, p.Modules, p.Payloads, p.Verbosity, p.Notes)
		}
		return nil
	}
	for _, p := range profilePresets {
		if p.ID == args[0] {
			fmt.Printf("profile %s: rate=%d/s modules=%s payloads=%s\n%s\n(per-run choice; aggressive never disables scope/rate/approval gates)\n",
				p.ID, p.Rate, p.Modules, p.Payloads, p.Notes)
			return nil
		}
	}
	return fmt.Errorf("unknown profile %q (beginner|pro|aggressive)", args[0])
}

func cmdScope(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	if len(args) > 0 && args[0] == "import" {
		return cmdScopeImport(home, args[1:])
	}
	return fmt.Errorf("usage: shikari scope import [--file f] [--approve] [--replace]")
}
