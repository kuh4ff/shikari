package main

// Wave5 lanes 9,11,12: Ctrl+K command palette + help, AI/local
// presets, colorblind themes (Okabe-Ito + label + symbol, never
// colour-only).

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core/fileacl"
)

type paletteEntry struct {
	Command string
	Desc    string
	Keys    string
}

var paletteEntries = []paletteEntry{
	{"dashboard", "readiness checklist: approve/skip setup items", ""},
	{"setup", "guided setup wizard", ""},
	{"doctor", "health checks (--probe for live signals)", ""},
	{"hunt", "run hunt modules (payloads approve-gated)", ""},
	{"discover", "recon inventory", ""},
	{"validate", "challenge/re-confirm candidates", ""},
	{"report", "report + bundle (--dir <run> regenerates)", ""},
	{"inbox", "findings inbox across runs (dedup)", ""},
	{"journal", "crash-resume journal status/discard", ""},
	{"disk", "disk guard + cleanup offer (never auto-delete)", "  "},
	{"sessions-health", "session health: healthy/stale/expired/unverifiable", ""},
	{"scope import", "paste program scope -> diff -> approval", ""},
	{"preset", "program presets (rate/excluded/headers per program)", ""},
	{"profile", "beginner/pro/aggressive profiles", ""},
	{"repair", "tool health auto-repair (never CA/Defender)", ""},
	{"ondemand", "download missing catalog tool on demand", ""},
	{"tools", "152-tool catalog list/install/status", ""},
	{"keys", "15 API-key identities, guided add", ""},
	{"ca", "intercept CA status/install/remove (install = your click)", ""},
	{"ai presets", "off / local Ollama / local LM Studio / remote", ""},
	{"theme", "default / colorblind (Okabe-Ito) / mono", ""},
	{"bundle", "offline bundle export/import (no secrets)", ""},
	{"selfupdate", "signed manifest self-update (verify-before-parse)", ""},
	{"proxy", "capture session / intercept", ""},
	{"idor", "two-account IDOR/BOLA swap test", ""},
	{"tui", "main terminal UI", "Ctrl+K palette, ? help, q quit"},
	{"version", "version/build/hunters census", ""},
}

// paletteFilter is the fuzzy match behind Ctrl+K: subsequence
// match on command+desc, ranked by match position.
func paletteFilter(query string) []paletteEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return paletteEntries
	}
	type scored struct {
		e     paletteEntry
		score int
	}
	var out []scored
	for _, e := range paletteEntries {
		hay := strings.ToLower(e.Command + " " + e.Desc)
		idx, score, ok := 0, 0, true
		for _, r := range q {
			j := strings.IndexRune(hay[idx:], r)
			if j < 0 {
				ok = false
				break
			}
			score += idx + j
			idx += j + 1
		}
		if ok {
			out = append(out, scored{e, score})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].score < out[j].score })
	res := make([]paletteEntry, len(out))
	for i, s := range out {
		res[i] = s.e
	}
	return res
}

func cmdPalette(args []string) error {
	query := strings.Join(args, " ")
	fmt.Println("command palette (Ctrl+K in TUI; same registry here)")
	for _, e := range paletteFilter(query) {
		fmt.Printf("  %-16s %s\n", e.Command, e.Desc)
	}
	fmt.Println("help: shikari <command> --help | keys in TUI: Ctrl+K palette, ? help, q quit/detach")
	return nil
}

// --- themes ---

type themeDef struct {
	ID   string
	Pass string // ANSI colour code
	Warn string
	Fail string
	Note string
}

// Okabe-Ito: blue #0072B2, orange #E69F00, vermillion #D55E00,
// bluish green #009E73. Status is always label+symbol first.
var themeDefs = []themeDef{
	{"default", "32", "33", "31", "standard green/yellow/red + labels"},
	{"colorblind", "38;2;0;158;115", "38;2;230;159;0", "38;2;213;94;0", "Okabe-Ito bluish-green/orange/vermillion + label + symbol, never colour-only"},
	{"mono", "", "", "", "NO_COLOR: label + symbol only"},
}

func themePath(home string) string { return filepath.Join(home, "config", "theme.txt") }

func currentTheme(home string) string {
	if os.Getenv("NO_COLOR") != "" {
		return "mono"
	}
	if data, err := os.ReadFile(themePath(home)); err == nil {
		t := strings.TrimSpace(string(data))
		for _, d := range themeDefs {
			if d.ID == t {
				return t
			}
		}
	}
	return "default"
}

// renderStatusWord: symbol + word, colour only as decoration.
func renderStatusWord(home, status string) string {
	sym := map[string]string{"PASS": "OK", "WARN": "!", "FAIL": "X", "UNKNOWN": "?", "SKIPPED": "-"}[status]
	if sym == "" {
		sym = "?"
	}
	label := fmt.Sprintf("[%s %s]", sym, status)
	theme := currentTheme(home)
	if theme == "mono" {
		return label
	}
	for _, d := range themeDefs {
		if d.ID == theme {
			code := map[string]string{"PASS": d.Pass, "WARN": d.Warn, "FAIL": d.Fail}[status]
			if code != "" {
				return "\x1b[" + code + "m" + label + "\x1b[0m"
			}
		}
	}
	return label
}

func cmdTheme(args []string) error {
	home := resolvedHome
	if home == "" {
		home, _ = os.Getwd()
	}
	if len(args) == 0 || args[0] == "list" {
		fmt.Printf("current theme: %s\n", currentTheme(home))
		for _, d := range themeDefs {
			fmt.Printf("  %-10s %s\n", d.ID, d.Note)
		}
		fmt.Println("set: shikari theme <default|colorblind|mono>  (NO_COLOR env forces mono)")
		return nil
	}
	for _, d := range themeDefs {
		if d.ID == args[0] {
			if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
				return err
			}
			if err := fileacl.WriteFileOwnerOnly(themePath(home), []byte(d.ID+"\n")); err != nil {
				return err
			}
			fmt.Printf("theme set: %s (%s)\n", d.ID, d.Note)
			return nil
		}
	}
	return fmt.Errorf("unknown theme %q", args[0])
}

// --- AI presets ---

type aiPreset struct {
	ID      string
	BaseURL string
	Model   string
	KeyEnv  string
	Egress  string
	Notes   string
}

var aiPresets = []aiPreset{
	{"off", "", "", "", "none", "deterministic engine; core is 100% without AI"},
	{"ollama", "http://127.0.0.1:11434/v1", "llama3.1", "", "none (local)", "local Ollama, OpenAI-compatible; quality ceiling below frontier models"},
	{"lmstudio", "http://127.0.0.1:1234/v1", "local-model", "", "none (local)", "local LM Studio server; start it in LM Studio first"},
	{"remote", "https://api.openai.com/v1", "gpt-4o-mini", "SHIKARI_AI_KEY", "provider (redacted)", "any OpenAI-compatible endpoint; key env-only, never written to disk"},
}

func cmdAIPresets(args []string) error {
	// `shikari ai presets [id --approve]`
	rest := args
	if len(rest) > 0 && rest[0] == "presets" {
		rest = rest[1:]
	}
	if len(rest) == 0 || rest[0] == "list" {
		for _, p := range aiPresets {
			fmt.Printf("%-9s base=%s model=%s egress=%s\n  %s\n", p.ID, p.BaseURL, p.Model, p.Egress, p.Notes)
		}
		fmt.Println("AI is advisory only (plan-diff compiler; no severity/confirmation authority; egress redaction firewall). Apply: shikari ai presets <id> --approve")
		return nil
	}
	for _, p := range aiPresets {
		if p.ID == rest[0] {
			approve := false
			for _, a := range rest[1:] {
				if a == "--approve" {
					approve = true
				}
			}
			fmt.Printf("ai preset %s: base=%s model=%s egress=%s\n%s\n", p.ID, p.BaseURL, p.Model, p.Egress, p.Notes)
			if !approve {
				fmt.Println("not applied: re-run with --approve (local endpoint probed only on explicit check: shikari doctor --probe)")
				return nil
			}
			home := resolvedHome
			if home == "" {
				home, _ = os.Getwd()
			}
			if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
				return err
			}
			content := fmt.Sprintf("# SHIKARI ai.yaml - key is env-only, never stored here\nprovider: %s\nbase_url: %s\nmodel: %s\nkey_env: %s\n", p.ID, p.BaseURL, p.Model, p.KeyEnv)
			if err := fileacl.WriteFileOwnerOnly(filepath.Join(home, "config", "ai.yaml"), []byte(content)); err != nil {
				return err
			}
			fmt.Println("ai preset recorded in config/ai.yaml (no key written)")
			return nil
		}
	}
	return fmt.Errorf("unknown ai preset %q (off|ollama|lmstudio|remote)", rest[0])
}
