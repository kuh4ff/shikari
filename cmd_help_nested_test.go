package main

// Wave-2 Worker K regression tests (15 Dec 2026): nested --help must
// never execute the operation (audit defect 1), ai --off must report
// the real config state (defect 6), hidden subcommands must appear
// in help (defect 8), bare group commands + help exit codes must be
// consistent (defect 10). All fixtures are temp dirs; no real home,
// dist, store, key file or network is touched.

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wkCapture runs fn with os.Stdout piped (reader goroutine, so a
// full usage text cannot deadlock on the pipe buffer).
func wkCapture(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	fnErr := fn()
	_ = w.Close()
	os.Stdout = old
	out := <-done
	_ = r.Close()
	return out, fnErr
}

func wkWriteAIConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	if content != "" {
		if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config", "ai.yaml"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	return dir
}

// Defect 6: `ai --off` printed "config/ai.yaml enabled: false"
// whenever the file merely existed, even with enabled: true.
func TestWave2KAIOffHonest(t *testing.T) {
	cases := []struct {
		name    string
		config  string
		want    string
		notWant string
	}{
		{"enabled true", "enabled: true\nprovider: agentrouter\n", "enabled: true", "enabled: false"},
		{"enabled false", "enabled: false\nprovider: xingchi\n", "enabled: false", "enabled: true"},
		{"enabled true no space", "enabled:true\n", "enabled: true", "enabled: false"},
		{"commented true, real false", "# enabled: true\nenabled: false\n", "enabled: false", "enabled: true"},
		{"missing file", "", "not found", "enabled:"},
		{"no enabled key", "provider: xingchi\n", "no enabled", "enabled: false"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := wkWriteAIConfig(t, tc.config)
			out, err := wkCapture(t, func() error { return cmdAI([]string{"--off"}) })
			if err != nil {
				t.Fatalf("cmdAI --off: %v", err)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("ai --off output %q does not contain %q", out, tc.want)
			}
			if strings.Contains(out, tc.notWant) {
				t.Errorf("ai --off output %q must not contain %q (config was %q)", out, tc.notWant, tc.config)
			}
			// --off is a report, never a config rewrite.
			if tc.config != "" {
				after, rerr := os.ReadFile(filepath.Join(dir, "config", "ai.yaml"))
				if rerr != nil || string(after) != tc.config {
					t.Errorf("ai --off modified config/ai.yaml: %q err=%v", after, rerr)
				}
			}
		})
	}
}

// Defect 10 (clean half): bare group commands behave one way -
// print that group's help and exit 0 - for tools/keys/env (already)
// and db/auth/twin/ai (previously usage errors, exit 1).
func TestWave2KBareGroupCommandsPrintHelp(t *testing.T) {
	cases := []struct {
		name string
		fn   func([]string) error
		want []string
	}{
		{"tools", cmdTools, []string{"repair", "pipelines"}},
		{"keys", cmdKeys, []string{"fix-perms", "import"}},
		{"env", cmdEnv, []string{"list", "setup"}},
		{"db", cmdDB, []string{"status", "import", "purge-labelled"}},
		{"auth", cmdAuth, []string{"list", "test", "identify", "remove"}},
		{"twin", cmdTwin, []string{"setup", "serve"}},
		{"ai", cmdAI, []string{"status", "correlate", "--off", "--plan"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := wkCapture(t, func() error { return tc.fn(nil) })
			if err != nil {
				t.Fatalf("bare %s: err=%v, want help + nil (exit 0)", tc.name, err)
			}
			if !strings.Contains(out, "Usage: shikari "+tc.name) {
				t.Errorf("bare %s output lacks its Usage line:\n%s", tc.name, out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("bare %s help does not mention %q:\n%s", tc.name, want, out)
				}
			}
		})
	}
}

// Defect 8: hidden subcommands must be listed in the global help.
func TestWave2KGlobalHelpListsHiddenSubcommands(t *testing.T) {
	out, err := wkCapture(t, func() error { usage(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"identify",       // auth identify
		"repair",         // tools repair
		"pipelines",      // tools pipelines
		"purge-labelled", // db purge-labelled
		"status | --off", // ai status
		"correlate --dir",
		"new --target", // tui new
	} {
		if !strings.Contains(out, want) {
			t.Errorf("global help does not mention %q", want)
		}
	}
}

// Defect 8, per-command help + the tools usage const.
func TestWave2KCommandHelpListsHiddenSubcommands(t *testing.T) {
	for cmd, wants := range map[string][]string{
		"auth":  {"identify"},
		"db":    {"purge-labelled"},
		"tools": {"repair", "pipelines"},
		"ai":    {"status", "correlate"},
		"tui":   {"new"},
	} {
		help, ok := commandHelp[cmd]
		if !ok {
			t.Fatalf("commandHelp has no %q entry", cmd)
		}
		for _, want := range wants {
			if !strings.Contains(help, want) {
				t.Errorf("commandHelp[%q] does not mention %q", cmd, want)
			}
		}
	}
	if !strings.Contains(toolsUsage, "pipelines") ||
		!strings.Contains(strings.SplitN(toolsUsage, "\n", 2)[0], "pipelines") {
		t.Errorf("toolsUsage first line does not list pipelines:\n%s", strings.SplitN(toolsUsage, "\n", 2)[0])
	}
}

// Defect 1: nested --help/-h must be intercepted at dispatch for
// every known subcommand of a group command, including after a
// positional or after bool/value flags - and must NOT intercept a
// --help that is the value of a known value-flag, an unknown
// subcommand (already a safe error), a non-group command
// (hunt --target --help keeps its meaning), or tui (cobra/fang
// already handles --help correctly there).
func TestWave2KNestedHelpRequested(t *testing.T) {
	helpForms := []struct {
		cmd  string
		args []string
	}{
		// Dangerous: would delete / install / serve / probe / mutate.
		{"db", []string{"purge-labelled", "--help"}},
		{"db", []string{"purge-labelled", "-h"}},
		{"db", []string{"purge-labelled", "--dir", "somedir", "--help"}},
		{"db", []string{"purge-labelled", "--db=some.db", "--help"}},
		{"db", []string{"purge-labelled", "help"}},
		{"tools", []string{"repair", "--help"}},
		{"tools", []string{"status", "--help"}},
		{"tools", []string{"verify", "--help"}},
		{"tools", []string{"verify", "--name", "nuclei", "--help"}},
		{"tools", []string{"install", "nuclei", "--help"}},
		{"tools", []string{"install", "--yes", "--help"}},
		{"twin", []string{"setup", "--help"}},
		{"twin", []string{"setup", "--dir", "somedir", "--help"}},
		{"twin", []string{"serve", "--help"}},
		{"twin", []string{"serve", "--port", "12777", "--help"}},
		{"twin", []string{"serve", "help"}},
		{"auth", []string{"test", "--help"}},
		{"auth", []string{"identify", "--help"}},
		{"auth", []string{"identify", "--scope", "s.yaml", "--help"}},
		{"auth", []string{"remove", "role1", "--help"}},
		{"auth", []string{"add", "--role", "role1", "--help"}},
		{"keys", []string{"fix-perms", "--help"}},
		{"keys", []string{"remove", "shodan", "--help"}},
		{"keys", []string{"test", "--all", "--help"}},
		{"keys", []string{"add", "shodan", "--from-env", "MYKEY", "--help"}},
		{"ai", []string{"status", "--help"}},
		{"ai", []string{"correlate", "--help"}},
		{"ai", []string{"correlate", "--dir", "somedir", "--help"}},
		{"ai", []string{"--plan", "--help"}},
		{"ai", []string{"--off", "--help"}},
		// Read-only but must show help, not run.
		{"tools", []string{"list", "--help"}},
		{"tools", []string{"list", "--category", "recon", "--help"}},
		{"tools", []string{"dir", "--help"}},
		{"tools", []string{"pipelines", "--help"}},
		{"tools", []string{"pipelines", "nuclei", "--help"}},
		{"keys", []string{"list", "--help"}},
		{"keys", []string{"list", "--show-sources", "--help"}},
		{"auth", []string{"list", "--help"}},
		{"auth", []string{"import", "cookies.json", "--help"}},
		{"env", []string{"list", "--help"}},
		{"env", []string{"setup", "--help"}},
		{"env", []string{"setup", "sqli", "--help"}},
		{"db", []string{"status", "--help"}},
		{"db", []string{"import", "somedir", "--help"}},
		{"keys", []string{"import", "--all", "--help"}},
		{"keys", []string{"rotate", "shodan", "--help"}},
		// `shikari <group> help [subcommand]` form.
		{"tools", []string{"help"}},
		{"tools", []string{"help", "repair"}},
		{"auth", []string{"help", "identify"}},
		{"db", []string{"help"}},
		{"ai", []string{"help", "status"}},
		{"twin", []string{"help", "serve"}},
		{"keys", []string{"help"}},
		{"env", []string{"help", "setup"}},
	}
	for _, tc := range helpForms {
		if !nestedHelpRequested(tc.cmd, tc.args) {
			t.Errorf("nestedHelpRequested(%q, %q) = false, want true (help must not execute)", tc.cmd, tc.args)
		}
	}

	notHelpForms := []struct {
		cmd  string
		args []string
	}{
		// No help token: the operation itself.
		{"db", []string{"purge-labelled"}},
		{"tools", []string{"repair"}},
		{"twin", []string{"serve"}},
		{"tools", []string{"list"}},
		{"ai", []string{"status"}},
		{"db", nil},
		// --help as the value of a known value-flag keeps its
		// meaning (the handler then errors safely on the bogus
		// value; nothing destructive runs on a real target).
		{"db", []string{"purge-labelled", "--dir", "--help"}},
		{"tools", []string{"verify", "--name", "--help"}},
		{"auth", []string{"add", "--role", "--help"}},
		{"keys", []string{"add", "--from-env", "--help"}},
		{"ai", []string{"correlate", "--dir", "--help"}},
		{"twin", []string{"setup", "--dir", "--help"}},
		// Unknown subcommand: already a safe usage error.
		{"tools", []string{"bogus", "--help"}},
		{"db", []string{"bogus", "--help"}},
		{"tools", []string{"help", "bogus"}},
		// Non-group commands are untouched: a flag value that
		// happens to be --help is not stolen.
		{"hunt", []string{"--target", "--help"}},
		{"discover", []string{"--target", "--help"}},
		// tui is cobra/fang: its --help already works, do not
		// shadow it with the group help.
		{"tui", []string{"new", "--help"}},
		{"tui", []string{"live", "--help"}},
		// Trailing bare "help" after a positional-first
		// subcommand is a value (role / class / tool name),
		// not a help request.
		{"auth", []string{"remove", "help"}},
		{"env", []string{"setup", "help"}},
		{"tools", []string{"install", "help"}},
		{"db", []string{"import", "help"}},
	}
	for _, tc := range notHelpForms {
		if nestedHelpRequested(tc.cmd, tc.args) {
			t.Errorf("nestedHelpRequested(%q, %q) = true, want false", tc.cmd, tc.args)
		}
	}
}

// The help printed for a nested --help is the group commandHelp, so
// it must name every subcommand the dispatch intercepts for.
func TestWave2KNestedHelpTextCoversSubcommands(t *testing.T) {
	for cmd, subs := range nestedSubcommands {
		help, ok := commandHelp[cmd]
		if !ok {
			t.Errorf("nested command %q has no commandHelp entry", cmd)
			continue
		}
		for _, sub := range subs {
			if !strings.Contains(help, sub) {
				t.Errorf("commandHelp[%q] does not mention subcommand %q", cmd, sub)
			}
		}
	}
}
