// TUI completeness fixes (3 Dec 2026, F3–F8) — tests for the new
// dialogs + helpers. Pure ASCII.
package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/ai"
	"shikari/core/keys"
	"shikari/core/sessions"
	"shikari/tools"
)

// --- F4: ProbeWith seam (no network) ---

func TestProbeWithNoKey(t *testing.T) {
	res := ai.ProbeWith("", "xingchi", "", "")
	if res.On {
		t.Fatalf("ProbeWith with no key must be OFF, got %+v", res)
	}
	if !strings.Contains(res.Reason, "no key") {
		t.Fatalf("ProbeWith no-key reason = %q, want it to mention no key", res.Reason)
	}
}

func TestProbeWithUnknownProvider(t *testing.T) {
	res := ai.ProbeWith("some-key", "nope", "", "")
	if res.On {
		t.Fatalf("ProbeWith with an unknown provider must be OFF, got %+v", res)
	}
	if !strings.Contains(res.Reason, "unknown provider") {
		t.Fatalf("ProbeWith unknown-provider reason = %q, want it to mention unknown provider", res.Reason)
	}
}

// --- F4: AI setup dialog saves to the process env only ---

func TestAISetupDialogSaveSetsEnv(t *testing.T) {
	for _, v := range []string{ai.EnvAPIKey, ai.EnvProvider, ai.EnvModel, ai.EnvBaseURL} {
		t.Setenv(v, "")
	}
	d := NewAISetupDialog()
	d.probe = func(key, provider, model, baseURL string) ai.ProbeResult {
		return ai.ProbeResult{Provider: "xingchi", Model: "gpt-6.1-sol", KeyPresent: true, On: true}
	}
	d.inputs[0].SetValue("xingchi")
	d.inputs[1].SetValue("gpt-6.1-sol")
	d.inputs[2].SetValue("https://api.xingchiapi.com")
	d.inputs[3].SetValue("test-key-never-real")
	cmd := d.test()
	if cmd == nil {
		t.Fatalf("test() returned nil with a key pasted")
	}
	msg, ok := cmd().(aiSetupDoneMsg)
	if !ok {
		t.Fatalf("test cmd returned %T, want aiSetupDoneMsg", cmd())
	}
	if _, cmd := d.Update(msg); cmd != nil {
		_ = cmd
	}
	if got := os.Getenv(ai.EnvAPIKey); got != "test-key-never-real" {
		t.Fatalf("AI key env = %q, want the pasted test key", got)
	}
	if !strings.Contains(d.Note(), "AI ON") {
		t.Fatalf("note = %q, want it to say AI ON", d.Note())
	}
	if !strings.Contains(d.Note(), "this TUI session only") {
		t.Fatalf("note = %q, want the env-only scope stated", d.Note())
	}
}

func TestAISetupDialogNoKeyDoesNotTest(t *testing.T) {
	d := NewAISetupDialog()
	called := false
	d.probe = func(key, provider, model, baseURL string) ai.ProbeResult {
		called = true
		return ai.ProbeResult{On: true}
	}
	d.inputs[3].SetValue("")
	if cmd := d.test(); cmd != nil {
		t.Fatalf("test() with no key must return nil, got a cmd")
	}
	if called {
		t.Fatalf("probe must not run with no key")
	}
}

// --- F6: OAST helpers ---

func TestOASTSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOAST(dir); err == nil {
		t.Fatalf("LoadOAST with no file must error")
	}
	if err := SaveOAST(dir, "https://abc123.oast.live"); err != nil {
		t.Fatalf("SaveOAST: %v", err)
	}
	got, err := LoadOAST(dir)
	if err != nil {
		t.Fatalf("LoadOAST: %v", err)
	}
	if got != "https://abc123.oast.live" {
		t.Fatalf("LoadOAST = %q", got)
	}
	info, err := os.Stat(OASTPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o777 != 0o600 && info.Mode().Perm() != 0o600 {
		t.Logf("oast.txt mode = %o (0600 requested; Windows reports 0666)", info.Mode().Perm())
	}
	if OASTHost("https://abc123.oast.live/x?y=1") != "abc123.oast.live" {
		t.Fatalf("OASTHost wrong: %q", OASTHost("https://abc123.oast.live/x?y=1"))
	}
}

func TestValidateOASTURL(t *testing.T) {
	for _, bad := range []string{"", "not a url", "ftp://example.com", "https://"} {
		if err := ValidateOASTURL(bad); err == nil {
			t.Fatalf("ValidateOASTURL(%q) must fail", bad)
		}
	}
	if err := ValidateOASTURL("https://abc.oast.live"); err != nil {
		t.Fatalf("ValidateOASTURL(good) = %v", err)
	}
}

// --- F6/F8: scope line helpers ---

func TestScopeOASTURLLine(t *testing.T) {
	dir := t.TempDir()
	if err := WriteScopeFile(dir, "example.com", nil, true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config", "scope.yaml")
	if err := SetScopeOASTURL(path, "https://abc.oast.live"); err != nil {
		t.Fatalf("SetScopeOASTURL: %v", err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "oast_url: https://abc.oast.live") {
		t.Fatalf("scope.yaml lacks the oast_url line:\n%s", data)
	}
	// Setting it again replaces the line instead of duplicating it.
	if err := SetScopeOASTURL(path, "https://def.oast.live"); err != nil {
		t.Fatalf("SetScopeOASTURL again: %v", err)
	}
	data, _ = os.ReadFile(path)
	if strings.Count(string(data), "oast_url:") != 1 {
		t.Fatalf("oast_url must appear exactly once:\n%s", data)
	}
	if !strings.Contains(string(data), "oast_url: https://def.oast.live") {
		t.Fatalf("oast_url was not replaced:\n%s", data)
	}
}

func TestRemoveScopeHost(t *testing.T) {
	dir := t.TempDir()
	if err := WriteScopeFile(dir, "example.com", []string{"a.example.com", "b.example.com"}, true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config", "scope.yaml")
	removed, err := RemoveScopeHost(path, "a.example.com")
	if err != nil || !removed {
		t.Fatalf("RemoveScopeHost = (%v, %v), want (true, nil)", removed, err)
	}
	data, _ := os.ReadFile(path)
	if strings.Contains(string(data), "a.example.com") {
		t.Fatalf("a.example.com still in scope.yaml:\n%s", data)
	}
	if !strings.Contains(string(data), "b.example.com") {
		t.Fatalf("b.example.com must stay:\n%s", data)
	}
	removed, err = RemoveScopeHost(path, "nope.example.com")
	if err != nil || removed {
		t.Fatalf("RemoveScopeHost(missing) = (%v, %v), want (false, nil)", removed, err)
	}
}

// --- F3: Keys screen remove (confirm-once) + import (no value) ---

func TestKeysScreenRemoveConfirmOnce(t *testing.T) {
	st, _ := mustTempStore(t)
	if err := st.Put("shodan", &keys.Entry{Value: validShodanKey, LastStatus: keys.StatusUnknown}); err != nil {
		t.Fatal(err)
	}
	screen := NewKeysScreen(st, &fakeValidator{}, nil, DefaultKeymap())
	screen.SelectIdentity("shodan")
	if _, cmd := screenUpdate(screen, "x"); cmd != nil {
		_ = cmd
	}
	if screen.Note() == "" || !strings.Contains(screen.Note(), "press x again") {
		t.Fatalf("first x must arm the confirm, note = %q", screen.Note())
	}
	if _, ok := st.Get("shodan"); !ok {
		t.Fatalf("first x must not remove the key")
	}
	if _, cmd := screenUpdate(screen, "x"); cmd != nil {
		_ = cmd
	}
	if _, ok := st.Get("shodan"); ok {
		t.Fatalf("second x must remove the key")
	}
	if !strings.Contains(screen.Note(), "removed from the local store") {
		t.Fatalf("note after remove = %q", screen.Note())
	}
}

func TestKeysScreenImportNothing(t *testing.T) {
	st, _ := mustTempStore(t)
	screen := NewKeysScreen(st, &fakeValidator{}, nil, DefaultKeymap())
	screen.SelectIdentity("hunter")
	cmd := screen.importSelectedCmd()
	if cmd == nil {
		t.Fatalf("importSelectedCmd returned nil for hunter")
	}
	msg, ok := cmd().(KeysImportDoneMsg)
	if !ok {
		t.Fatalf("import cmd returned %T, want KeysImportDoneMsg", cmd())
	}
	if _, cmd := screen.Update(msg); cmd != nil {
		_ = cmd
	}
	if !strings.Contains(screen.Note(), "nothing to import") {
		t.Fatalf("note = %q, want 'nothing to import'", screen.Note())
	}
}

// --- F3: popup rotate keeps the old value as previous_value ---

func TestCredentialPopupRotateKeepsPrevious(t *testing.T) {
	st, _ := mustTempStore(t)
	oldKey := "0123456789abcdefghij0123456789ab"
	if err := st.Put("shodan", &keys.Entry{Value: oldKey, LastStatus: keys.StatusOK}); err != nil {
		t.Fatal(err)
	}
	fv := &fakeValidator{result: keys.Result{Status: keys.StatusOK, Detail: "ok"}}
	popup := NewCredentialPopup(shodanIdentity(t), st, fv, DefaultKeymap())
	popup.SetRotate(true)
	if popup.Title() != "Rotate Shodan" {
		t.Fatalf("rotate title = %q, want 'Rotate Shodan'", popup.Title())
	}
	popup.SetValue(validShodanKey)
	cmd := popup.submit()
	if cmd == nil {
		t.Fatalf("submit returned nil with a valid-shaped key")
	}
	msg, ok := cmd().(KeysValidationDoneMsg)
	if !ok {
		t.Fatalf("submit cmd returned %T", cmd())
	}
	if _, cmd := popup.Update(msg); cmd != nil {
		_ = cmd
	}
	ent, ok := st.Get("shodan")
	if !ok {
		t.Fatalf("rotated key was not saved")
	}
	if ent.Value != validShodanKey {
		t.Fatalf("stored value was not replaced")
	}
	if ent.PreviousValue != oldKey {
		t.Fatalf("PreviousValue = %q, want the old key kept", ent.PreviousValue)
	}
}

// --- F10: env source note ---

func TestKeyRowSourceNote(t *testing.T) {
	if got := (KeyRow{Source: "env"}).SourceNote(); !strings.Contains(got, "press t to validate") {
		t.Fatalf("env SourceNote = %q", got)
	}
	if got := (KeyRow{Source: "wpscan-config"}).SourceNote(); !strings.Contains(got, "press t to validate") {
		t.Fatalf("tool-config SourceNote = %q", got)
	}
	if got := (KeyRow{Source: "store"}).SourceNote(); got != "store" {
		t.Fatalf("store SourceNote = %q, want bare 'store'", got)
	}
}

// --- F5: tools rows ---

func TestBuildToolRows(t *testing.T) {
	cat := &tools.Catalog{Tools: []tools.Tool{
		{Name: "shodan", Category: "osint", Binary: "shodan", Method: "go", Platforms: []string{"windows/amd64", "linux/amd64"}},
		{Name: "nuclei", Category: "scan", Binary: "nuclei", Method: "go", Platforms: []string{"linux/amd64"}},
		{Name: "gobuster", Category: "scan", Binary: "gobuster", Method: "go", Platforms: []string{"windows/amd64", "linux/amd64"}},
	}}
	// Explicit platform: nuclei is linux/amd64-only in this fixture, so
	// on windows/amd64 it must read linux-only on ANY test host (the
	// host-GOOS form made this expectation fail on Linux).
	rows := buildCatalogToolRowsForOS(cat, func(binary string) bool { return binary == "shodan" }, "windows", "amd64")
	if len(rows) != 3 {
		t.Fatalf("want 3 rows, got %d", len(rows))
	}
	if !rows[0].Installed || rows[0].Installable {
		t.Fatalf("shodan row = %+v, want installed", rows[0])
	}
	if rows[1].Installed || rows[1].Installable || rows[1].Note != "linux-only" {
		t.Fatalf("nuclei row = %+v, want linux-only", rows[1])
	}
	if rows[2].Installed || !rows[2].Installable || rows[2].Note != "missing" {
		t.Fatalf("gobuster row = %+v, want missing+installable", rows[2])
	}
	// Same catalog on linux/amd64: nuclei is runnable there, so it
	// must flip to missing+installable — linux-only is a platform
	// verdict, not a property of the tool.
	linuxRows := buildCatalogToolRowsForOS(cat, func(binary string) bool { return binary == "shodan" }, "linux", "amd64")
	if linuxRows[1].Installed || !linuxRows[1].Installable || linuxRows[1].Note != "missing" {
		t.Fatalf("nuclei row on linux = %+v, want missing+installable", linuxRows[1])
	}
}

// --- F7: sessions screen remove ---

func TestSessionsScreenRemove(t *testing.T) {
	dir := t.TempDir()
	st := sessions.NewStore(sessions.DefaultPath(dir))
	for _, role := range []string{"test-a", "test-b"} {
		if err := st.Add(sessions.Session{Role: role, Cookies: []sessions.Cookie{{Name: "session", Value: "x-" + role, Domain: "example.com", Path: "/"}}}); err != nil {
			t.Fatal(err)
		}
	}
	screen := NewSessionsScreen(dir)
	if len(screen.Rows()) != 2 {
		t.Fatalf("want 2 rows, got %d", len(screen.Rows()))
	}
	screen.sel = 0
	if _, cmd := screen.Update(tea.KeyPressMsg{Text: "x"}); cmd != nil {
		_ = cmd
	}
	if !strings.Contains(screen.Note(), "press x again") {
		t.Fatalf("first x must arm the confirm, note = %q", screen.Note())
	}
	if len(screen.Rows()) != 2 {
		t.Fatalf("first x must not remove the role")
	}
	if _, cmd := screen.Update(tea.KeyPressMsg{Text: "x"}); cmd != nil {
		_ = cmd
	}
	if len(screen.Rows()) != 1 || screen.Rows()[0].Role != "test-b" {
		t.Fatalf("second x must remove test-a, rows = %+v", screen.Rows())
	}
}

// --- F8: scope edit dialog ---

func TestScopeEditDialogLoadRemove(t *testing.T) {
	dir := t.TempDir()
	if err := WriteScopeFile(dir, "example.com", []string{"a.example.com"}, true); err != nil {
		t.Fatal(err)
	}
	d := NewScopeEditDialog(dir)
	if d.Target() != "example.com" {
		t.Fatalf("Target() = %q", d.Target())
	}
	if len(d.Hosts()) != 2 {
		t.Fatalf("Hosts() = %v, want 2", d.Hosts())
	}
	// Selected row 0 is the target: removing it is refused.
	if _, cmd := d.Update(tea.KeyPressMsg{Text: "x"}); cmd != nil {
		_ = cmd
	}
	if !strings.Contains(d.Note(), "is the session target") {
		t.Fatalf("removing the target must be refused, note = %q", d.Note())
	}
	// Move to a.example.com and remove it.
	if _, cmd := d.Update(tea.KeyPressMsg{Text: "down"}); cmd != nil {
		_ = cmd
	}
	if _, cmd := d.Update(tea.KeyPressMsg{Text: "x"}); cmd != nil {
		_ = cmd
	}
	if len(d.Hosts()) != 1 || d.Hosts()[0] != "example.com" {
		t.Fatalf("Hosts() after remove = %v", d.Hosts())
	}
	data, _ := os.ReadFile(filepath.Join(dir, "config", "scope.yaml"))
	if strings.Contains(string(data), "a.example.com") {
		t.Fatalf("a.example.com still in scope.yaml:\n%s", data)
	}
}
