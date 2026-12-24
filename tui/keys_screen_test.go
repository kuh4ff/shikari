// Batch 5 (cred-lane) tests — Keys screen + credentials popup
// + LiveModel wiring (keys.go / keys_screen.go /
// credentials_popup.go / live.go / actions.go).
package tui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/keys"
	"shikari/core/preflight"
)

const (
	// validShodanKey is the fake-server "real" key: 32
	// alphanumeric characters, so it passes the Shodan shape
	// check and the fake server returns 200 for it only.
	validShodanKey   = "0123456789abcdefghij0123456789ab"
	invalidShodanKey = "11111111111111111111111111111111"
)

// shodanFakeServer is a fake Shodan api-info endpoint: 200 +
// plan/credits for validShodanKey, 401 for anything else.
func shodanFakeServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("key") == validShodanKey {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"plan":"free","query_credits":100,"scan_credits":100}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":"invalid key"}`)
	}))
}

func shodanClient(srv *httptest.Server) *keys.Client {
	c := keys.DefaultClient()
	c.Bases = map[string]string{"shodan": srv.URL}
	return c
}

func shodanIdentity(t *testing.T) keys.Identity {
	t.Helper()
	ident, ok := keys.Lookup("shodan")
	if !ok {
		t.Fatal("shodan must be a registry identity")
	}
	return ident
}

// --- Keys screen ---

func TestKeysScreenRowsAndNavigation(t *testing.T) {
	st, _ := mustTempStore(t)
	screen := NewKeysScreen(st, &fakeValidator{}, nil, DefaultKeymap())
	if len(screen.Rows()) != 14 {
		t.Fatalf("Keys screen must list 14 rows, got %d", len(screen.Rows()))
	}
	if screen.Selection() != 0 {
		t.Fatalf("selection must start at 0, got %d", screen.Selection())
	}
	for i := 0; i < 2; i++ {
		_, _ = screenUpdate(screen, "down")
	}
	if screen.Selection() != 2 {
		t.Fatalf("two downs must select row 2, got %d", screen.Selection())
	}
	_, _ = screenUpdate(screen, "up")
	if screen.Selection() != 1 {
		t.Fatalf("one up must select row 1, got %d", screen.Selection())
	}
	// Enter asks the host to push the popup for the row
	// (pdcp, registry order: wpscan, pdcp, shodan, …).
	_, cmd := screenUpdate(screen, "enter")
	if cmd == nil {
		t.Fatal("enter on a row must return the open-popup command")
	}
	msg := cmd()
	open, ok := msg.(OpenKeysPopupMsg)
	if !ok || open.Identity != "pdcp" {
		t.Fatalf("enter must open the popup for pdcp, got %#v", msg)
	}
}

func screenUpdate(s *KeysScreen, key string) (Dialog, tea.Cmd) {
	return s.Update(tea.KeyPressMsg{Text: key})
}

func TestKeysScreenTestRowInPlace(t *testing.T) {
	st, _ := mustTempStore(t)
	if err := st.Put("shodan", &keys.Entry{Value: validShodanKey, LastStatus: keys.StatusUnknown}); err != nil {
		t.Fatal(err)
	}
	fv := &fakeValidator{result: keys.Result{
		Status: keys.StatusOK,
		Detail: "Shodan key valid — plan free, 100 query credits, 100 scan credits",
	}}
	screen := NewKeysScreen(st, fv, nil, DefaultKeymap())
	screen.SelectIdentity("shodan")
	_, cmd := screenUpdate(screen, "t")
	if cmd == nil {
		t.Fatal("`t` on a stored row must start a test")
	}
	if !screen.Rows()[screen.Selection()].Testing {
		t.Fatal("the tested row must show the loading state")
	}
	msg := cmd()
	done, ok := msg.(KeysTestDoneMsg)
	if !ok || done.Identity != "shodan" {
		t.Fatalf("`t` must deliver a KeysTestDoneMsg for shodan, got %#v", msg)
	}
	_, _ = screen.Update(done)
	row := screen.Rows()[screen.Selection()]
	if row.Status != keys.StatusOK {
		t.Fatalf("the row must flip to ok after a passing test, got %s", row.Status)
	}
	if row.Testing {
		t.Fatal("the row must clear its loading state after the test")
	}
	if !strings.Contains(screen.Note(), "plan free") {
		t.Fatalf("the screen note must carry the validation detail, got %q", screen.Note())
	}
	if fv.calls != 1 {
		t.Fatalf("one `t` must validate once, got %d calls", fv.calls)
	}
	// The verdict was persisted to the store.
	if e, ok := st.Get("shodan"); !ok || e.LastStatus != keys.StatusOK {
		t.Fatalf("a passing in-place test must persist last_status ok, got %+v", e)
	}
}

func TestKeysScreenTestMissingRowDoesNothing(t *testing.T) {
	st, _ := mustTempStore(t)
	fv := &fakeValidator{result: keys.Result{Status: keys.StatusOK, Detail: "ok"}}
	screen := NewKeysScreen(st, fv, nil, DefaultKeymap())
	screen.SelectIdentity("wpscan")
	_, cmd := screenUpdate(screen, "t")
	if cmd != nil {
		t.Fatal("`t` on a missing row must not start a validation")
	}
	if fv.calls != 0 {
		t.Fatal("`t` on a missing row must make no network call")
	}
	if !strings.Contains(screen.Note(), "nothing to test") {
		t.Fatalf("a missing row must say there is nothing to test, got %q", screen.Note())
	}
}

func TestKeysScreenPreflightStrip(t *testing.T) {
	st, _ := mustTempStore(t)
	rep := &preflight.Report{Command: "discover", Rows: []preflight.Row{
		{Tool: "wpscan", Identity: "wpscan", Status: keys.StatusInvalid},
		{Tool: "asnmap", Identity: "pdcp", Status: keys.StatusMissing},
	}}
	screen := NewKeysScreen(st, &fakeValidator{}, rep, DefaultKeymap())
	frame := stripANSI(screen.View(int(DialogXLarge), 0))
	if !strings.Contains(frame, "keys 0/14 ok") || !strings.Contains(frame, "1 invalid") {
		t.Fatalf("the strip must count the engine verdicts:\\n%s", frame)
	}
	if !strings.Contains(frame, "pre-flight: discover") {
		t.Fatalf("the strip must name the pre-flight command:\\n%s", frame)
	}
	if !strings.Contains(frame, "[invalid]") || !strings.Contains(frame, "[missing]") {
		t.Fatalf("the rows must carry status pills:\\n%s", frame)
	}
}

// --- Credentials popup ---

func TestCredentialPopupShapeHintTurnsGreen(t *testing.T) {
	ident, _ := keys.Lookup("gitlab")
	popup := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())
	popup.SetValue("glpat-abcdefghij1234")
	if !popup.ShapeOK() {
		t.Fatal("a glpat- value must match the shape")
	}
	frame := stripANSI(popup.View(int(DialogLarge), 0))
	if !strings.Contains(frame, "expected shape: `glpat-…`") {
		t.Fatalf("the popup must show the shape hint:\\n%s", frame)
	}
	if !strings.Contains(frame, "✓") {
		t.Fatalf("a shape match must turn the hint green (✓):\\n%s", frame)
	}
	// The pasted value is masked and never appears in the frame.
	if strings.Contains(frame, "glpat-abcdefghij1234") {
		t.Fatalf("the pasted value must never appear in the frame:\\n%s", frame)
	}
	popup.SetValue("not-a-gitlab-token")
	if popup.ShapeOK() {
		t.Fatal("a non-glpat- value must not match the shape")
	}
	frame = stripANSI(popup.View(int(DialogLarge), 0))
	if !strings.Contains(frame, "GitLab token must start with glpat-") {
		t.Fatalf("a shape mismatch must name the shape problem:\\n%s", frame)
	}
}

func TestCredentialPopupTestSaveDisabledWhileEmptyOrShapeInvalid(t *testing.T) {
	ident, _ := keys.Lookup("gitlab")
	popup := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())
	// Empty field: disabled with the reason inline.
	frame := stripANSI(popup.View(int(DialogLarge), 0))
	if !strings.Contains(frame, "[Test & save: paste a key first]") {
		t.Fatalf("an empty field must disable Test & save:\\n%s", frame)
	}
	if _, cmd := popup.Update(tea.KeyPressMsg{Text: "enter"}); cmd != nil {
		t.Fatal("enter on a disabled Test & save must not validate")
	}
	// Shape-invalid: disabled too.
	popup.SetValue("wrong-shape")
	frame = stripANSI(popup.View(int(DialogLarge), 0))
	if !strings.Contains(frame, "[Test & save: shape invalid]") {
		t.Fatalf("a shape-invalid value must disable Test & save:\\n%s", frame)
	}
}

func TestCredentialPopupShowHideToggle(t *testing.T) {
	ident := shodanIdentity(t)
	popup := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())
	popup.SetValue(validShodanKey)
	if strings.Contains(stripANSI(popup.View(int(DialogLarge), 0)), validShodanKey) {
		t.Fatal("the paste field must be masked by default")
	}
	_, _ = popup.Update(tea.KeyPressMsg{Text: "ctrl+h"})
	if !strings.Contains(stripANSI(popup.View(int(DialogLarge), 0)), validShodanKey) {
		t.Fatal("ctrl+h must show the pasted value")
	}
}

func TestCredentialPopupOpenSignup(t *testing.T) {
	ident := shodanIdentity(t)
	popup := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())
	opened := ""
	old := openBrowserFunc
	openBrowserFunc = func(url string) error { opened = url; return nil }
	defer func() { openBrowserFunc = old }()
	// Tab once: signup row → paste field is the default zone,
	// so tab cycles signup(0) → paste(1) → footer(2); from
	// paste, shift+tab lands on the signup row.
	_, _ = popup.Update(tea.KeyPressMsg{Text: "shift+tab"})
	if _, cmd := popup.Update(tea.KeyPressMsg{Text: "o"}); cmd == nil {
		t.Fatal("`o` on the signup row must open the browser")
	} else if msg := cmd(); msg != nil {
		_, _ = popup.Update(msg)
	}
	if opened != ident.SignupURL {
		t.Fatalf("`o` must open %q, got %q", ident.SignupURL, opened)
	}
	// The full URL is shown in the frame, never "click here".
	frame := stripANSI(popup.View(int(DialogLarge), 0))
	if !strings.Contains(frame, ident.SignupURL) {
		t.Fatalf("the signup URL must be shown in full:\\n%s", frame)
	}
}

// Full popup flow against a fake validation server: paste →
// live test → save → row flips green (the PLAN acceptance
// flow; on the laptop the fake server runs on the host IP —
// WSL2 NAT cannot reach Windows loopback — the validator only
// ever sees a base URL, so httptest is the same code path).
func TestCredentialPopupFullFlowFakeServer(t *testing.T) {
	srv := shodanFakeServer(t)
	defer srv.Close()
	st, _ := mustTempStore(t)
	popup := NewCredentialPopup(shodanIdentity(t), st, shodanClient(srv), DefaultKeymap())
	popup.SetValue(validShodanKey)
	// Enter submits: the button shows loading while the live
	// validation runs.
	_, cmd := popup.Update(tea.KeyPressMsg{Text: "enter"})
	if cmd == nil {
		t.Fatal("enter must start the live validation")
	}
	if !popup.IsTesting() {
		t.Fatal("the popup must be loading while validating")
	}
	frame := stripANSI(popup.View(int(DialogLarge), 0))
	if !strings.Contains(frame, "Test & save") {
		t.Fatalf("the loading button must still read Test & save:\\n%s", frame)
	}
	done, ok := cmd().(KeysValidationDoneMsg)
	if !ok || done.Result.Status != keys.StatusOK {
		t.Fatalf("the fake server must validate the key ok, got %#v", done)
	}
	closed, _ := popup.Update(done)
	if closed != nil {
		t.Fatal("a passing validation must close the popup")
	}
	// Saved only after live validation passed (Batch 1 path).
	e, ok := st.Get("shodan")
	if !ok || e.LastStatus != keys.StatusOK || e.Value != validShodanKey {
		t.Fatalf("the validated key must be saved, got %+v (found=%v)", e, ok)
	}
	// OnClose delivers the success toast payload.
	onClose := popup.OnClose()
	if onClose == nil {
		t.Fatal("a saved popup must deliver KeysSavedMsg on close")
	}
	saved, ok := onClose().(KeysSavedMsg)
	if !ok || saved.Identity != "shodan" || !strings.Contains(saved.Detail, "plan free") {
		t.Fatalf("KeysSavedMsg must carry the validation detail, got %#v", saved)
	}
	// And the Keys-screen row flips green.
	screen := NewKeysScreen(st, shodanClient(srv), nil, DefaultKeymap())
	screen.SelectIdentity("shodan")
	if row := screen.Rows()[screen.Selection()]; row.Status != keys.StatusOK {
		t.Fatalf("the Keys-screen row must flip to ok after save, got %s", row.Status)
	}
}

func TestCredentialPopupFailureStaysOpenKeepsValue(t *testing.T) {
	srv := shodanFakeServer(t)
	defer srv.Close()
	st, _ := mustTempStore(t)
	popup := NewCredentialPopup(shodanIdentity(t), st, shodanClient(srv), DefaultKeymap())
	popup.SetValue(invalidShodanKey)
	_, cmd := popup.Update(tea.KeyPressMsg{Text: "enter"})
	if cmd == nil {
		t.Fatal("enter must start the live validation")
	}
	done, ok := cmd().(KeysValidationDoneMsg)
	if !ok || done.Result.Status != keys.StatusInvalid {
		t.Fatalf("the fake server must 401 the bad key, got %#v", done)
	}
	stillOpen, _ := popup.Update(done)
	if stillOpen == nil {
		t.Fatal("a failed validation must keep the dialog open")
	}
	if !strings.Contains(popup.ErrMsg(), "401") {
		t.Fatalf("the vendor error must be shown inline, got %q", popup.ErrMsg())
	}
	if popup.Value() != invalidShodanKey {
		t.Fatal("the pasted value must be kept for correction")
	}
	if _, ok := st.Get("shodan"); ok {
		t.Fatal("a failed validation must save nothing")
	}
	// esc closes without saving (the stack layer, not the popup).
	stack := NewDialogStack()
	stack.Push(popup, 3)
	closed, saved, _ := stack.Update(tea.KeyPressMsg{Text: "esc"})
	if closed == nil || saved != 3 {
		t.Fatalf("esc must close the popup and return the saved focus, got (%v, %v)", closed, saved)
	}
	if _, ok := st.Get("shodan"); ok {
		t.Fatal("esc must save nothing")
	}
}

func TestCredentialPopupNetworkErrorStaysOpen(t *testing.T) {
	srv := shodanFakeServer(t)
	client := shodanClient(srv)
	srv.Close() // the vendor is now unreachable.
	st, _ := mustTempStore(t)
	popup := NewCredentialPopup(shodanIdentity(t), st, client, DefaultKeymap())
	popup.SetValue(validShodanKey)
	_, cmd := popup.Update(tea.KeyPressMsg{Text: "enter"})
	if cmd == nil {
		t.Fatal("enter must start the live validation")
	}
	done, ok := cmd().(KeysValidationDoneMsg)
	if !ok || !done.Result.NetworkError {
		t.Fatalf("a dead server must be a network-unknown result, got %#v", done)
	}
	stillOpen, _ := popup.Update(done)
	if stillOpen == nil {
		t.Fatal("a network error must keep the dialog open")
	}
	if _, ok := st.Get("shodan"); ok {
		t.Fatal("a network error must save nothing and mark nothing invalid")
	}
}

// --- Golden frames (P10 pattern, as in dialog_test.go) ---

func TestKeysScreenGoldenFrame(t *testing.T) {
	st, _ := mustTempStore(t)
	screen := NewKeysScreen(st, &fakeValidator{}, nil, DefaultKeymap())
	frame := stripANSI(screen.View(int(DialogXLarge), 0))
	for i, ln := range strings.Split(frame, "\n") {
		if w := len([]rune(ln)); w != int(DialogXLarge) {
			t.Fatalf("golden frame line %d must be %d wide, got %d: %q", i, DialogXLarge, w, ln)
		}
	}
	for _, want := range []string{
		"Keys — credentials", "keys 0/14 ok · 14 missing",
		"WPScan", "Shodan", "GitLab", "[missing]", "never",
		"Add / edit key", "Test row (t)", "Close",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("golden frame must contain %q:\\n%s", want, frame)
		}
	}
	// The header names the store path, which embeds t.TempDir():
	// the random digit suffix (9 or 10 digits) AND the temp
	// prefix itself vary with the environment (TEMP vs
	// GOTMPDIR). A longer prefix (e.g. D:\fl-scratch\go-tmp
	// instead of D:\tools\temp) pushes the strip line past
	// the wrap width, so the path moves to its own line and
	// the frame gains a row -- pinning only the digits cannot
	// fix that. Normalise the ACTUAL store path in the
	// rendered frame to the golden's canonical path AFTER the
	// raw width check above, unwrapping any continuation
	// lines and re-padding, so the comparison is about
	// content, not where the temp dir lives.
	frame = normalizeKeysGoldenFrame(frame, st.Path, int(DialogXLarge))
	const goldenPath = "testdata/keys_screen_golden.txt"
	writeGolden(t, goldenPath, frame)
}

func TestCredentialPopupGoldenFrame(t *testing.T) {
	ident, _ := keys.Lookup("gitlab")
	popup := NewCredentialPopup(ident, nil, &fakeValidator{}, DefaultKeymap())
	popup.SetValue("glpat-abcdefghij1234")
	frame := stripANSI(popup.View(int(DialogLarge), 0))
	for i, ln := range strings.Split(frame, "\n") {
		if w := len([]rune(ln)); w != int(DialogLarge) {
			t.Fatalf("golden frame line %d must be %d wide, got %d: %q", i, DialogLarge, w, ln)
		}
	}
	for _, want := range []string{
		"GitLab", "GitLab code-search subdomain enumeration",
		"https://gitlab.com", "expected shape: `glpat-…`",
		"Test & save", "Cancel",
	} {
		if !strings.Contains(frame, want) {
			t.Fatalf("golden frame must contain %q:\\n%s", want, frame)
		}
	}
	if strings.Contains(frame, "glpat-abcdefghij1234") {
		t.Fatal("the golden frame must never contain the pasted value")
	}
	const goldenPath = "testdata/credentials_popup_golden.txt"
	writeGolden(t, goldenPath, frame)
}

// normalizeKeysGoldenFrame rewrites the store path shown in
// the strip line to the golden's canonical path, making the
// frame temp-dir-independent. The rendered path is the exact
// st.Path, but its placement depends on its length: it may
// sit on the strip line, wrap whole onto the next line (the
// wrap consumes the space after "store:"), or hard-break
// across lines when longer than the wrap width. The strip
// line plus any continuation lines are therefore rejoined --
// each join is accepted only if the "store: ..." suffix
// stays a prefix of "store: " + storePath -- the exact path
// is swapped for the canonical one, and the result is
// re-emitted as a single bordered line and re-padded to
// width. Any layout that does not rejoin to the exact store
// path is returned unchanged, so the golden comparison still
// fails honestly on a real rendering change.
func normalizeKeysGoldenFrame(frame, storePath string, width int) string {
	const canonicalStorePath = `D:\tools\temp\TestKeysScreenGoldenFrame0000000000\001\config\keys.yaml`
	if storePath == "" {
		return frame
	}
	lines := strings.Split(frame, "\n")
	stripIdx := -1
	for i, ln := range lines {
		if strings.Contains(ln, "store:") {
			stripIdx = i
			break
		}
	}
	if stripIdx < 0 {
		return frame
	}
	inner := func(ln string) string {
		runes := []rune(ln)
		if len(runes) >= 2 && runes[0] == '│' && runes[len(runes)-1] == '│' {
			return strings.TrimRight(string(runes[1:len(runes)-1]), " ")
		}
		return strings.TrimRight(ln, " ")
	}
	acc := inner(lines[stripIdx])
	end := stripIdx
	for !strings.Contains(acc, storePath) {
		if end+1 >= len(lines) {
			return frame
		}
		chunk := strings.TrimSpace(inner(lines[end+1]))
		if chunk == "" {
			return frame
		}
		joined := ""
		for _, cand := range []string{acc + " " + chunk, acc + chunk} {
			idx := strings.Index(cand, "store: ")
			if idx >= 0 && strings.HasPrefix("store: "+storePath, cand[idx:]) {
				joined = cand
				break
			}
		}
		if joined == "" {
			return frame
		}
		acc = joined
		end++
	}
	acc = strings.Replace(acc, storePath, canonicalStorePath, 1)
	line := "│" + acc
	if pad := width - 1 - len([]rune(line)); pad > 0 {
		line += strings.Repeat(" ", pad)
	}
	line += "│"
	out := make([]string, 0, len(lines)-(end-stripIdx))
	out = append(out, lines[:stripIdx]...)
	out = append(out, line)
	out = append(out, lines[end+1:]...)
	return repadFrameLines(strings.Join(out, "\n"), width)
}

// repadFrameLines restores every bordered frame line to
// exactly width runes by adding or removing padding spaces
// immediately before the closing border. It exists for the
// store-path normalisation above: swapping the actual temp
// path for the canonical one changes the strip line's
// length, and the padding -- not the content -- must absorb
// it. A line that cannot be re-padded
// (no closing border, or non-space padding) is left alone so
// the golden comparison still fails honestly on real diffs.
func repadFrameLines(frame string, width int) string {
	lines := strings.Split(frame, "\n")
	for i, ln := range lines {
		runes := []rune(ln)
		if len(runes) == width || len(runes) == 0 || runes[len(runes)-1] != '│' {
			continue
		}
		switch {
		case len(runes) < width:
			pad := strings.Repeat(" ", width-len(runes))
			lines[i] = string(runes[:len(runes)-1]) + pad + "│"
		case len(runes) > width:
			excess := len(runes) - width
			body := runes[:len(runes)-1]
			if excess > len(body) {
				continue
			}
			spacesOnly := true
			for _, r := range body[len(body)-excess:] {
				if r != ' ' {
					spacesOnly = false
				}
			}
			if spacesOnly {
				lines[i] = string(body[:len(body)-excess]) + "│"
			}
		}
	}
	return strings.Join(lines, "\n")
}

func writeGolden(t *testing.T, path, frame string) {
	t.Helper()
	if os.Getenv("SHIKARI_UPDATE_GOLDEN") != "" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(frame+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("golden frame rewritten: %s", path)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("golden file missing (%s) — run with SHIKARI_UPDATE_GOLDEN=1 once: %v", path, err)
	}
	if frame+"\n" != string(want) {
		t.Fatalf("frame differs from golden %s — diff the frame against the file (or re-run with SHIKARI_UPDATE_GOLDEN=1 if the change is intended):\n--- got ---\n%s\n--- want ---\n%s", path, frame, string(want))
	}
}

// --- LiveModel wiring ---

func liveModelWithKeys(t *testing.T) (LiveModel, *keys.Store) {
	t.Helper()
	dir := t.TempDir()
	st := keys.NewStore(filepath.Join(dir, "config", "keys.yaml"))
	if err := st.Load(); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModel(dir, nil)
	m.keysStore = st
	m.keysStoreLoaded = true
	m.keysValidator = &fakeValidator{result: keys.Result{Status: keys.StatusOK, Detail: "ok"}}
	return m, st
}

func updateKey(m LiveModel, key string) (tea.Model, tea.Cmd) {
	return m.Update(tea.KeyPressMsg{Text: key})
}

func TestLiveModelKeysOpenAndFocusReturn(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	focus0 := m.focus
	// `k` opens the Keys screen.
	updated, _ := updateKey(m, "k")
	m = updated.(LiveModel)
	if m.dialogs.Len() != 1 {
		t.Fatalf("`k` must open the Keys screen, stack len %d", m.dialogs.Len())
	}
	screen, ok := m.dialogs.Top().(*KeysScreen)
	if !ok {
		t.Fatalf("the top dialog must be the Keys screen, got %T", m.dialogs.Top())
	}
	// Arrow keys move, enter opens the popup for that row.
	_, _ = m.Update(tea.KeyPressMsg{Text: "down"})
	_, _ = m.Update(tea.KeyPressMsg{Text: "down"})
	if screen.Selection() != 2 {
		t.Fatalf("two downs must select row 2, got %d", screen.Selection())
	}
	updated, cmd := m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	if cmd == nil {
		t.Fatal("enter on a Keys row must return the open-popup command")
	}
	msg := cmd()
	updated, _ = m.Update(msg)
	m = updated.(LiveModel)
	if _, ok := m.dialogs.Top().(*CredentialPopup); !ok {
		t.Fatalf("enter must push the credentials popup, got %T", m.dialogs.Top())
	}
	// esc closes the popup WITHOUT saving; focus returns to
	// the row that opened it (row 2 still selected).
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	screen, ok = m.dialogs.Top().(*KeysScreen)
	if !ok || screen.Selection() != 2 {
		t.Fatalf("after the popup closes the Keys screen must be on top with row 2 selected, got %T sel=%d", m.dialogs.Top(), screen.Selection())
	}
	// esc again closes the screen; panel focus is restored.
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	if !m.dialogs.IsEmpty() {
		t.Fatal("esc must close the Keys screen")
	}
	if m.focus != focus0 {
		t.Fatalf("closing the Keys screen must restore the panel focus %d, got %d", focus0, m.focus)
	}
}

func TestLiveModelKeysCommand(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	m.runCommand("keys", nil)
	if _, ok := m.dialogs.Top().(*KeysScreen); !ok {
		t.Fatalf("`:keys` must open the Keys screen, got %T", m.dialogs.Top())
	}
	m2, _ := liveModelWithKeys(t)
	m2.runCommand("keys", []string{"gitlab"})
	screen, ok := m2.dialogs.Top().(*KeysScreen)
	if !ok {
		t.Fatalf("`:keys gitlab` must open the Keys screen, got %T", m2.dialogs.Top())
	}
	row, ok := screen.Selected()
	if !ok || row.IdentityID != "gitlab" {
		t.Fatalf("`:keys gitlab` must land on the gitlab row, got %+v", row)
	}
}

func TestLiveModelKeysIndicator(t *testing.T) {
	m, st := liveModelWithKeys(t)
	if err := st.Put("wpscan", &keys.Entry{Value: "0123456789abcdefghij0123456789ab", LastStatus: keys.StatusOK, LastValidated: "2026-11-28T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	// The indicator counts match the engine verdicts: 1 ok of
	// 15, 14 missing — and it sits in the NOW strip.
	line := stripANSI(m.nowLine(120))
	if !strings.Contains(line, "keys 1/14 ok") || !strings.Contains(line, "13 missing") {
		t.Fatalf("the NOW strip must carry the key indicator:\\n%s", line)
	}
	if !strings.Contains(line, "NOW ▸") {
		t.Fatalf("the NOW strip must keep its hunter/tool segments:\\n%s", line)
	}
	// The sidebar entry shows the same summary.
	if got := m.keysSummaryLine(); got != "keys 1/14 ok · 13 missing" {
		t.Fatalf("keys summary = %q", got)
	}
}

func TestInvalidKeyToastOpenKeys(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	if cmd := m.postInvalidKeyToast("wpscan", "wpscan", "invalid", "401 — invalid key"); cmd == nil {
		t.Fatal("posting an invalid-key toast must arm its expiry timer")
	}
	if m.toasts.Len() != 1 {
		t.Fatalf("one invalid key must post one toast, got %d", m.toasts.Len())
	}
	toast := m.toasts.All()[0]
	if toast.ActionLabel != "Open keys" || toast.ActionID != "open-keys:wpscan" {
		t.Fatalf("the toast must carry the Open keys action, got %+v", toast)
	}
	if toast.Variant != ToastWarning {
		t.Fatalf("an invalid-key toast must be a warning, got %v", toast.Variant)
	}
	if !strings.Contains(toast.Message, "401") {
		t.Fatalf("the toast must name the vendor error, got %q", toast.Message)
	}
	// A second post for the same tool+identity is a duplicate,
	// not a second toast.
	m.postInvalidKeyToast("wpscan", "wpscan", "invalid", "401 — invalid key")
	if m.toasts.Len() != 1 {
		t.Fatalf("a duplicate invalid-key post must not add a toast, got %d", m.toasts.Len())
	}
	// Clicking the toast's action opens the Keys screen on
	// that row (bounds come from the last View render).
	_, _ = m.toasts.Render(120, 40)
	bounds, ok := m.toasts.bounds[toast.ID]
	if !ok {
		t.Fatal("Render must record the toast bounds")
	}
	updated, _ := m.Update(tea.MouseClickMsg{X: bounds.X + 2, Y: bounds.Y, Button: tea.MouseLeft})
	m = updated.(LiveModel)
	screen, ok := m.dialogs.Top().(*KeysScreen)
	if !ok {
		t.Fatalf("clicking Open keys must open the Keys screen, got %T", m.dialogs.Top())
	}
	row, _ := screen.Selected()
	if row.IdentityID != "wpscan" {
		t.Fatalf("Open keys must land on the wpscan row, got %s", row.IdentityID)
	}
	if m.toasts.Len() != 0 {
		t.Fatal("clicking a toast must dismiss it")
	}
}

func TestMaybePostInvalidKeyToastsFromReport(t *testing.T) {
	dir := t.TempDir()
	rep := preflight.Report{Command: "hunt", Rows: []preflight.Row{
		{Tool: "wpscan", Identity: "wpscan", Status: keys.StatusInvalid, Detail: "vendor returned 401 — key is invalid"},
		{Tool: "asnmap", Identity: "pdcp", Status: keys.StatusMissing},
	}}
	data, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "preflight-credentials.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModel(dir, nil)
	m.keysStore = keys.NewStore(filepath.Join(dir, "config", "keys.yaml"))
	m.keysStoreLoaded = true
	m.keysValidator = &fakeValidator{}
	m.maybePostInvalidKeyToasts()
	if m.toasts.Len() != 1 {
		t.Fatalf("one invalid row must post one toast, got %d", m.toasts.Len())
	}
	if !strings.Contains(m.toasts.All()[0].Message, "wpscan") {
		t.Fatalf("the toast must name the tool, got %q", m.toasts.All()[0].Message)
	}
	// A second poll does not re-post.
	m.maybePostInvalidKeyToasts()
	if m.toasts.Len() != 1 {
		t.Fatalf("a second poll must not re-post, got %d", m.toasts.Len())
	}
}
