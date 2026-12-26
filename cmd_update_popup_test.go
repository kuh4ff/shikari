package main

// NEXT25 update popup: decision (fresh cache / bounded cold
// check / opt-out / skip / later), choice persistence across
// cache refresh, model key flows (update -> done -> restart,
// fail -> retry/continue, later/skip), render content, and the
// popup apply path against a local release server.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

func writePopupCache(t *testing.T, c ghUpdateCache) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cache.json")
	t.Setenv("SHIKARI_UPDATE_CACHE_FILE", path)
	data, _ := json.Marshal(c)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestPopupDecideFreshCacheNoNetwork(t *testing.T) {
	withVersion(t, "0.162.19")
	// API unreachable: a fresh cache must still pop up, proving
	// no network is touched on the fresh path.
	t.Setenv("SHIKARI_UPDATE_API_URL", "http://127.0.0.1:1/releases/latest")
	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now(), Latest: "0.162.24",
		ReleaseURL: "https://github.com/kuh4ff/shikari/releases/tag/v0.162.24"})
	info, err := decideUpdatePopup(context.Background())
	if err != nil || info == nil {
		t.Fatalf("info=%+v err=%v", info, err)
	}
	if info.Current != "0.162.19" || info.Latest != "0.162.24" || info.Source != "cache" {
		t.Fatalf("info=%+v", info)
	}
}

func TestPopupDecideOptOutSkipLaterUpToDate(t *testing.T) {
	withVersion(t, "0.162.19")
	t.Setenv("SHIKARI_UPDATE_API_URL", "http://127.0.0.1:1/releases/latest")

	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now(), Latest: "0.162.24",
		SkippedVersion: "0.162.24"})
	if info, err := decideUpdatePopup(context.Background()); info != nil || err != nil {
		t.Fatalf("skipped version popped: %+v %v", info, err)
	}
	// A newer release than the skipped one pops again (fresh
	// cache carrying the old skip).
	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now(), Latest: "0.162.25",
		SkippedVersion: "0.162.24"})
	if info, _ := decideUpdatePopup(context.Background()); info == nil || info.Latest != "0.162.25" {
		t.Fatalf("newer-than-skipped did not pop: %+v", info)
	}
	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now(), Latest: "0.162.24",
		LaterVersion: "0.162.24", LaterUntil: time.Now().Add(time.Hour)})
	if info, _ := decideUpdatePopup(context.Background()); info != nil {
		t.Fatalf("later-snoozed popped: %+v", info)
	}
	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now(), Latest: "0.162.24",
		LaterVersion: "0.162.24", LaterUntil: time.Now().Add(-time.Hour)})
	if info, _ := decideUpdatePopup(context.Background()); info == nil {
		t.Fatal("expired later snooze must pop again")
	}
	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now(), Latest: "0.162.19"})
	if info, _ := decideUpdatePopup(context.Background()); info != nil {
		t.Fatalf("up-to-date popped: %+v", info)
	}
	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now(), Latest: "0.162.24"})
	t.Setenv("SHIKARI_NO_UPDATE_CHECK", "1")
	if info, err := decideUpdatePopup(context.Background()); info != nil || err != nil {
		t.Fatalf("opt-out popped: %+v %v", info, err)
	}
}

func TestPopupDecideColdCacheBoundedCheck(t *testing.T) {
	withVersion(t, "0.162.19")
	// Cold cache + local release server: first start pops up
	// (the old cold-cache gap), source named "fresh check".
	releaseServer(t, "0.162.24", []byte("unused"), false)
	info, err := decideUpdatePopup(context.Background())
	if err != nil || info == nil || info.Source != "fresh check" || info.Latest != "0.162.24" {
		t.Fatalf("info=%+v err=%v", info, err)
	}
}

func TestPopupDecideOfflineNamed(t *testing.T) {
	withVersion(t, "0.162.19")
	// Cold cache + unreachable API: no popup, named reason.
	t.Setenv("SHIKARI_UPDATE_CACHE_FILE", filepath.Join(t.TempDir(), "none.json"))
	t.Setenv("SHIKARI_UPDATE_API_URL", "http://127.0.0.1:1/releases/latest")
	t.Setenv("SHIKARI_UPDATE_POPUP_TIMEOUT_MS", "500")
	info, err := decideUpdatePopup(context.Background())
	if info != nil || err == nil ||
		!strings.Contains(err.Error(), "offline") ||
		!strings.Contains(err.Error(), "500ms") ||
		!strings.Contains(err.Error(), "no update applied") {
		t.Fatalf("info=%+v err=%v", info, err)
	}
	// Stale cache + offline: popup from stale cache, note named.
	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now().Add(-48 * time.Hour),
		Latest: "0.162.24"})
	info, err = decideUpdatePopup(context.Background())
	if err != nil || info == nil || !strings.Contains(info.Note, "offline") ||
		!strings.Contains(info.Source, "stale cache") {
		t.Fatalf("stale offline info=%+v err=%v", info, err)
	}
}

func TestPopupChoicePersistSurvivesRefresh(t *testing.T) {
	withVersion(t, "0.162.19")
	writePopupCache(t, ghUpdateCache{CheckedAt: time.Now(), Latest: "0.162.24"})
	if err := saveUpdateChoice("0.162.24", "", "skip"); err != nil {
		t.Fatal(err)
	}
	// Cache refresh for the same latest keeps the skip.
	saveUpdateCache(&ghRelease{TagName: "v0.162.24", HTMLURL: "https://example.invalid/r"})
	c, ok := loadUpdateCache()
	if !ok || c.SkippedVersion != "0.162.24" {
		t.Fatalf("skip lost on refresh: %+v", c)
	}
	if notice, _ := cachedUpdateNotice(); notice != "" {
		t.Fatalf("skipped version still notices: %q", notice)
	}
	// Refresh to a newer latest drops the old skip.
	saveUpdateCache(&ghRelease{TagName: "v0.162.25"})
	c, _ = loadUpdateCache()
	if c.SkippedVersion != "" {
		t.Fatalf("stale skip kept for newer release: %+v", c)
	}
	if err := saveUpdateChoice("0.162.25", "", "later"); err != nil {
		t.Fatal(err)
	}
	c, _ = loadUpdateCache()
	if c.LaterVersion != "0.162.25" || time.Until(c.LaterUntil) < 23*time.Hour {
		t.Fatalf("later not persisted ~24h: %+v", c)
	}
}

// runPopupCmd executes a model cmd (unwrapping tea.Batch) and
// returns the updatePopupDoneMsg it produced.
func runPopupCmd(t *testing.T, cmd tea.Cmd) updatePopupDoneMsg {
	t.Helper()
	msg := cmd()
	if batch, ok := msg.(tea.BatchMsg); ok {
		for _, c := range batch {
			if c == nil {
				continue
			}
			if done, ok := c().(updatePopupDoneMsg); ok {
				return done
			}
		}
		t.Fatal("batch held no updatePopupDoneMsg")
	}
	done, ok := msg.(updatePopupDoneMsg)
	if !ok {
		t.Fatalf("cmd produced %T, want updatePopupDoneMsg", msg)
	}
	return done
}

func popupKey(m updatePopupModel, key string) (updatePopupModel, tea.Cmd) {
	nm, cmd := m.Update(tea.KeyPressMsg{Code: rune(key[0]), Text: key})
	if key == "enter" {
		nm, cmd = m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	}
	if key == "down" {
		nm, cmd = m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	}
	if key == "esc" {
		nm, cmd = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	}
	return nm.(updatePopupModel), cmd
}

func TestPopupModelRenderAndChoices(t *testing.T) {
	m := newUpdatePopupModel(updatePopupInfo{Current: "0.162.19", Latest: "0.162.24",
		ReleaseURL: "https://github.com/kuh4ff/shikari/releases/tag/v0.162.24", Source: "cache"})
	m.width, m.height = 120, 40
	card := m.renderCard()
	for _, want := range []string{"SHIKARI update available", "0.162.19  ->  0.162.24",
		"releases/tag/v0.162.24", "Update now", "Later", "Skip this version"} {
		if !strings.Contains(card, want) {
			t.Fatalf("card missing %q:\n%s", want, card)
		}
	}
	// down + enter = Later; s = Skip; esc = Later.
	m2, _ := popupKey(m, "down")
	m2, cmd := popupKey(m2, "enter")
	if m2.choice != "later" || cmd == nil {
		t.Fatalf("down+enter choice=%q", m2.choice)
	}
	m3, _ := popupKey(m, "s")
	if m3.choice != "skip" {
		t.Fatalf("s choice=%q", m3.choice)
	}
	m4, _ := popupKey(m, "esc")
	if m4.choice != "later" {
		t.Fatalf("esc choice=%q", m4.choice)
	}
}

func TestPopupModelUpdateDoneRestartAndFailRetry(t *testing.T) {
	old := popupApplyUpdate
	defer func() { popupApplyUpdate = old }()
	info := updatePopupInfo{Current: "0.162.19", Latest: "0.162.24", Source: "cache"}

	popupApplyUpdate = func(ctx context.Context, i updatePopupInfo) (string, error) {
		return "update: checksum verified (sha256 abc...)\nupdate: on-disk proof: shikari 0.162.24\n", nil
	}
	m := newUpdatePopupModel(info)
	m.width, m.height = 120, 40
	m, cmd := popupKey(m, "u")
	if m.state != popupUpdating || cmd == nil {
		t.Fatalf("u state=%v cmd=%v", m.state, cmd)
	}
	nm, _ := m.Update(runPopupCmd(t, cmd))
	m = nm.(updatePopupModel)
	if m.state != popupDone || !strings.Contains(m.renderCard(), "Restart into shikari 0.162.24") {
		t.Fatalf("done state=%v card:\n%s", m.state, m.renderCard())
	}
	m, _ = popupKey(m, "enter")
	if m.choice != "restart" {
		t.Fatalf("done+enter choice=%q", m.choice)
	}

	popupApplyUpdate = func(ctx context.Context, i updatePopupInfo) (string, error) {
		return "", errors.New("update: CHECKSUM MISMATCH for x — refusing to install, current binary untouched")
	}
	m = newUpdatePopupModel(info)
	m.width, m.height = 120, 40
	m, cmd = popupKey(m, "enter") // Update now is the default row
	nm, _ = m.Update(runPopupCmd(t, cmd))
	m = nm.(updatePopupModel)
	card := m.renderCard()
	if m.state != popupFailed || !strings.Contains(card, "Update FAILED") ||
		!strings.Contains(card, "CHECKSUM MISMATCH") ||
		!strings.Contains(card, "still on shikari 0.162.19") ||
		!strings.Contains(card, "Retry") {
		t.Fatalf("fail state=%v card:\n%s", m.state, card)
	}
	m, _ = popupKey(m, "enter")
	if m.choice != "continue" {
		t.Fatalf("fail+enter choice=%q", m.choice)
	}
}

// Popup apply end-to-end against a local release server, with
// the exe seam pointed at a temp copy via a wrapper: the real
// popupApplyUpdate resolves os.Executable, so here we exercise
// its fetch+apply core by temporarily swapping the var to the
// same steps against a temp exe. The live PTY proof runs the
// real binary; this guards the fetch/checksum/replace chain.
func TestPopupApplyChainLocalServer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake binary is a shell script")
	}
	withVersion(t, "0.162.19")
	archive := makeTarGz(t, "shikari", fakeBinaryScript("0.162.24"))
	releaseServer(t, "0.162.24", archive, false)
	exe := filepath.Join(t.TempDir(), "shikari")
	if err := os.WriteFile(exe, fakeBinaryScript("0.162.19"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel, err := fetchLatestRelease(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	if err := applyReleaseUpdate(context.Background(), rel, exe, &buf); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	bak, _ := os.ReadFile(exe + ".bak-prev")
	if !strings.Contains(string(got), "0.162.24") || !strings.Contains(string(bak), "0.162.19") {
		t.Fatalf("exe=%s bak=%s", got, bak)
	}
}
