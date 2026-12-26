package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wave3c: doctor/setup OAST signal. The collaborator is an
// interactsh-style server: marker fetch returns 200 and records
// the callback, but /oast-check answers non-JSON (no such
// endpoint). The callback lands in an interactions log under
// home/runs (the externally-started interactsh-client shape
// proven live 2026-12-15: http+1/dns+2 while doctor said FAIL).
func wave3cOASTHome(t *testing.T, collaborator string) string {
	t.Helper()
	t.Setenv("SHIKARI_OAST_URL", "")
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config", "oast.yaml"),
		[]byte("collaborator: "+collaborator+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return home
}

func TestWave3COASTCallbackObservedInInteractionsLog(t *testing.T) {
	var home string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/oast/") {
			token := strings.TrimPrefix(r.URL.Path, "/oast/")
			// Simulate interactsh-client appending the callback
			// to its interactions log (fixture log).
			dir := filepath.Join(home, "runs")
			_ = os.MkdirAll(dir, 0o700)
			line := fmt.Sprintf("{\"protocol\":\"http\",\"full-id\":\"%s.example\",\"raw-request\":\"GET /oast/%s HTTP/1.1\"}\n", token, token)
			f, err := os.OpenFile(filepath.Join(dir, "wave3-fixture-interactions.jsonl"),
				os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err == nil {
				_, _ = f.WriteString(line)
				_ = f.Close()
			}
			_, _ = w.Write([]byte("ok"))
			return
		}
		// /oast-check and everything else: interactsh-style
		// non-JSON answer (no such endpoint).
		_, _ = w.Write([]byte("interactsh"))
	}))
	defer srv.Close()
	home = wave3cOASTHome(t, srv.URL)
	sig := oastSignal(home, true)
	if sig.Status != "PASS" {
		t.Fatalf("oast signal = %s (%s / fix: %s), want PASS on callback observed in interactions log",
			sig.Status, sig.Detail, sig.Fix)
	}
	if !strings.Contains(sig.Detail, "interactions log") {
		t.Fatalf("PASS detail should name the interactions log, got %q", sig.Detail)
	}
}

func TestWave3COASTUnobservableIsWarnNotFail(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("interactsh"))
	}))
	defer srv.Close()
	home := wave3cOASTHome(t, srv.URL)
	sig := oastSignal(home, true)
	if sig.Status != "WARN" {
		t.Fatalf("oast signal = %s (%s / fix: %s), want WARN when collaborator is configured+reachable but callback is unobservable from here",
			sig.Status, sig.Detail, sig.Fix)
	}
	if !strings.Contains(sig.Detail+sig.Fix, "callback unobservable from here") {
		t.Fatalf("WARN should say callback unobservable from here, got detail=%q fix=%q", sig.Detail, sig.Fix)
	}
	if sig.Fix == "" {
		t.Fatal("WARN must carry a fix")
	}
}

func TestWave3COASTUnreachableStillFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	home := wave3cOASTHome(t, "http://"+addr)
	sig := oastSignal(home, true)
	if sig.Status != "FAIL" {
		t.Fatalf("oast signal = %s (%s), want FAIL when collaborator is unreachable", sig.Status, sig.Detail)
	}
}

func TestWave3CCASignalMentionsRevocationNote(t *testing.T) {
	home := t.TempDir()
	if _, err := ensureCAInfo(home); err != nil {
		t.Fatal(err)
	}
	sig := caSignal(home, false)
	if !strings.Contains(sig.Detail+sig.Fix, "--ssl-revoke-best-effort") {
		t.Fatalf("CA signal should mention curl/schannel revocation workaround, got detail=%q fix=%q",
			sig.Detail, sig.Fix)
	}
}

// Regression guard (wave3c + NEXT20): every collaborator
// gets a path marker on its own host (valid wildcard cert,
// token lands in raw-request), never a token-subdomain
// fetch that dies on TLS verification. NEXT20 live proof:
// the managed subdomain fetch failed x509 and its DNS
// callback token was case-mangled, so a working channel
// reported FAIL. The DNS leg is a separate lookup trigger.
func TestWave3COASTMarkerURLSelection(t *testing.T) {
	got := oastMarkerURL("https://abc123.oast.online", "shikari-deadbeef", nil)
	if got != "https://abc123.oast.online/oast/shikari-deadbeef" {
		t.Fatalf("unmanaged marker = %q, want path marker on collaborator host", got)
	}
	managed := &oastClientState{PID: 1, URL: "https://abc123.oast.online", LogPath: "x.log"}
	got = oastMarkerURL("https://abc123.oast.online", "shikari-deadbeef", managed)
	if got != "https://abc123.oast.online/oast/shikari-deadbeef" {
		t.Fatalf("managed marker = %q, want path marker on payload host", got)
	}
}
