package browser

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestNavigateUsesBrowserContext is the fixround-4 regression test
// (2026-12-02): `shikari browse` on new111 failed EVERY live
// navigation with "browse: navigate failed <url>: invalid context"
// while all unit tests passed. Root cause: ChromedpDriver.Navigate
// (and Links/ClickLink/ScriptURLs) ran chromedp.Do/Run on the
// CALLER's ctx - the plain signal.NotifyContext from cmd_browse,
// which carries no chromedp target - instead of the driver's own
// d.ctx. The MockDriver ignores ctx entirely, so mock-based tests
// could never catch it. This test drives the REAL driver against a
// local page and calls Navigate with a PLAIN context.Background()
// ctx, exactly the shape the live crawler passes: on pre-fix code
// it fails with "invalid context", on fixed code it navigates.
// It SKIPs (never fails) when no Chrome binary is present.
func TestNavigateUsesBrowserContext(t *testing.T) {
	chromePath, err := ResolveChromePath("")
	if err != nil {
		t.Skipf("no Chrome on this machine - live-Chrome tests skip, they never fail: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body><a href="/other">other</a><script src="/app.js"></script></body></html>`))
	}))
	defer srv.Close()

	d := NewChromedpDriver(chromePath, "")
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = d.Close() }()

	plain := context.Background()
	if err := d.Navigate(plain, srv.URL+"/"); err != nil {
		t.Fatalf("Navigate with a plain context.Background() ctx: %v (pre-fix code fails here with 'invalid context')", err)
	}
	if links, err := d.Links(plain); err != nil {
		t.Fatalf("Links with a plain ctx: %v", err)
	} else if len(links) != 1 || links[0] != "/other" {
		t.Fatalf("Links = %v, want [/other]", links)
	}
	if srcs, err := d.ScriptURLs(plain); err != nil {
		t.Fatalf("ScriptURLs with a plain ctx: %v", err)
	} else if len(srcs) != 1 || !strings.HasSuffix(srcs[0], "/app.js") {
		t.Fatalf("ScriptURLs = %v, want one entry ending in /app.js", srcs)
	}
}

// TestNavigateRespectsCallerCancel pins the other half of the
// fixround-4 contract: the CDP context is a CHILD of d.ctx that
// cancels when the caller's ctx ends, so Ctrl-C still aborts a
// hung navigation instead of the driver navigating on d.ctx
// regardless of the caller.
func TestNavigateRespectsCallerCancel(t *testing.T) {
	chromePath, err := ResolveChromePath("")
	if err != nil {
		t.Skipf("no Chrome on this machine - live-Chrome tests skip, they never fail: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<html><body>ok</body></html>`))
	}))
	defer srv.Close()

	d := NewChromedpDriver(chromePath, "")
	if err := d.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = d.Close() }()

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	err = d.Navigate(cancelled, srv.URL+"/")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("Navigate with an already-cancelled caller ctx should fail, got nil")
	}
	if !errors.Is(err, context.Canceled) && !strings.Contains(err.Error(), "canceled") && !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("Navigate with cancelled caller ctx: got %v, want a context-canceled error", err)
	}
	if elapsed > 30*time.Second {
		t.Fatalf("Navigate with cancelled caller ctx took %v, want a fast abort", elapsed)
	}
}
