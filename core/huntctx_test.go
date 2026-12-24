package core

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Remaining Lane C: hunt-stop context registry defaults to
// Background (no behaviour change) and reflects cancellation.
func TestHuntContextRegistry(t *testing.T) {
	defer SetHuntContext(context.Background())
	SetHuntContext(context.Background())
	if HuntStopped() {
		t.Fatal("background hunt context reported stopped")
	}
	ctx, cancel := context.WithCancel(context.Background())
	SetHuntContext(ctx)
	if HuntContext() != ctx {
		t.Fatal("HuntContext did not return installed context")
	}
	if HuntStopped() {
		t.Fatal("live hunt context reported stopped")
	}
	cancel()
	if !HuntStopped() {
		t.Fatal("cancelled hunt context not reported stopped")
	}
}

// Remaining Lane C: cancelling the client context aborts an
// in-flight request promptly (the hunt-stop proof: explicit
// stop reaches the wire, not just the next module boundary).
func TestClientContextCancelsInFlight(t *testing.T) {
	started := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100,
		AllowedMethods: []string{"GET"}}).WithContext(ctx)
	errCh := make(chan error, 1)
	go func() {
		_, err := c.Get(srv.URL + "/slow")
		errCh <- err
	}()
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("request never reached server")
	}
	cancel()
	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("cancelled in-flight request returned nil error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight request did not abort within 5s of cancel")
	}
}
