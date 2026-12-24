package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Lane D bug audit regressions (2026-12-18).

func TestLaneDServeLoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:8765", "192.168.1.5:8765", "10.0.0.2:8765", ":8765", "[::]:8765"} {
		if err := cmdServe([]string{"--addr", addr}); err == nil {
			t.Fatalf("serve accepted non-loopback bind %s", addr)
		}
	}
}

func TestLaneDGuardLocalWrite(t *testing.T) {
	mk := func(method, host, origin string) bool {
		r := httptest.NewRequest(method, "/api/scan", strings.NewReader(""))
		r.Host = host
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		return guardLocalWrite(w, r)
	}
	if !mk(http.MethodPost, "127.0.0.1:8765", "http://127.0.0.1:8765") {
		t.Fatal("loopback write refused")
	}
	if mk(http.MethodGet, "evil.example.net", "") {
		t.Fatal("DNS-rebinding GET accepted (findings/sessions read leak)")
	}
	if !mk(http.MethodGet, "127.0.0.1:8765", "") {
		t.Fatal("loopback GET refused")
	}
	if mk(http.MethodPost, "evil.example.net", "") {
		t.Fatal("DNS-rebinding Host accepted")
	}
	if mk(http.MethodPost, "127.0.0.1:8765", "https://evil.example.net") {
		t.Fatal("cross-origin POST accepted (CSRF)")
	}
	if mk(http.MethodDelete, "192.168.1.5:8765", "") {
		t.Fatal("LAN Host DELETE accepted")
	}
}
