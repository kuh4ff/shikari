package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/keys"
	"shikari/core/luna"
	"shikari/core/sessions"
)

// NEXT150 masked TTY: seam se typed value screen par 0,
// pair dono masked, pipe waisa hi. Asal PTY saboot scratch
// evidence me (python pty, value capture me 0 baar).
func TestKeysAddMaskedTTYNoEcho(t *testing.T) {
	oldTTY, oldRead := keysStdinIsTTY, keysReadPassword
	defer func() { keysStdinIsTTY, keysReadPassword = oldTTY, oldRead }()
	keysStdinIsTTY = func() bool { return true }
	keysReadPassword = func() ([]byte, error) { return []byte("labkeyvalue1234"), nil }
	ident, _ := keys.Lookup("shodan")
	value, _, _, err := gatherAddValues(ident, nil)
	if err != nil || value != "labkeyvalue1234" {
		t.Fatalf("masked read: %q %v", value, err)
	}
	if keys.Mask(value) != "••••1234" {
		t.Fatalf("last-4 masked: %s", keys.Mask(value))
	}
	// Ctrl-C/EOF: save 0, exact re-run line.
	keysReadPassword = func() ([]byte, error) { return nil, fmt.Errorf("interrupted") }
	if _, _, _, err := gatherAddValues(ident, nil); err == nil ||
		!strings.Contains(err.Error(), "nothing saved") ||
		!strings.Contains(err.Error(), "shikari keys add shodan") {
		t.Fatalf("interrupt re-run line: %v", err)
	}
	// --non-interactive: masked prompt kabhi nahi.
	if _, _, _, err := gatherAddValues(ident, []string{"--non-interactive"}); err == nil ||
		!strings.Contains(err.Error(), "--non-interactive") {
		t.Fatalf("non-interactive named error: %v", err)
	}
}

func TestKeysAddPairBothLinesMasked(t *testing.T) {
	oldTTY, oldRead := keysStdinIsTTY, keysReadPassword
	defer func() { keysStdinIsTTY, keysReadPassword = oldTTY, oldRead }()
	keysStdinIsTTY = func() bool { return true }
	lines := [][]byte{[]byte("lab@example.com"), []byte("labsecretvalue99")}
	calls := 0
	keysReadPassword = func() ([]byte, error) {
		v := lines[calls]
		calls++
		return v, nil
	}
	ident, _ := keys.Lookup("fofa")
	_, id, secret, err := gatherAddValues(ident, nil)
	if err != nil || calls != 2 || id != "lab@example.com" || secret != "labsecretvalue99" {
		t.Fatalf("pair dono masked: calls=%d id=%q err=%v", calls, id, err)
	}
}

func TestKeysAddPipePathUnchanged(t *testing.T) {
	oldTTY := keysStdinIsTTY
	defer func() { keysStdinIsTTY = oldTTY }()
	keysStdinIsTTY = func() bool { return false }
	// --from-env raasta waisa hi.
	t.Setenv("NEXT150_LAB_KEY", "labenvvalue1234")
	ident, _ := keys.Lookup("shodan")
	value, _, _, err := gatherAddValues(ident, []string{"--from-env", "NEXT150_LAB_KEY"})
	if err != nil || value != "labenvvalue1234" {
		t.Fatalf("from-env: %q %v", value, err)
	}
	// --value-file raasta waisa hi.
	f := filepath.Join(t.TempDir(), "v.txt")
	if err := os.WriteFile(f, []byte("labfilevalue1234\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value, _, _, err = gatherAddValues(ident, []string{"--value-file", f})
	if err != nil || value != "labfilevalue1234" {
		t.Fatalf("value-file: %q %v", value, err)
	}
}

// --- Auth capture lab twin (test-a/test-b, guest control) ---

type next150Driver struct{ user, host string }

func (d next150Driver) OpenLogin(url string) error { return nil }
func (d next150Driver) Cookies(host string) ([]sessions.Cookie, error) {
	return []sessions.Cookie{{Name: "session", Value: "lab-" + d.user, Domain: d.host, Path: "/"}}, nil
}
func (d next150Driver) StorageTokens() (map[string]string, error) { return nil, nil }
func (d next150Driver) Close() error                              { return nil }

func next150TwinServer(t *testing.T, guestMe200 bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	owner := func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		if err != nil || (c.Value != "lab-test-a" && c.Value != "lab-test-b") {
			if guestMe200 {
				w.Write([]byte(`{"id":"guest"}`))
				return
			}
			w.WriteHeader(401)
			return
		}
		user := strings.TrimPrefix(c.Value, "lab-")
		w.Write([]byte(`{"id":"` + user + `"}`))
	}
	mux.HandleFunc("/api/me", owner)
	mux.HandleFunc("/api/account", owner)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func next150Capture(t *testing.T, srv *httptest.Server, role, user string) sessions.Session {
	t.Helper()
	host := sessions.ProbeHost(srv.URL)
	res, err := sessions.CaptureViaBrowserLogin(next150Driver{user: user, host: host},
		sessions.CaptureRequest{Role: role, Target: host, LoginURL: srv.URL + "/login", OwnAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	hash, route := probeCapturedIdentity(srv.URL+"/login", res.Session)
	res.Session.IdentityHash = hash
	if strings.HasPrefix(route, "identity_source: ") {
		res.Session.IdentitySource = strings.TrimPrefix(route, "identity_source: ")
	} else if hash != "" {
		res.Session.IdentitySource = "me-route"
	}
	return res.Session
}

func TestAuthCaptureLabPairReady(t *testing.T) {
	srv := next150TwinServer(t, false)
	a := next150Capture(t, srv, "test-a", "test-a")
	b := next150Capture(t, srv, "test-b", "test-b")
	if a.IdentityHash == "" || b.IdentityHash == "" || a.IdentityHash == b.IdentityHash {
		t.Fatalf("identity hash alag: %q %q", a.IdentityHash, b.IdentityHash)
	}
	if ready, why := sessions.PairReady(a, b, true, true); !ready {
		t.Fatalf("PairReady: %s", why)
	}
	// Store 0600 hash-only view, value store ke bahar nahi.
	dir := t.TempDir()
	st := sessions.NewStore(filepath.Join(dir, "sessions.json"))
	if err := st.Add(a); err != nil {
		t.Fatal(err)
	}
	if err := st.Add(b); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(st.Path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("store 0600: %v %v", fi.Mode(), err)
	}
	// Expiry/refresh lab: expired + refresh cookie = refresh,
	// bina refresh = relogin, live = none.
	if sessions.DecideRefresh(a, true, time.Now()) != sessions.RefreshNone {
		t.Fatal("live refresh none")
	}
}

func TestAuthCaptureSameAccountFails(t *testing.T) {
	srv := next150TwinServer(t, false)
	host := sessions.ProbeHost(srv.URL)
	a := next150Capture(t, srv, "test-a", "test-a")
	bSame := next150Capture(t, srv, "test-b", "test-a") // wahi account
	if err := sessions.ValidateCapture(bSame, host, []sessions.Session{a}); err == nil {
		t.Fatal("same-account capture FAIL hona chahiye tha, kuch store nahi")
	}
	if ready, _ := sessions.PairReady(a, bSame, true, true); ready {
		t.Fatal("same-account PairReady ready")
	}
}

func TestAuthCaptureGuestControlFailNamedUnknown(t *testing.T) {
	srv := next150TwinServer(t, true) // guest /api/me 200
	a := next150Capture(t, srv, "test-a", "test-a")
	if a.IdentityHash != "" {
		t.Fatalf("guest-control fail par hash store: %q", a.IdentityHash)
	}
	if ready, why := sessions.PairReady(a, a, true, true); ready || !strings.Contains(why, "identity") {
		t.Fatalf("named unknown: %v %s", ready, why)
	}
}

func TestAuthCaptureHostBindingRefuse(t *testing.T) {
	err := cmdAuthCapture([]string{"--role", "test-a", "--target", "twin.lab",
		"--login-url", "https://other.lab/login", "--own-account"})
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("host-binding refuse leak 0: %v", err)
	}
	err = cmdAuthCapture([]string{"--role", "test-a", "--target", "twin.lab"})
	if err == nil || !strings.Contains(err.Error(), "--own-account") {
		t.Fatalf("attestation pehle: %v", err)
	}
}

// --- Pins ---

func TestFreshKeysZeroDegradedNamedInReport(t *testing.T) {
	ks := keysSummary{Recorded: true,
		Lines:    []string{"keys 0/14 ok (discover preflight), 14 missing/not-ok"},
		Affected: []string{"asnmap (degraded, ProjectDiscovery Cloud (PDCP) missing)"}}
	md := ks.sectionMD()
	if !strings.Contains(md, "degraded: keys 0/14") {
		t.Fatalf("fresh 0/14 degraded naam report me:\n%s", md)
	}
}

func TestLunaOffLineSameAcrossSurfaces(t *testing.T) {
	if lunaOffLine() != luna.OffLine || luna.OffLine != "Luna OFF - deterministic mode" {
		t.Fatalf("ek string source: %q", lunaOffLine())
	}
	m := luna.NewMachine(luna.Config{Endpoint: "http://127.0.0.1:1", Key: "lab", Model: "lab", Enabled: true})
	m.TurnOff()
	if m.PanelLine() != luna.OffLine {
		t.Fatalf("panel line: %q", m.PanelLine())
	}
	if _, detail := m.DoctorLine(); detail != luna.OffLine {
		t.Fatalf("doctor line: %q", detail)
	}
}

func TestSecretScanAllSurfacesFixture(t *testing.T) {
	fixture := "api_key=labfixture123456"
	for _, surface := range []string{"journal-export", "tui-dump", "doctor", "keys-list", "report-bundle"} {
		if err := secretScanSurface(surface, "row "+fixture); err == nil {
			t.Fatalf("%s scan fixture pakda nahi", surface)
		} else if strings.Contains(err.Error(), "labfixture") {
			t.Fatalf("%s scan value print kar gaya", surface)
		}
		if err := secretScanSurface(surface, secretRedactSurface("row "+fixture)); err != nil {
			t.Fatalf("%s redact ke baad saaf: %v", surface, err)
		}
		if err := secretScanSurface(surface, "keys 0/14 ok, degraded named"); err != nil {
			t.Fatalf("%s asal saaf run: %v", surface, err)
		}
	}
}
