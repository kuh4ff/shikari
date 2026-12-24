package external

// Batch 9 Censys tests (cred-lane): form routing, both API
// shapes, and fake-server end-to-end runs. Synthetic keys
// only; no request ever leaves the test process (httptest
// servers stand in for the vendor APIs).

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/keys"
)

const b9CensysV3Body = `{"result": {"ip": "8.8.8.8", "services": [{"port": 443, "service_name": "HTTPS"}, {"port": 53, "service_name": "DNS"}], "autonomous_system": {"asn": 15169, "name": "GOOGLE"}, "dns": {"names": ["dns.google"]}}}`
const b9CensysV2Body = `{"ip": "8.8.8.8", "services": [{"port": 80, "service_name": "HTTP"}], "autonomous_system": {"asn": 15169, "name": "GOOGLE"}, "dns": {"names": ["dns.google"]}}`

func TestBatch9ParseCensysV3(t *testing.T) {
	h, err := parseCensysHost([]byte(b9CensysV3Body), "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if h.IP != "8.8.8.8" || len(h.Ports) != 2 || h.Ports[0] != 53 || h.Ports[1] != 443 {
		t.Errorf("v3 parse = %+v", h)
	}
	if h.ASN != "AS15169" || h.Org != "GOOGLE" || len(h.Hostnames) != 1 || h.Hostnames[0] != "dns.google" {
		t.Errorf("v3 parse = %+v", h)
	}
}

func TestBatch9ParseCensysV2(t *testing.T) {
	h, err := parseCensysHost([]byte(b9CensysV2Body), "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Ports) != 1 || h.Ports[0] != 80 || len(h.Services) != 1 || h.Services[0] != "HTTP" {
		t.Errorf("v2 parse = %+v", h)
	}
}

// TestBatch9CensysRouting is the routing table as a test:
// PAT → v3/Bearer; legacy pair → v2/Basic; both → PAT wins;
// neither → missing.
func TestBatch9CensysRouting(t *testing.T) {
	// PAT → v3 with a Bearer header.
	var sawAuth, sawPath string
	v3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		sawPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(b9CensysV3Body))
	}))
	defer v3.Close()
	client := &CensysClient{HTTP: v3.Client(), BaseV3: v3.URL, BaseV2: v3.URL}
	h, err := client.LookupHost(context.Background(), FormCensysPAT, keys.Entry{Value: b9CensysPAT}, "8.8.8.8")
	if err != nil {
		t.Fatalf("PAT lookup: %v", err)
	}
	if sawAuth != "Bearer "+b9CensysPAT {
		t.Errorf("PAT lookup Authorization = %q, want Bearer <PAT>", sawAuth)
	}
	if sawPath != "/v3/global/asset/host/8.8.8.8" {
		t.Errorf("PAT lookup path = %q", sawPath)
	}
	if len(h.Ports) != 2 {
		t.Errorf("PAT lookup ports = %v", h.Ports)
	}

	// Legacy pair → v2 with HTTP Basic.
	var sawUser, sawPass string
	var sawV2Path string
	v2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawUser, sawPass, _ = r.BasicAuth()
		sawV2Path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(b9CensysV2Body))
	}))
	defer v2.Close()
	client2 := &CensysClient{HTTP: v2.Client(), BaseV3: v2.URL, BaseV2: v2.URL}
	h, err = client2.LookupHost(context.Background(), FormCensysLegacy, keys.Entry{ID: b9CensysID, Secret: b9CensysSecret}, "8.8.8.8")
	if err != nil {
		t.Fatalf("legacy lookup: %v", err)
	}
	if sawUser != b9CensysID || sawPass != b9CensysSecret {
		t.Errorf("legacy lookup Basic auth = %q:%q", sawUser, sawPass)
	}
	if sawV2Path != "/api/v2/hosts/8.8.8.8" {
		t.Errorf("legacy lookup path = %q", sawV2Path)
	}
	if len(h.Ports) != 1 {
		t.Errorf("legacy lookup ports = %v", h.Ports)
	}

	// A 401 is invalid, never retried; the status is the
	// whole error (no body is returned).
	unauth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer unauth.Close()
	client3 := &CensysClient{HTTP: unauth.Client(), BaseV3: unauth.URL, BaseV2: unauth.URL}
	if _, err := client3.LookupHost(context.Background(), FormCensysPAT, keys.Entry{Value: b9CensysPAT}, "8.8.8.8"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("401 lookup err = %v, want a 401/invalid error", err)
	}
}

func TestBatch9ResolveCensysForm(t *testing.T) {
	neutraliseB9Env(t)
	// Neither → missing.
	emptyCredentialStore(t)
	if form, _, _ := ResolveCensysForm(); form != FormCensysMissing {
		t.Errorf("neither stored: form = %q, want missing", form)
	}
	// Legacy only → legacy.
	fixtureStore(t, map[string]*keys.Entry{
		"censys_legacy": {ID: b9CensysID, Secret: b9CensysSecret},
	})
	if form, _, _ := ResolveCensysForm(); form != FormCensysLegacy {
		t.Errorf("legacy only: form = %q, want legacy", form)
	}
	// PAT only → PAT.
	fixtureStore(t, map[string]*keys.Entry{
		"censys_pat": {Value: b9CensysPAT},
	})
	if form, _, _ := ResolveCensysForm(); form != FormCensysPAT {
		t.Errorf("PAT only: form = %q, want pat", form)
	}
	// Both → PAT wins (v3 is the current API).
	fixtureStore(t, map[string]*keys.Entry{
		"censys_pat":    {Value: b9CensysPAT},
		"censys_legacy": {ID: b9CensysID, Secret: b9CensysSecret},
	})
	if form, _, _ := ResolveCensysForm(); form != FormCensysPAT {
		t.Errorf("both stored: form = %q, want pat (PAT wins)", form)
	}
}

func TestBatch9RunCensysHostFakeServer(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"censys_pat": {Value: b9CensysPAT, LastStatus: keys.StatusOK},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+b9CensysPAT {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(b9CensysV3Body))
	}))
	defer srv.Close()
	client := &CensysClient{HTTP: srv.Client(), BaseV3: srv.URL, BaseV2: srv.URL}
	outDir := t.TempDir()
	st := RunCensysHost(client, "8.8.8.8", outDir, nil)
	if !st.Ran {
		t.Fatalf("fake-server censys run did not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "censys.json"))
	if err != nil {
		t.Fatalf("censys.json not written: %v", err)
	}
	var sum CensysSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("censys.json is not valid JSON: %v", err)
	}
	if sum.Form != "pat" || len(sum.Ports) != 2 || sum.ASN != "AS15169" {
		t.Errorf("censys.json = %+v", sum)
	}
	if strings.Contains(string(data), b9CensysPAT) {
		t.Error("censys.json contains the PAT — summaries must never hold credentials")
	}
}

func TestBatch9RunCensysHostMissingKeySkips(t *testing.T) {
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	st := RunCensysHost(nil, "8.8.8.8", t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "keys add censys_pat") {
		t.Errorf("missing-key run = %+v, want a skip naming `keys add censys_pat`", st)
	}
}
