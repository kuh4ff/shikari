// Direct Censys runner (cred-lane Phase 2, Batch 9;
// DESIGN.md §1 A3b/A4, PLAN.md Batch 9 item 2, Appendix B Q2).
//
// CENSYS ROUTING TABLE — the two forms are distinct identities
// and must never be confused:
//
//	Form            Identity        Auth          API     Consumer
//	--------------  --------------  ------------  ------  --------------------------
//	legacy pair     censys_legacy   HTTP Basic    v2      uncover (ONLY consumer:
//	                (ID + Secret)  (ID:Secret)   hosts   the uncover engine reads
//	                                                      the legacy pair; a PAT
//	                                                      does NOT unlock it)
//	PAT             censys_pat      Bearer <PAT>  v3      direct runner (this file):
//	                                                      global/asset/host
//	                                                      (free tier: per-IP
//	                                                      endpoints only; search
//	                                                      needs org/paid)
//
// Routing rule (ResolveCensysForm): PAT present → PAT/v3;
// else legacy present → legacy/v2; else missing. When BOTH
// are stored, the direct runner uses the PAT (the current
// API; new accounts get PAT only) and uncover still uses the
// legacy pair — one stored PAT never "covers" uncover-Censys,
// and one stored legacy pair never blocks the direct runner.
//
// Transport: the runner calls the REST APIs directly with the
// Batch 1 validator endpoints (Appendix A). The `censys` CLI
// (censys-python) is v2/legacy-only — it reads
// CENSYS_API_ID/CENSYS_API_SECRET (or `censys config`) and
// has no PAT channel — so invoking it would make the runner
// useless for PAT-only holders. The CLI is therefore NOT
// invoked; censysLegacyChildEnv exists for any future CLI use
// and for uncover's sibling path. The PAT never goes into
// CENSYS_API_ID/CENSYS_API_SECRET and never appears on argv;
// it travels only as an Authorization header to the vendor
// API, which is its purpose.
//
// The runner looks up ONE IP (the scope target resolved via
// resolveScopeIP, same as shodan): host lookup is the free-tier
// per-IP endpoint on both APIs. Results are recon hints only:
// nothing is merged into the inventory and nothing returned
// is ever probed.
package external

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/keys"
	"shikari/core/strategy"
	"shikari/discovery"
)

const censysTimeout = 60 * time.Second

// CensysForm is which credential form a direct Censys lookup
// uses. FormMissing means neither form is configured.
type CensysForm string

const (
	// FormCensysPAT is the v3 Bearer form (censys_pat).
	FormCensysPAT CensysForm = "pat"
	// FormCensysLegacy is the v2 HTTP Basic form
	// (censys_legacy, ID + Secret).
	FormCensysLegacy CensysForm = "legacy"
	// FormCensysMissing is "no Censys credential anywhere".
	FormCensysMissing CensysForm = "missing"
)

// CensysSummary is censys.json: the host lookup for one IP.
type CensysSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note,omitempty"`
	Target    string   `json:"target"`
	IP        string   `json:"ip"`
	Form      string   `json:"form"` // "pat" (v3) or "legacy" (v2)
	Org       string   `json:"org,omitempty"`
	ASN       string   `json:"asn,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	Ports     []int    `json:"ports,omitempty"`
	Services  []string `json:"services,omitempty"`
}

// ResolveCensysForm resolves both Censys identities through
// the §3.1 chain and picks the form for the direct runner:
// PAT wins when present (v3 is the current API); legacy is
// the fallback; missing when neither is configured. The
// returned Resolved is the winning entry (its value never
// leaves this package except in the Authorization header).
func ResolveCensysForm() (CensysForm, keys.Resolved, error) {
	if res, err := resolveCredential("censys_pat"); err == nil && res.Source != "missing" {
		return FormCensysPAT, res, nil
	}
	if res, err := resolveCredential("censys_legacy"); err == nil && res.Source != "missing" {
		return FormCensysLegacy, res, nil
	}
	return FormCensysMissing, keys.Resolved{}, nil
}

// hasCensysKey reports whether either Censys form is
// configured (PAT or legacy pair).
func hasCensysKey() bool {
	form, _, _ := ResolveCensysForm()
	return form != FormCensysMissing
}

// CensysClient is the direct v2/v3 HTTP client. Bases are
// overridable for tests (fake servers); production uses the
// Batch 1 validator hosts.
type CensysClient struct {
	HTTP   *http.Client
	BaseV2 string // default https://search.censys.io
	BaseV3 string // default https://api.platform.censys.io
}

// DefaultCensysClient builds the production client.
func DefaultCensysClient() *CensysClient {
	return &CensysClient{
		HTTP:   &http.Client{Timeout: censysTimeout},
		BaseV2: "https://search.censys.io",
		BaseV3: "https://api.platform.censys.io",
	}
}

// censysHost is the parsed host record (both API shapes).
type censysHost struct {
	IP        string
	Org       string
	ASN       string
	Hostnames []string
	Ports     []int
	Services  []string
}

// LookupHost fetches one host record with the winning form's
// auth. A 401 means the credential is invalid (reported as
// such, never retried); any other non-200 is an error with
// the status only — response bodies are never returned (they
// could carry quota/error text, never a credential, but the
// rule is still "status only").
func (c *CensysClient) LookupHost(ctx context.Context, form CensysForm, entry keys.Entry, ip string) (censysHost, error) {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: censysTimeout}
	}
	var url string
	var req *http.Request
	var err error
	switch form {
	case FormCensysPAT:
		base := strings.TrimSuffix(c.BaseV3, "/")
		if base == "" {
			base = "https://api.platform.censys.io"
		}
		url = base + "/v3/global/asset/host/" + ip
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return censysHost{}, err
		}
		req.Header.Set("Authorization", "Bearer "+entry.Value)
	case FormCensysLegacy:
		base := strings.TrimSuffix(c.BaseV2, "/")
		if base == "" {
			base = "https://search.censys.io"
		}
		url = base + "/api/v2/hosts/" + ip
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return censysHost{}, err
		}
		req.SetBasicAuth(entry.ID, entry.Secret)
	default:
		return censysHost{}, fmt.Errorf("censys: no credential form to look up %s with", ip)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return censysHost{}, fmt.Errorf("censys lookup of %s failed: %w", ip, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return censysHost{}, fmt.Errorf("censys: credential rejected by the vendor (%d — key is invalid or lacks scope)", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return censysHost{}, fmt.Errorf("censys lookup of %s returned HTTP %d", ip, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return censysHost{}, fmt.Errorf("censys lookup of %s: cannot read response: %w", ip, err)
	}
	return parseCensysHost(body, ip)
}

// parseCensysHost parses a v2 host document or a v3 document
// (whose payload sits under "result"). Services yield ports
// + service names; autonomous_system yields ASN + org; dns
// names yield hostnames. Unknown shapes parse to an empty
// record (0 ports) rather than an invented one.
func parseCensysHost(body []byte, ip string) (censysHost, error) {
	var doc struct {
		Result *json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return censysHost{}, fmt.Errorf("censys: cannot parse host response: %w", err)
	}
	payload := body
	if doc.Result != nil {
		payload = []byte(*doc.Result)
	}
	var h struct {
		IP       string `json:"ip"`
		Services []struct {
			Port        int    `json:"port"`
			ServiceName string `json:"service_name"`
			Transport   string `json:"transport_protocol"`
		} `json:"services"`
		AutonomousSystem struct {
			ASN     int    `json:"asn"`
			Name    string `json:"name"`
			Country string `json:"country_code"`
		} `json:"autonomous_system"`
		DNS struct {
			Names []string `json:"names"`
		} `json:"dns"`
	}
	if err := json.Unmarshal(payload, &h); err != nil {
		return censysHost{}, fmt.Errorf("censys: cannot parse host record: %w", err)
	}
	out := censysHost{IP: h.IP, Org: h.AutonomousSystem.Name}
	if out.IP == "" {
		out.IP = ip
	}
	if h.AutonomousSystem.ASN != 0 {
		out.ASN = fmt.Sprintf("AS%d", h.AutonomousSystem.ASN)
	}
	seenPort := map[int]bool{}
	seenSvc := map[string]bool{}
	for _, s := range h.Services {
		if s.Port > 0 && s.Port <= 65535 && !seenPort[s.Port] {
			seenPort[s.Port] = true
			out.Ports = append(out.Ports, s.Port)
		}
		name := strings.TrimSpace(s.ServiceName)
		if name != "" && !seenSvc[name] {
			seenSvc[name] = true
			out.Services = append(out.Services, name)
		}
	}
	seenHost := map[string]bool{}
	for _, n := range h.DNS.Names {
		n = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(n, ".")))
		if n != "" && !seenHost[n] {
			seenHost[n] = true
			out.Hostnames = append(out.Hostnames, n)
		}
	}
	sort.Ints(out.Ports)
	sort.Strings(out.Hostnames)
	sort.Strings(out.Services)
	return out, nil
}

// censysCredentialGate resolves the Censys credential form
// and returns the skip note when there is none ("" when a
// credential exists). Shared by RunCensys (gate before DNS,
// same ordering rule as RunShodan) and RunCensysHost.
func censysCredentialGate() (CensysForm, keys.Resolved, string) {
	form, res, err := ResolveCensysForm()
	if err != nil {
		return form, res, "censys: cannot resolve a Censys credential: " + err.Error()
	}
	if form == FormCensysMissing {
		return form, res, "censys: no Censys credential configured — run `shikari keys add censys_pat` (PAT, new accounts) or `shikari keys add censys_legacy` (legacy pair, uncover only)"
	}
	return form, res, ""
}

// RunCensysHost runs the direct Censys host lookup for one
// already-known IP with the given client (DefaultCensysClient
// in production; tests pass a client pointed at fake servers)
// and writes censys.json under outDir.
func RunCensysHost(client *CensysClient, ip, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if strings.TrimSpace(ip) == "" {
		return discovery.ToolStatus{Tool: "censys", Found: false, Ran: false,
			Note: "censys: no IP to look up"}
	}
	form, res, gateNote := censysCredentialGate()
	if gateNote != "" {
		return discovery.ToolStatus{Tool: "censys", Found: false, Ran: false,
			Note: gateNote}
	}
	if client == nil {
		client = DefaultCensysClient()
	}
	_ = strat // API-client runner (no binary argv): the strategy
	// is selected + audited by the caller; no argv fragments
	// exist to apply here.
	ip = strings.TrimSpace(ip)
	ctx, cancel := context.WithTimeout(core.HuntContext(), censysTimeout)
	defer cancel()
	host, err := client.LookupHost(ctx, form, res.Entry, ip)
	if err != nil {
		return discovery.ToolStatus{Tool: "censys", Found: true, Ran: true,
			Note: fmt.Sprintf("censys %s lookup failed on %s: %v", form, ip, err)}
	}
	sum := CensysSummary{Tool: "censys", Found: true, Ran: true, IP: host.IP,
		Form: string(form), Org: host.Org, ASN: host.ASN,
		Hostnames: host.Hostnames, Ports: host.Ports, Services: host.Services}
	if len(host.Ports) == 0 {
		sum.Note = fmt.Sprintf("censys (%s): host %s returned no services — recon hints only, never probed", form, ip)
	} else {
		sum.Note = fmt.Sprintf("censys (%s): %s (%s, %s) exposes %d port(s), %d hostname(s) — recon hints only, never probed",
			form, ip, host.Org, host.ASN, len(host.Ports), len(host.Hostnames))
	}
	if err := writeReconSummary(outDir, "censys.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "censys", Found: true, Ran: true,
			Note: "censys: cannot write censys.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "censys", Found: true, Ran: true, Note: sum.Note}
}

// RunCensys resolves the scope target to one IP and runs the
// direct Censys host lookup for it (RunCensysHost), stamping
// the scope target onto censys.json.
func RunCensys(s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return discovery.ToolStatus{Tool: "censys", Found: false, Ran: false,
			Note: "censys: no scope target"}
	}
	if _, _, gateNote := censysCredentialGate(); gateNote != "" {
		return discovery.ToolStatus{Tool: "censys", Found: false, Ran: false,
			Note: gateNote}
	}
	ip, err := resolveScopeIP(s.Target)
	if err != nil {
		return discovery.ToolStatus{Tool: "censys", Found: false, Ran: false,
			Note: "censys: " + err.Error()}
	}
	st := RunCensysHost(DefaultCensysClient(), ip, outDir, strat)
	if st.Ran {
		if data, rerr := readCensysSummary(outDir); rerr == nil {
			data.Target = s.Target
			_ = writeReconSummary(outDir, "censys.json", data)
		}
	}
	return st
}

func readCensysSummary(outDir string) (CensysSummary, error) {
	data, err := os.ReadFile(filepath.Join(outDir, "censys.json"))
	if err != nil {
		return CensysSummary{}, err
	}
	var sum CensysSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		return CensysSummary{}, err
	}
	return sum, nil
}
