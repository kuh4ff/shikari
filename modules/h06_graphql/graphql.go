// Package h06_graphql implements H06 GraphQL Hunter (phase374 deep
// fix). Approve-gated (--approve graphql, comma lists honoured by
// caller via approveHas). Transport ladder: POST {__typename}
// liveness, then introspection in the answering transport (POST,
// GET fallback), JSON-parsed verdict (never substring: an error
// body mentioning __schema is NOT introspection). Severity: Info
// for introspection-enabled; Medium only when the returned schema
// names a sensitive mutation/field, named in proof. Field-level
// BOLA/BFLA/batching stay manual step-2 (own accounts) - not
// claimed here.
package h06_graphql

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

const introspectionQuery = "{__schema{queryType{name fields{name args{name}}} mutationType{name fields{name}} types{name kind fields{name}}}}"

// batch11: generic "token"/"password"/"updateuser" matched
// benign tokenRefresh/updatePassword and inflated Info to
// Medium. Sensitive = admin/role/delete/impersonate/money arms.
var sensitiveNames = []string{"admin", "delete", "removeuser", "setrole", "grant", "impersonate", "billing", "refund", "makepayment", "processpayment"}

func isSensitiveMutation(name string) bool {
	lm := strings.ToLower(name)
	for _, s := range sensitiveNames {
		if strings.Contains(lm, s) {
			return true
		}
	}
	return false
}

// parseIntrospection extracts query-type name, mutation field names
// and type names from a GraphQL JSON response. ok=false for
// errors-only / non-JSON / suggestion bodies.
func parseIntrospection(body string) (queryType string, mutations, types []string, ok bool) {
	qt, muts, tys, _, ok2 := parseIntrospectionFull(body)
	return qt, muts, tys, ok2
}

// parseIntrospectionFull also returns id-arg query fields (the
// BOLA/node() step-2 surface, identified - never probed here).
func parseIntrospectionFull(body string) (queryType string, mutations, types, idFields []string, ok bool) {
	var doc struct {
		Data *struct {
			Schema *struct {
				QueryType *struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string `json:"name"`
						} `json:"args"`
					} `json:"fields"`
				} `json:"queryType"`
				MutationType *struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"mutationType"`
				Types []struct {
					Name string `json:"name"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil || doc.Data == nil || doc.Data.Schema == nil {
		return "", nil, nil, nil, false
	}
	s := doc.Data.Schema
	if s.QueryType != nil {
		queryType = s.QueryType.Name
		for _, f := range s.QueryType.Fields {
			for _, a := range f.Args {
				la := strings.ToLower(a.Name)
				if la == "id" || strings.HasSuffix(la, "id") || f.Name == "node" {
					idFields = append(idFields, f.Name+"("+a.Name+")")
					break
				}
			}
		}
	}
	if s.MutationType != nil {
		for _, f := range s.MutationType.Fields {
			mutations = append(mutations, f.Name)
		}
	}
	for _, ty := range s.Types {
		if ty.Name != "" && !strings.HasPrefix(ty.Name, "__") {
			types = append(types, ty.Name)
		}
	}
	sort.Strings(mutations)
	sort.Strings(types)
	sort.Strings(idFields)
	return queryType, mutations, types, idFields, queryType != "" || len(types) > 0
}

// suggestionLeak extracts "Did you mean" field suggestions from an
// errors body (introspection disabled but schema hints leak).
func suggestionLeak(body string) []string {
	var doc struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal([]byte(body), &doc) != nil {
		return nil
	}
	var out []string
	for _, e := range doc.Errors {
		if strings.Contains(e.Message, "Did you mean") {
			out = append(out, e.Message)
		}
	}
	return out
}

func typenameOK(body string) bool {
	var doc struct {
		Data *struct {
			Typename string `json:"__typename"`
		} `json:"data"`
	}
	return json.Unmarshal([]byte(body), &doc) == nil && doc.Data != nil && doc.Data.Typename != ""
}

// Introspect probes GraphQL endpoints (deduped, capped) for enabled
// introspection. Requires approval.
func Introspect(c *core.Client, inv discovery.Inventory, approved bool) []core.Candidate {
	return IntrospectWithCells(c, inv, approved, nil)
}

// IntrospectWithCells NEXT141: per deduped graphql endpoint ek
// api-surface cell maujooda natije se, extra request 0.
// Proven-clean sirf liveness __typename 200 + introspection
// answered par schema nahi; liveness fail degraded (auth-
// required/not-graphql ghulaya nahi); bina approve har
// endpoint not-tested wajah needs --approve graphql, ran 0.
func IntrospectWithCells(c *core.Client, inv discovery.Inventory, approved bool, onCell func(core.CellRecord)) []core.Candidate {
	emit := func(ep discovery.Endpoint, verdict string, probes int, controlOK bool, signal, reason string) {
		if onCell == nil {
			return
		}
		endpoint := ep.URL
		if i := strings.Index(endpoint, "?"); i >= 0 {
			endpoint = endpoint[:i]
		}
		rec := core.CellRecord{Endpoint: endpoint, Class: "api-surface",
			Method: "graphql-introspection", Runner: "h06-graphql",
			Verdict: verdict, Probes: probes, ControlOK: controlOK,
			Signal: signal, Reason: reason}
		if controlOK {
			rec.ControlStatus = 200
		}
		if ok, _ := core.ValidCellRecord(rec); ok {
			onCell(rec)
		}
	}
	if !approved || c == nil {
		seen := map[string]bool{}
		for _, ep := range inv.Endpoints {
			if ep.Protocol != "graphql" || seen[ep.URL] {
				continue
			}
			seen[ep.URL] = true
			emit(ep, core.CellNotTested, 0, false, "", "needs --approve graphql")
		}
		return nil
	}
	var out []core.Candidate
	seen := map[string]bool{}
	n := 0
	probed := 0
	for _, ep := range inv.Endpoints {
		if ep.Protocol != "graphql" || seen[ep.URL] {
			continue
		}
		seen[ep.URL] = true
		if probed >= 8 {
			emit(ep, core.CellNotTested, 0, false, "", "budget-cap: graphql endpoint cap 8 reached this run")
			continue
		}
		probed++
		// 1. Liveness: POST {__typename} (benign).
		liveBody := ""
		transport := ""
		if res, err := c.PostJSON(ep.URL, []byte(`{"query":"{__typename}"}`), true); err == nil && res != nil && res.Status == 200 && typenameOK(res.Body) {
			transport = "POST"
			liveBody = res.Body
		} else {
			sep := "?"
			if strings.Contains(ep.URL, "?") {
				sep = "&"
			}
			if res, err := c.Get(ep.URL + sep + "query=" + url.QueryEscape("{__typename}")); err == nil && res != nil && res.Status == 200 && typenameOK(res.Body) {
				transport = "GET"
				liveBody = res.Body
			}
		}
		_ = liveBody
		if transport == "" {
			emit(ep, core.CellDegraded, 1, false, "",
				"liveness __typename failed (auth-required/not-graphql alag nahi ho sakta); introspection clean daava nahi")
			continue // not GraphQL / auth-required: no candidate, no claim
		}
		// 2. Introspection in the answering transport.
		var body string
		var status int
		if transport == "POST" {
			payload, _ := json.Marshal(map[string]string{"query": introspectionQuery})
			if res, err := c.PostJSON(ep.URL, payload, true); err == nil && res != nil {
				body, status = res.Body, res.Status
			}
		} else {
			sep := "?"
			if strings.Contains(ep.URL, "?") {
				sep = "&"
			}
			if res, err := c.Get(ep.URL + sep + "query=" + url.QueryEscape(introspectionQuery)); err == nil && res != nil {
				body, status = res.Body, res.Status
			}
		}
		if status != 200 || body == "" {
			emit(ep, core.CellDegraded, 1, true, "",
				fmt.Sprintf("introspection query answered HTTP %d / empty body; schema haal tay nahi", status))
			continue
		}
		// batch11: truncating at 2MB broke JSON parse and lost
		// the candidate silently; names-only extraction caps
		// output. Hard cap 16MB against pathological bodies.
		if len(body) > 16<<20 {
			emit(ep, core.CellDegraded, 1, true, "",
				"introspection body >16MiB cap; schema parse nahi hua")
			continue
		}
		queryType, mutations, types, idFields, ok := parseIntrospectionFull(body)
		if !ok {
			// Remaining-B: suggestions leak is its own Info note.
			if sugg := suggestionLeak(body); len(sugg) > 0 {
				emit(ep, core.CellCandidate, 1, true,
					"introspection disabled but field suggestions leak (suggestion-leak); candidate confirmed nahi, validate decide karega", "")
				n++
				out = append(out, core.Candidate{
					ID: fmt.Sprintf("EV-H06-%03d", n), Module: "h06_graphql",
					Title: "GraphQL introspection disabled but field suggestions leak (note)",
					URL:   ep.URL, Severity: "Info", Confidence: "Medium",
					OWASP: "OWASP:2025 A05", CWE: "CWE-200",
					Proof: "Introspection query returned errors with suggestions: " + strings.Join(sugg, " | ") + ". Schema hints only; no field was queried.",
				})
			}
			if len(suggestionLeak(body)) == 0 {
				emit(ep, core.CellProvenClean, 1, true,
					"liveness __typename 200 control answered; introspection query answered par schema nahi mila (disabled sach me dekha)", "")
			}
			continue
		}
		// Remaining-B alias-batching surface check (approve-gated
		// by caller, benign __typename aliases x5, own traffic
		// only): honoured aliases are normal GraphQL, recorded as
		// a rate-limit surface note in proof, never a finding.
		aliasNote := "alias batching not tested"
		if transport == "POST" {
			aliasPayload, _ := json.Marshal(map[string]string{"query": "{a:__typename b:__typename c:__typename d:__typename e:__typename}"})
			if res, err := c.PostJSON(ep.URL, aliasPayload, true); err == nil && res != nil && res.Status == 200 {
				var adoc struct {
					Data map[string]any `json:"data"`
				}
				if json.Unmarshal([]byte(res.Body), &adoc) == nil && len(adoc.Data) >= 5 {
					aliasNote = "alias batching honoured (5 benign __typename aliases answered) - rate-limit surface for own-account OTP/login fields, manual step 2"
				} else {
					aliasNote = "alias batching not honoured for benign aliases"
				}
			}
		}
		emit(ep, core.CellCandidate, 1, true,
			"introspection enabled: schema JSON parsed (queryType/types/mutations gin-ti proof me); candidate confirmed nahi, validate decide karega", "")
		n++
		sev, conf := "Info", "High"
		var sensitive []string
		for _, m := range mutations {
			if isSensitiveMutation(m) {
				sensitive = append(sensitive, m)
			}
		}
		if len(sensitive) > 0 {
			sev = "Medium"
		}
		capList := func(in []string, max int) string {
			if len(in) > max {
				return strings.Join(in[:max], ",") + fmt.Sprintf(" (+%d more)", len(in)-max)
			}
			return strings.Join(in, ",")
		}
		out = append(out, core.Candidate{
			ID:         fmt.Sprintf("EV-H06-%03d", n),
			Module:     "h06_graphql",
			Title:      "GraphQL introspection enabled (candidate)",
			URL:        ep.URL,
			Severity:   sev,
			Confidence: conf,
			OWASP:      "OWASP:2025 A05",
			CWE:        "CWE-200",
			Proof: fmt.Sprintf("%s {__typename} live; %s introspection JSON parsed: queryType=%s types=%d [%s] mutations=%d [%s] sensitiveMutations=[%s] idArgFields=[%s]; %s. Introspection alone is Info; Medium only via named sensitive mutations. Field-level auth (node/id BOLA on idArgFields, admin mutation as low-priv own account) NOT tested by this probe - manual step 2, own objects only.",
				transport, transport, queryType, len(types), capList(types, 20), len(mutations), capList(mutations, 20), capList(sensitive, 10), capList(idFields, 20), aliasNote),
		})
	}
	return out
}
