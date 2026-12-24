// Package clientprice implements PSW03: business-logic - excessive
// trust in client-side controls (PortSwigger: Business logic
// vulnerabilities / Excessive trust in client-side controls).
//
// Mode is identify: it inventories POST forms and JSON API fields
// whose names are price-like. Proving acceptance needs a
// state-changing POST on a live order flow, which this hunter
// never sends (any price-differential proof is own-account,
// reversible, approve-gated, stop before order/payment - manual).
// Candidates are Info notes; they can never become findings.
//
// Remaining-B: token-match name vocabulary over camel/snake/kebab
// normalisation (payableAmount, mrp, shippingFee now match;
// quantity still does not), flow-context classification
// (checkout/cart/order/payment vs donate/transfer/admin/search -
// intended-amount flows are labelled intended, not candidates),
// title says "field present" never "accepts", dedup by
// field+flow, cap with denominator.
package clientprice

import (
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW03.
type Hunter struct{}

// Meta returns the PSW03 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW03", Slug: "business-logic-client-price", Name: "Business Logic (Client-Side Price)",
		CWE: "CWE-472", Ceiling: "Medium", Mode: "identify",
		Summary: "POST forms / JSON fields with client-controlled price-like names in commerce flows; identification only - no order is ever placed.",
	}
}

// priceTokens are name tokens whose client-side value sets money.
var priceTokens = map[string]bool{
	"price": true, "total": true, "amount": true, "discount": true,
	"subtotal": true, "balance": true, "fee": true,
	"cost": true, "payable": true, "mrp": true,
	"grand": true, "unit": true,
	"cents": true, "fare": true, "charge": true,
}

// nameTokens splits camelCase/snake_case/kebab-case into tokens.
func nameTokens(name string) []string {
	var toks []string
	var cur strings.Builder
	runes := []rune(strings.TrimSpace(name))
	for i, r := range runes {
		if r == '_' || r == '-' || r == '.' || r == ' ' {
			if cur.Len() > 0 {
				toks = append(toks, strings.ToLower(cur.String()))
				cur.Reset()
			}
			continue
		}
		if r >= 'A' && r <= 'Z' && i > 0 && cur.Len() > 0 {
			prev := runes[i-1]
			if prev >= 'a' && prev <= 'z' {
				toks = append(toks, strings.ToLower(cur.String()))
				cur.Reset()
			}
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		toks = append(toks, strings.ToLower(cur.String()))
	}
	return toks
}

func isPriceField(name string) bool {
	toks := nameTokens(name)
	// Batch16 exclusions: count/identity compounds are not money
	// (totalCount, totalPages, taxId via dropped tax token,
	// costCenter, amountOfItems).
	joinedAll := strings.Join(toks, "")
	for _, bad := range []string{"totalcount", "totalpages", "totalitems", "totalrecords", "costcenter", "costcentre", "amountof"} {
		if strings.HasPrefix(joinedAll, bad) {
			return false
		}
	}
	// "unit" alone is not money (unitCount); unit+price/cost is.
	for _, t := range toks {
		if t == "unit" || t == "grand" || t == "cents" {
			continue
		}
		if priceTokens[t] {
			return true
		}
	}
	joined := strings.Join(toks, "")
	return joined == "unitprice" || joined == "grandtotal" || strings.HasSuffix(joined, "pricecents")
}

// flowClass classifies the endpoint context. Batch16: slash-segment
// exact match only - the old substring join fired commerce on
// /payroll, /cartoon, /reorder and /buyer-guide.
func flowClass(path string) string {
	if spec.HasPathSegment(path, "donate", "donation", "transfer", "admin", "search", "filter", "report") {
		return "intended-amount"
	}
	if spec.HasPathSegment(path, "checkout", "cart", "order", "orders", "payment", "pay", "billing", "invoice", "purchase", "buy") {
		return "commerce"
	}
	return "unknown-flow"
}

// actionPath extracts the path of a form action (query stripped so a
// token in the action URL never reaches proof or flow matching).
func actionPath(action string) string {
	if u, err := url.Parse(action); err == nil && u.Path != "" {
		return u.Path
	}
	return spec.StripQueryFrag(action)
}

// Run scans inventory forms, JSON fields and query params. No
// request is sent. Batch16: query-param price fields (the classic
// GET checkout?price= shape was invisible), JSON fields only on
// state-changing/unknown methods, dedup by field+flow+host (the
// same field on 20 pages ate the whole cap), out-of-scope rows
// counted, scanned-surface denominator named (starved != clean),
// form-action query stripped from proof.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n, total, intended, oos, scanned := 0, 0, 0, 0, 0
	seen := map[string]bool{}
	intendedSeen := map[string]bool{}
	add := func(field, rawURL, path, proof string) {
		flow := flowClass(path)
		host := ""
		if u, err := url.Parse(rawURL); err == nil {
			host = strings.ToLower(u.Hostname())
		}
		key := strings.ToLower(field) + "|" + flow + "|" + host
		if flow == "intended-amount" {
			if !intendedSeen[key] {
				intendedSeen[key] = true
				intended++
			}
			return
		}
		if seen[key] {
			return
		}
		seen[key] = true
		total++
		if len(out) >= 10 {
			return
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("PSW03", n), "psw_business-logic-client-price",
			"Client-controlled price-like field present: "+field+" ("+flow+")", spec.StripQueryFrag(rawURL), "Info", "Low",
			"A04:2021-Insecure Design", "CWE-472",
			proof+"; flow="+flow+"; field present only - server acceptance NOT proven; identification only, no request sent, no order placed"))
	}
	for _, ep := range inv.Endpoints {
		if scope != nil && ep.URL != "" && !spec.InScopeURL(scope, ep.URL) {
			oos++
			continue
		}
		for _, f := range ep.Forms {
			if !strings.EqualFold(f.Method, "POST") {
				continue
			}
			scanned++
			for _, in := range f.Inputs {
				if isPriceField(in) {
					add(in, ep.URL, ep.Path+" "+actionPath(f.Action),
						"form action="+actionPath(f.Action)+" method="+f.Method+" inputs=["+strings.Join(f.Inputs, ",")+"]")
				}
			}
		}
		m := strings.ToUpper(strings.TrimSpace(ep.Method))
		if len(ep.JSONFields) > 0 && (m == "" || m == "POST" || m == "PUT" || m == "PATCH") {
			scanned++
			for _, jf := range ep.JSONFields {
				if isPriceField(jf) {
					add(jf, ep.URL, ep.Path, "JSON field "+jf+" on "+ep.Path+" ("+m+")")
				}
			}
		}
		for _, prm := range ep.Params {
			if isPriceField(prm) {
				add(prm, ep.URL, ep.Path, "query param "+prm+" on "+ep.Path)
			}
		}
	}
	if intended > 0 {
		skips = append(skips, fmt.Sprintf("business-logic-client-price: %d price-like field(s) in intended-amount flows (donate/transfer/admin/search) labelled intended, not candidates", intended))
	}
	if oos > 0 {
		skips = append(skips, fmt.Sprintf("business-logic-client-price: %d out-of-scope endpoint(s) not scanned", oos))
	}
	if total > n {
		skips = append(skips, spec.CapNote("psw03", total, n))
	}
	if len(out) == 0 {
		if scanned == 0 && len(inv.Endpoints) > 0 {
			skips = append(skips, "business-logic-client-price: no POST form or state-changing JSON surface in inventory (no-surface, starved - not clean)")
		} else {
			skips = append(skips, fmt.Sprintf("business-logic-client-price: no price-like field in %d scanned form/JSON surface(s) or query params", scanned))
		}
	}
	return out, skips
}

// Reconfirm for an identify hunter never re-probes.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only - no re-probe"
}
