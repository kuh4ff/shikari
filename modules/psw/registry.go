// Package psw is the registry for the PortSwigger-mapped hunters
// (plan/58). One Hunter per PortSwigger sub-type that SHIKARI did
// not already cover, each in its own subdirectory implementing
// spec.Hunter (the same contract as modules/bugclasses/spec).
// IDs are PSW01..PSW15; candidates carry module "psw_<slug>".
// Wiring (coordinator, plan/58 §5): hunt case "psw" runs RunAll,
// case "<slug>" runs one; validate dispatches psw_* candidates to
// Reconfirm; truth becomes 106 + 15 = 121.
package psw

import (
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
	referer "shikari/modules/psw/access-control-referer"
	apidocs "shikari/modules/psw/api-testing-docs"
	userenum "shikari/modules/psw/auth-username-enumeration"
	clientprice "shikari/modules/psw/business-logic-client-price"
	samesite "shikari/modules/psw/csrf-samesite-cookie"
	domredirect "shikari/modules/psw/dom-open-redirect"
	postmessage "shikari/modules/psw/dom-postmessage"
	graphqlcsrf "shikari/modules/psw/graphql-csrf"
	infodisclosure "shikari/modules/psw/information-disclosure"
	jwtheader "shikari/modules/psw/jwt-header-injection"
	oauthredirect "shikari/modules/psw/oauth-redirect-uri"
	traversalenc "shikari/modules/psw/path-traversal-encoding"
	blind "shikari/modules/psw/sql-injection-blind"
	sstivariants "shikari/modules/psw/ssti-variants"
	cachepoison "shikari/modules/psw/web-cache-poisoning"
)

// All is every registered PortSwigger hunter, PSW01..PSW15 order.
var All []spec.Hunter = []spec.Hunter{
	blind.Hunter{},          // PSW01 SQL Injection (Boolean Blind)
	traversalenc.Hunter{},   // PSW02 Path Traversal (Encoded)
	clientprice.Hunter{},    // PSW03 Business Logic (Client-Side Price)
	infodisclosure.Hunter{}, // PSW04 Information Disclosure
	referer.Hunter{},        // PSW05 Access Control (Referer-Based)
	apidocs.Hunter{},        // PSW06 API Testing (Exposed Documentation)
	samesite.Hunter{},       // PSW07 CSRF (Session Cookie Without SameSite)
	postmessage.Hunter{},    // PSW08 DOM Web Message Without Origin Check
	domredirect.Hunter{},    // PSW09 DOM Open Redirection
	sstivariants.Hunter{},   // PSW10 SSTI (Engine Variants)
	cachepoison.Hunter{},    // PSW11 Web Cache Poisoning (Unkeyed Input)
	jwtheader.Hunter{},      // PSW12 JWT Header Parameter Injection Surface
	graphqlcsrf.Hunter{},    // PSW13 GraphQL CSRF (Queries Over GET)
	userenum.Hunter{},       // PSW14 Authentication (Username Enumeration)
	oauthredirect.Hunter{},  // PSW15 OAuth Redirect URI Manipulation
}

// BySlug returns the hunter for a slug, or nil.
func BySlug(slug string) spec.Hunter {
	for _, h := range All {
		if h.Meta().Slug == slug {
			return h
		}
	}
	return nil
}

// RunAll runs every registered hunter over the inventory.
func RunAll(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	for _, h := range All {
		id := h.Meta().ID
		start := time.Now()
		events.Emit(events.HunterStart(id))
		got, sk := h.Run(c, inv, scope)
		out = append(out, got...)
		skips = append(skips, sk...)
		events.Emit(events.HunterResult(id, len(got), true, time.Since(start).Milliseconds(), strings.Join(sk, "; ")))
	}
	return out, skips
}

// Reconfirm dispatches a psw_* candidate to its hunter's Reconfirm.
// Unknown modules return (false, reason) — never a silent pass.
func Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	slug := strings.TrimPrefix(cd.Module, "psw_")
	h := BySlug(slug)
	if h == nil {
		return false, "unknown psw module " + cd.Module
	}
	return h.Reconfirm(c, cd)
}
