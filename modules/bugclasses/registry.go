// Package bugclasses is the registry for the 64-class bug hunters
// (plan/38). One Hunter per class, each in its own subdirectory
// implementing spec.Hunter. All 46 new hunters (BC01–BC46) are
// registered here in BC order; the 17 already-covered classes keep
// their H01–H60 hunters and are NOT duplicated here.
//
// Wiring (coordinator, plan/38 §4):
//   - hunt: case "bugclasses" runs RunAll; case "<slug>" runs one.
//   - validate: bc_* candidates dispatch to Reconfirm below.
//   - truth: BC01..BC46 counted alongside H01..H60 (total 106).
//   - serve: per-hunter counts include bc_* modules.
//   - auto: "bugclasses" is in targets.DefaultModules / KnownModules.
package bugclasses

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	accounttakeover "shikari/modules/bugclasses/account-takeover"
	apikeyleaks "shikari/modules/bugclasses/api-key-leaks"
	bruteforce "shikari/modules/bugclasses/brute-force-rate-limit"
	pathtraversal "shikari/modules/bugclasses/client-side-path-traversal"
	cmdinj "shikari/modules/bugclasses/command-injection"
	cors "shikari/modules/bugclasses/cors-misconfiguration"
	csrf "shikari/modules/bugclasses/csrf"
	cssinj "shikari/modules/bugclasses/css-injection"
	csvinj "shikari/modules/bugclasses/csv-injection"
	cveexploits "shikari/modules/bugclasses/cve-exploits"
	dos "shikari/modules/bugclasses/denial-of-service"
	dependencyconfusion "shikari/modules/bugclasses/dependency-confusion"
	traversal "shikari/modules/bugclasses/directory-traversal"
	dnsrebinding "shikari/modules/bugclasses/dns-rebinding"
	domclobbering "shikari/modules/bugclasses/dom-clobbering"
	encodingx "shikari/modules/bugclasses/encoding-transformations"
	externalvarmod "shikari/modules/bugclasses/external-variable-modification"
	fileincl "shikari/modules/bugclasses/file-inclusion"
	gwt "shikari/modules/bugclasses/google-web-toolkit"
	headless "shikari/modules/bugclasses/headless-browser"
	hiddenparams "shikari/modules/bugclasses/hidden-parameters"
	hpp "shikari/modules/bugclasses/http-parameter-pollution"
	insecuredeser "shikari/modules/bugclasses/insecure-deserialization"
	insecmgmt "shikari/modules/bugclasses/insecure-management-interface"
	insecrandom "shikari/modules/bugclasses/insecure-randomness"
	insecsrcmgmt "shikari/modules/bugclasses/insecure-source-code-management"
	javarmi "shikari/modules/bugclasses/java-rmi"
	latex "shikari/modules/bugclasses/latex-injection"
	ldap "shikari/modules/bugclasses/ldap-injection"
	massassignment "shikari/modules/bugclasses/mass-assignment"
	nosql "shikari/modules/bugclasses/nosql-injection"
	ormleak "shikari/modules/bugclasses/orm-leak"
	protopollution "shikari/modules/bugclasses/prototype-pollution"
	regex "shikari/modules/bugclasses/regular-expression"
	reverseproxy "shikari/modules/bugclasses/reverse-proxy-misconfigurations"
	samlinjection "shikari/modules/bugclasses/saml-injection"
	ssi "shikari/modules/bugclasses/server-side-include-injection"
	"shikari/modules/bugclasses/spec"
	tabnabbing "shikari/modules/bugclasses/tabnabbing"
	typejuggling "shikari/modules/bugclasses/type-juggling"
	uploadfiles "shikari/modules/bugclasses/upload-insecure-files"
	vhosts "shikari/modules/bugclasses/virtual-hosts"
	xpathinj "shikari/modules/bugclasses/xpath-injection"
	xsleak "shikari/modules/bugclasses/xs-leak"
	xslt "shikari/modules/bugclasses/xslt-injection"
	xxe "shikari/modules/bugclasses/xxe-injection"
	zipslip "shikari/modules/bugclasses/zip-slip"
)

// All is every registered bug-class hunter, BC01..BC46 order.
var All []spec.Hunter = []spec.Hunter{
	apikeyleaks.Hunter{},         // BC01 API Key Leaks
	accounttakeover.Hunter{},     // BC02 Account Takeover
	bruteforce.Hunter{},          // BC03 Brute Force Rate Limit
	cors.Hunter{},                // BC04 CORS Misconfiguration
	cssinj.Hunter{},              // BC05 CSS Injection
	csvinj.Hunter{},              // BC06 CSV Injection
	cveexploits.Hunter{},         // BC07 CVE Exploits
	pathtraversal.Hunter{},       // BC08 Client Side Path Traversal
	cmdinj.Hunter{},              // BC09 Command Injection (identify only)
	csrf.Hunter{},                // BC10 Cross-Site Request Forgery
	dnsrebinding.Hunter{},        // BC11 DNS Rebinding
	domclobbering.Hunter{},       // BC12 DOM Clobbering
	dos.Hunter{},                 // BC13 Denial of Service (identify only)
	dependencyconfusion.Hunter{}, // BC14 Dependency Confusion (identify only)
	traversal.Hunter{},           // BC15 Directory Traversal
	encodingx.Hunter{},           // BC16 Encoding Transformations
	externalvarmod.Hunter{},      // BC17 External Variable Modification
	fileincl.Hunter{},            // BC18 File Inclusion
	gwt.Hunter{},                 // BC19 Google Web Toolkit (identify only)
	hpp.Hunter{},                 // BC20 HTTP Parameter Pollution
	headless.Hunter{},            // BC21 Headless Browser
	hiddenparams.Hunter{},        // BC22 Hidden Parameters
	insecuredeser.Hunter{},       // BC23 Insecure Deserialization (identify only)
	insecmgmt.Hunter{},           // BC24 Insecure Management Interface
	insecrandom.Hunter{},         // BC25 Insecure Randomness
	insecsrcmgmt.Hunter{},        // BC26 Insecure Source Code Management
	javarmi.Hunter{},             // BC27 Java RMI (identify only)
	ldap.Hunter{},                // BC28 LDAP Injection
	latex.Hunter{},               // BC29 LaTeX Injection
	massassignment.Hunter{},      // BC30 Mass Assignment
	nosql.Hunter{},               // BC31 NoSQL Injection
	ormleak.Hunter{},             // BC32 ORM Leak
	protopollution.Hunter{},      // BC33 Prototype Pollution
	regex.Hunter{},               // BC34 Regular Expression (identify only)
	reverseproxy.Hunter{},        // BC35 Reverse Proxy Misconfigurations
	samlinjection.Hunter{},       // BC36 SAML Injection (identify only)
	ssi.Hunter{},                 // BC37 Server Side Include Injection
	tabnabbing.Hunter{},          // BC38 Tabnabbing
	typejuggling.Hunter{},        // BC39 Type Juggling
	uploadfiles.Hunter{},         // BC40 Upload Insecure Files (identify only)
	vhosts.Hunter{},              // BC41 Virtual Hosts
	xpathinj.Hunter{},            // BC42 XPATH Injection
	xsleak.Hunter{},              // BC43 XS-Leak (identify only)
	xslt.Hunter{},                // BC44 XSLT Injection
	xxe.Hunter{},                 // BC45 XXE Injection
	zipslip.Hunter{},             // BC46 Zip Slip (identify only)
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
		got, sk := h.Run(c, inv, scope)
		out = append(out, got...)
		skips = append(skips, sk...)
	}
	return out, skips
}

// Reconfirm dispatches a bc_* candidate to its hunter's Reconfirm.
// Unknown modules return (false, reason) — never a silent pass.
func Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	slug := strings.TrimPrefix(cd.Module, "bc_")
	h := BySlug(slug)
	if h == nil {
		return false, "unknown bugclass module " + cd.Module
	}
	return h.Reconfirm(c, cd)
}
