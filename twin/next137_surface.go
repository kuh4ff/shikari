package twin

// NEXT137 Next.js + IIS twin surface (signal-absent batch wave).
// Twin root par na Next.js fingerprint tha na IIS, isliye
// tech:nextjs / tech:iis kabhi mint nahi hue aur nextr4y /
// shortscan starved rahe -- sahi routing, missing lab surface
// (NEXT126 CMS precedent). Har tech apne loopback listener par
// (port hi honest lab vhost hai; naam wala vhost loopback par
// resolve nahi hota). Main twin root clean negative control:
// wahan na __NEXT_DATA__ hai na .aspx.
//
// Per-flow surface, ek generator meta nahi:
//   nextr4y f1 (manifest route extraction): root __NEXT_DATA__
//     buildId + _buildManifest.js routes (/ , /dashboard,
//     /api/hello) + chunks; galat buildId par data 404 negative.
//   nextr4y f2 (buildId/version fingerprint): X-Powered-By
//     Next.js + chunk naam me version-shaped hash.
//   shortscan f1/f2/f3 (IIS 8.3 tilde): seeded labfile.aspx ka
//     short-name differential -- existing prefix tilde probe
//     404, unknown prefix 400 (IIS shape), web.config 403,
//     missing .aspx 404. Dono taraf counted proof.
//   whatweb fingerprint: Server Microsoft-IIS/10.0 +
//     X-AspNet-Version IIS listener par hi, main root par nahi.
//
// Seeded fingerprint twin, asal Next.js/IIS nahi: routing,
// parser aur tilde differential asal me test hote hain; asal
// framework exploit proof daava nahi (NextIISImpossible).

import (
	"fmt"
	"net/http"
	"strings"
)

// NextIISImpossible names what the lab cannot honestly serve.
var NextIISImpossible = []string{
	"real Next.js Node runtime + RSC execution: fingerprint/manifest twin only, framework CVE proof needs a real Next.js lab (separate work, separate label)",
	"real IIS/Windows 8.3 short-name filesystem: tilde status differential is seeded HTTP shape, NTFS short names do not exist on this Linux lab",
	"secretz auto flow: Travis CI org fetcher, user key + manual channel only (catalog safe_note) -- js.bundle signal se auto chalana galat hoga, named band",
	"jsleak auto flow: catalog provenance BLOCKED (same-name projects unverified) -- binary present hote hue bhi auto-run named band jab tak repo contract verify na ho",
}

// NextSeedBuildID is the seeded Next.js build identifier; root,
// manifest and data routes all agree on it (one build, like a
// real deploy). A wrong buildId 404s -- the negative control.
const NextSeedBuildID = "labBuild137xYz"

// NextIISPorts picks listener ports; 0 = ephemeral (tests).
type NextIISPorts struct{ NextJS, IIS int }

// DefaultNextIISPorts is the `twin serve` Next/IIS layout.
func DefaultNextIISPorts() NextIISPorts {
	return NextIISPorts{NextJS: 18083, IIS: 18084}
}

// NextIISSurface carries the bound loopback addresses.
type NextIISSurface struct{ NextJS, IIS string }

// StartNextIISSurface binds the Next.js + IIS listeners on
// loopback. Any bind failure closes what was bound and returns
// the error named -- a half surface must never look whole.
func (s *Server) StartNextIISSurface(ports NextIISPorts) (NextIISSurface, func(), error) {
	nextAddr, stopNext, err := listenLoopback(ports.NextJS, nextJSHandler())
	if err != nil {
		return NextIISSurface{}, nil, fmt.Errorf("nextjs listen: %w", err)
	}
	iisAddr, stopIIS, err := listenLoopback(ports.IIS, iisHandler())
	if err != nil {
		stopNext()
		return NextIISSurface{}, nil, fmt.Errorf("iis listen: %w", err)
	}
	return NextIISSurface{NextJS: nextAddr, IIS: iisAddr},
		func() { stopNext(); stopIIS() }, nil
}

func nextJSHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("X-Powered-By", "Next.js")
			cmsHTML(w, 200, `<!DOCTYPE html><html><head><title>lab-next</title>`+
				`<link rel="preload" href="/_next/static/chunks/main-137lab.js" as="script"/>`+
				`<script defer src="/_next/static/chunks/webpack-137lab.js"></script>`+
				`<script defer src="/_next/static/chunks/main-137lab.js"></script>`+
				`<script defer src="/_next/static/`+NextSeedBuildID+`/_buildManifest.js"></script>`+
				`</head><body><div id="__next"><h1>lab-next seeded</h1></div>`+
				`<script id="__NEXT_DATA__" type="application/json">`+
				`{"props":{"pageProps":{}},"page":"/","query":{},`+
				`"buildId":"`+NextSeedBuildID+`","nextExport":true,`+
				`"autoExport":true,"isFallback":false,"scriptLoader":[]}</script>`+
				`</body></html>`)
		case r.URL.Path == "/_next/static/"+NextSeedBuildID+"/_buildManifest.js":
			cmsText(w, 200, "application/javascript",
				`self.__BUILD_MANIFEST={"/":["static/chunks/main-137lab.js"],`+
					`"/dashboard":["static/chunks/pages/dashboard-137lab.js"],`+
					`"/api/hello":[],`+
					`"sortedPages":["/","/api/hello","/dashboard"]};`+
					`self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB()`)
		case strings.HasPrefix(r.URL.Path, "/_next/static/chunks/"):
			cmsText(w, 200, "application/javascript",
				`/* lab-next chunk 137 */ (function(){var u="/api/hello";`+
					`var d="/dashboard";})();`)
		case r.URL.Path == "/_next/data/"+NextSeedBuildID+"/index.json":
			cmsText(w, 200, "application/json",
				`{"pageProps":{"lab":"next137"},"__N_SSG":true}`)
		case r.URL.Path == "/api/hello":
			w.Header().Set("X-Powered-By", "Next.js")
			cmsText(w, 200, "application/json", `{"name":"lab-next"}`)
		case r.URL.Path == "/dashboard":
			w.Header().Set("X-Powered-By", "Next.js")
			cmsHTML(w, 200, `<!DOCTYPE html><html><body><div id="__next">`+
				`lab-next dashboard</div>`+
				`<script id="__NEXT_DATA__" type="application/json">`+
				`{"props":{"pageProps":{}},"page":"/dashboard","query":{},`+
				`"buildId":"`+NextSeedBuildID+`"}</script></body></html>`)
		default:
			// Wrong buildId data + unknown routes: Next-shaped 404.
			cmsHTML(w, 404, `<!DOCTYPE html><html><body><h1>404</h1>`+
				`<p>This page could not be found.</p></body></html>`)
		}
	})
	return mux
}

// iisSeedShortNames are the seeded 8.3 short names the tilde
// differential answers for (labfile.aspx -> LABFIL~1.ASPX).
var iisSeedShortPrefixes = []string{"labfil", "defaul"}

func iisHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("X-AspNet-Version", "4.0.30319")
		w.Header().Set("X-Powered-By", "ASP.NET")
		path := strings.ToLower(r.URL.Path)
		switch {
		case strings.Contains(path, "~1"):
			// IIS tilde shape: existing short-name prefix ->
			// 404, unknown prefix -> 400. Yahi differential
			// shortscan padhta hai; dono taraf seeded sach.
			prefix := strings.TrimPrefix(path, "/")
			if i := strings.IndexAny(prefix, "*~"); i >= 0 {
				prefix = prefix[:i]
			}
			for _, seed := range iisSeedShortPrefixes {
				if strings.HasPrefix(seed, prefix) && prefix != "" {
					cmsHTML(w, 404, iisErrorPage(404))
					return
				}
			}
			cmsHTML(w, 400, iisErrorPage(400))
		case path == "/" || path == "/default.aspx":
			cmsHTML(w, 200, `<!DOCTYPE html><html><head><title>lab-iis</title></head>`+
				`<body><form method="post" action="./default.aspx" id="form1">`+
				`<div class="aspNetHidden"><input type="hidden" name="__VIEWSTATE" value="lab137"/></div>`+
				`<h1>lab-iis seeded</h1><a href="/labfile.aspx">labfile</a>`+
				`</form></body></html>`)
		case path == "/labfile.aspx":
			cmsHTML(w, 200, `<!DOCTYPE html><html><body>lab-iis labfile seeded</body></html>`)
		case path == "/web.config":
			cmsHTML(w, 403, iisErrorPage(403))
		case r.Method == http.MethodOptions:
			w.Header().Set("Public", "OPTIONS, TRACE, GET, HEAD, POST")
			w.Header().Set("Allow", "OPTIONS, TRACE, GET, HEAD, POST")
			cmsText(w, 200, "text/plain", "")
		default:
			cmsHTML(w, 404, iisErrorPage(404))
		}
	})
}

func iisErrorPage(code int) string {
	return fmt.Sprintf(`<!DOCTYPE html><html><head><title>%d</title></head>`+
		`<body><h2>HTTP Error %d</h2><p>lab-iis seeded error page.</p></body></html>`,
		code, code)
}
