package twin

// NEXT126 CMS twin surface (design Surface 2+3,
// shikari-https-cms-twin-prep-2026-12-28). The twin root had no
// CMS fingerprint, so tech:wordpress / tech:joomla never minted
// and wpscan/wpprobe/joomscan stayed starved -- correct routing,
// missing lab surface. WordPress and Joomla each get their OWN
// loopback listener (a port is the honest lab vhost:
// admin.127.0.0.1 does not resolve to loopback in this
// environment, it resolves to a wildcard address -- pointing a
// scanner there would leave the lab). The main twin root stays
// the clean negative control: CMS paths 404 there, no CMS
// fingerprint on its root page.
//
// Per-flow surface, not one generator meta:
//   wpprobe f1 (stealthy REST): /wp-json/ index with real
//     namespaces/routes incl. a plugin namespace, users/posts.
//   wpscan f1/f5 (passive+exposure): readme.html + generator
//     same seeded version, theme style.css, uploads listing,
//     xmlrpc system.listMethods, exposure negatives 404.
//   wpscan f4 (user enum): /?author=1 redirect + REST users.
//   wpscan f2 (vuln component): seeded old version string --
//     without a WPScan API token the DB match cannot happen;
//     degraded is the honest proof, named in CMSImpossible.
//   wpscan f3 (aggressive, approve:payloads): one plugin really
//     present, the rest 404 -- hit and miss both in journal.
//   joomscan f1 (fingerprint): generator + /administrator/.
//   joomscan version: language manifest OLD, admin manifest
//     NEWER -- conflict behaviour is the advanced proof.
//   joomscan f2 (components): some com_* present, rest 404,
//     /components/ listing closed.
//   joomscan f3 (config exposure): configuration.php.bak seeded
//     exposure present, configuration.php~ 404 (hit+miss).
//   joomscan f4 (authenticated): seeded lab login that really
//     sets a session cookie; own-session accounting stays
//     separate, this is not a real Joomla account.
//
// Seeded fingerprint twin, NOT real WordPress/Joomla: routing,
// parser and enumeration behaviour are really tested; plugin
// CVE exploit proof is not claimed (CMSImpossible).

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// CMSImpossible names what the lab cannot honestly serve.
var CMSImpossible = []string{
	"real WordPress/Joomla PHP execution + database: fingerprint/behaviour twin only, plugin CVE exploit proof needs a real WP+PHP+MariaDB lab (separate work, separate label)",
	"wpscan vulnerable-component DB match without a WPScan API token: token is the user's key, token-less run is degraded by design, never PASS",
	"wpprobe vulnerability DB without a Wordfence API key: update-db needs the user's key, DB-missing is BLOCKED named, never false-clean 0",
	"real Joomla/WordPress admin session on a real install: seeded lab login only, auth accounting separate",
}

// Seeded versions. WP generator and readme agree (one version,
// like a real install); Joomla manifests deliberately disagree.
const (
	WPSeedVersion        = "6.4.2"
	JoomlaSeedVersionOld = "3.9.28"
	JoomlaSeedVersionNew = "4.4.3"
)

// CMSPorts picks listener ports; 0 = ephemeral (tests).
type CMSPorts struct{ WordPress, Joomla int }

// DefaultCMSPorts is the `twin serve` CMS surface layout.
func DefaultCMSPorts() CMSPorts { return CMSPorts{WordPress: 18081, Joomla: 18082} }

// CMSSurface carries the bound loopback addresses.
type CMSSurface struct{ WordPress, Joomla string }

// listenLoopback serves h on 127.0.0.1:port AND [::1]:port
// when IPv6 loopback exists. NEXT126 differential: tools that
// resolve "localhost" to ::1 first with no fallback (whatweb
// ruby, joomscan perl) got connection-refused from a
// 127.0.0.1-only twin and reported empty -- a false-clean.
// Loopback only, both families; ::1 bind failure is tolerated
// (IPv6-less host), 127.0.0.1 failure is the error.
func listenLoopback(port int, h http.Handler) (string, func(), error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", nil, err
	}
	actual := ln.Addr().(*net.TCPAddr).Port
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
		IdleTimeout: 60 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	stop := func() { _ = srv.Close() }
	if ln6, err6 := net.Listen("tcp", fmt.Sprintf("[::1]:%d", actual)); err6 == nil {
		srv6 := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second,
			IdleTimeout: 60 * time.Second}
		go func() { _ = srv6.Serve(ln6) }()
		stop = func() { _ = srv.Close(); _ = srv6.Close() }
	}
	return ln.Addr().String(), stop, nil
}

// StartCMSSurface binds the WordPress + Joomla listeners on
// loopback. Any bind failure closes what was bound and returns
// the error named -- a half surface must never look whole.
func (s *Server) StartCMSSurface(ports CMSPorts) (CMSSurface, func(), error) {
	wpAddr, stopWP, err := listenLoopback(ports.WordPress, wordpressHandler())
	if err != nil {
		return CMSSurface{}, nil, fmt.Errorf("cms wordpress listen: %w", err)
	}
	jAddr, stopJ, err := listenLoopback(ports.Joomla, joomlaHandler())
	if err != nil {
		stopWP()
		return CMSSurface{}, nil, fmt.Errorf("cms joomla listen: %w", err)
	}
	return CMSSurface{WordPress: wpAddr, Joomla: jAddr},
		func() { stopWP(); stopJ() }, nil
}

func cmsHTML(w http.ResponseWriter, status int, body string) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", "text/html; charset=UTF-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func cmsText(w http.ResponseWriter, status int, ctype, body string) {
	secureHeaders(w)
	notCacheable(w)
	w.Header().Set("Content-Type", ctype)
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

// --- WordPress ---

func wordpressHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", wpRoot)
	mux.HandleFunc("/readme.html", func(w http.ResponseWriter, r *http.Request) {
		cmsHTML(w, 200, "<html><head><title>WordPress &rsaquo; ReadMe</title></head><body>"+
			"<h1>WordPress</h1><p>Version "+WPSeedVersion+"</p>"+
			"<p>Semantic Personal Publishing Platform (seeded twin).</p></body></html>")
	})
	mux.HandleFunc("/wp-json/", wpRESTIndex)
	mux.HandleFunc("/wp-json/wp/v2/users", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `[{"id":1,"name":"admin","slug":"admin","link":"/author/admin/"},{"id":2,"name":"editor","slug":"editor","link":"/author/editor/"}]`)
	})
	mux.HandleFunc("/wp-json/wp/v2/posts", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, `[{"id":1,"slug":"hello-world","status":"publish","title":{"rendered":"Hello world!"}}]`)
	})
	mux.HandleFunc("/xmlrpc.php", wpXMLRPC)
	mux.HandleFunc("/wp-login.php", wpLogin)
	mux.HandleFunc("/wp-admin/", func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("wordpress_logged_in_seeded"); err == nil && c.Value == "seeded-lab" {
			cmsHTML(w, 200, "<html><head><title>Dashboard</title></head><body>WordPress Dashboard (seeded twin)</body></html>")
			return
		}
		w.Header().Set("Location", "/wp-login.php?redirect_to=%2Fwp-admin%2F&reauth=1")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/wp-content/themes/twentytwentyfour/style.css", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "text/css", "/*\nTheme Name: Twenty Twenty-Four\nVersion: 1.0\nAuthor: the WordPress team\n*/\nbody{margin:0}\n")
	})
	mux.HandleFunc("/wp-content/plugins/akismet/readme.txt", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "text/plain", "=== Akismet Anti-spam: Spam Protection ===\nContributors: automattic\nStable tag: 5.3\nRequires at least: 5.8\n")
	})
	mux.HandleFunc("/wp-content/uploads/", func(w http.ResponseWriter, r *http.Request) {
		cmsHTML(w, 200, "<html><head><title>Index of /wp-content/uploads</title></head><body>"+
			"<h1>Index of /wp-content/uploads</h1><a href=\"2026/\">2026/</a></body></html>")
	})
	mux.HandleFunc("/wp-includes/js/jquery/jquery.min.js", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "application/javascript", "/*! jQuery v3.7.1 | (c) OpenJS Foundation */\n")
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "text/plain", "User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\nSitemap: /wp-sitemap.xml\n")
	})
	mux.HandleFunc("/wp-cron.php", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "text/plain", "")
	})
	mux.HandleFunc("/author/admin/", func(w http.ResponseWriter, r *http.Request) {
		cmsHTML(w, 200, "<html><head><title>admin, Author at Seeded Twin</title></head><body>Posts by admin</body></html>")
	})
	return mux
}

func wpRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		// WP-shaped 404; exposure probes (debug.log, .env,
		// wp-config backups) land here -- honest negatives.
		cmsHTML(w, 404, "<html><head><title>Page not found</title>"+
			`<meta name="generator" content="WordPress `+WPSeedVersion+`"></head>`+
			"<body><h1>Oops! That page can&rsquo;t be found.</h1></body></html>")
		return
	}
	if a := r.URL.Query().Get("author"); a == "1" || a == "2" {
		slug := map[string]string{"1": "admin", "2": "editor"}[a]
		w.Header().Set("Location", "/author/"+slug+"/")
		w.WriteHeader(http.StatusFound)
		return
	}
	w.Header().Set("Link", "</wp-json/>; rel=\"https://api.w.org/\"")
	cmsHTML(w, 200, "<!DOCTYPE html><html><head><title>Seeded Twin</title>"+
		`<meta name="generator" content="WordPress `+WPSeedVersion+`">`+
		`<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.0">`+
		`<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>`+
		`<link rel="https://api.w.org/" href="/wp-json/">`+
		`<link rel="stylesheet" href="/wp-content/plugins/akismet/_inc/akismet.css?ver=5.3">`+
		"</head><body><h1>Hello world!</h1><p>Seeded WordPress fingerprint twin. No real data.</p></body></html>")
}

func wpRESTIndex(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSuffix(r.URL.Path, "/") != "/wp-json" {
		writeJSON(w, 404, `{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}`)
		return
	}
	writeJSON(w, 200, `{"name":"Seeded Twin","description":"Just another WordPress site",`+
		`"namespaces":["oembed/1.0","wp/v2","wp-site-health/v1","akismet/v1"],`+
		`"routes":{"/":{"namespace":"","methods":["GET"]},`+
		`"/wp/v2/posts":{"namespace":"wp/v2","methods":["GET","POST"]},`+
		`"/wp/v2/users":{"namespace":"wp/v2","methods":["GET","POST"]},`+
		`"/wp/v2/users/(?P<id>[\\d]+)":{"namespace":"wp/v2","methods":["GET"]},`+
		`"/wp/v2/media":{"namespace":"wp/v2","methods":["GET","POST"]},`+
		`"/wp/v2/types":{"namespace":"wp/v2","methods":["GET"]},`+
		`"/oembed/1.0/embed":{"namespace":"oembed/1.0","methods":["GET"]},`+
		`"/akismet/v1/key":{"namespace":"akismet/v1","methods":["GET"]}},`+
		`"authentication":{},"_links":{"help":[{"href":"https://developer.wordpress.org/rest-api/"}]}}`)
}

func wpXMLRPC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		cmsText(w, 200, "text/plain", "XML-RPC server accepts POST requests only.")
		return
	}
	methods := []string{"system.multicall", "system.listMethods", "system.getCapabilities",
		"pingback.ping", "pingback.extensions.getPingbacks", "wp.getUsersBlogs",
		"wp.getPosts", "wp.getPost", "metaWeblog.getRecentPosts", "blogger.getUsersBlogs"}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?><methodResponse><params><param><value><array><data>`)
	for _, m := range methods {
		b.WriteString("<value><string>" + m + "</string></value>")
	}
	b.WriteString(`</data></array></value></param></params></methodResponse>`)
	cmsText(w, 200, "text/xml", b.String())
}

func wpLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		// Seeded lab login only (admin/seeded-lab) -- not a real
		// account, works nowhere else.
		if r.Form.Get("log") == "admin" && r.Form.Get("pwd") == "seeded-lab" {
			http.SetCookie(w, &http.Cookie{Name: "wordpress_logged_in_seeded", Value: "seeded-lab", Path: "/"})
			w.Header().Set("Location", "/wp-admin/")
			w.WriteHeader(http.StatusFound)
			return
		}
		cmsHTML(w, 200, "<html><body><div id=\"login_error\">Error: invalid seeded credentials.</div></body></html>")
		return
	}
	cmsHTML(w, 200, "<html><head><title>Log In &lsaquo; Seeded Twin &#8212; WordPress</title></head><body>"+
		`<form name="loginform" id="loginform" action="/wp-login.php" method="post">`+
		`<label>Username <input type="text" name="log" id="user_login"></label>`+
		`<label>Password <input type="password" name="pwd" id="user_pass"></label>`+
		`<input type="submit" name="wp-submit" value="Log In"></form></body></html>`)
}

// --- Joomla ---

func joomlaHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", joomlaRoot)
	mux.HandleFunc("/administrator/", joomlaAdmin)
	mux.HandleFunc("/administrator/index.php", joomlaAdmin)
	mux.HandleFunc("/administrator/manifests/files/joomla.xml", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "text/xml", `<?xml version="1.0" encoding="UTF-8"?>`+
			`<extension type="file" method="upgrade"><name>files_joomla</name>`+
			`<version>`+JoomlaSeedVersionNew+`</version></extension>`)
	})
	mux.HandleFunc("/language/en-GB/en-GB.xml", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "text/xml", `<?xml version="1.0" encoding="utf-8"?>`+
			`<metafile version="3.9" client="site"><name>English (en-GB)</name>`+
			`<version>`+JoomlaSeedVersionOld+`</version></metafile>`)
	})
	mux.HandleFunc("/components/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/components/com_content/", "/components/com_users/", "/components/com_media/":
			cmsHTML(w, 200, "<html><body>Joomla component (seeded twin)</body></html>")
		case "/components/":
			cmsHTML(w, 403, "<html><body>Forbidden</body></html>") // listing closed
		default:
			joomla404(w)
		}
	})
	mux.HandleFunc("/configuration.php.bak", func(w http.ResponseWriter, r *http.Request) {
		// Seeded exposure (joomscan f3 hit). Fake values only,
		// labelled seeded -- never a real credential.
		cmsText(w, 200, "text/plain", "<?php\nclass JConfig {\n"+
			"\tpublic $dbtype = 'mysqli';\n\tpublic $host = 'localhost';\n"+
			"\tpublic $user = 'seeded_twin';\n\tpublic $password = 'seeded-fake-not-real';\n"+
			"\tpublic $db = 'seeded_twin';\n}\n")
	})
	mux.HandleFunc("/configuration.php", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "text/html", "") // PHP executes: blank
	})
	mux.HandleFunc("/robots.txt", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "text/plain", "User-agent: *\nDisallow: /administrator/\nDisallow: /components/\n")
	})
	mux.HandleFunc("/media/system/js/core.min.js", func(w http.ResponseWriter, r *http.Request) {
		cmsText(w, 200, "application/javascript", "/* Joomla core (seeded twin) */\n")
	})
	mux.HandleFunc("/index.php", joomlaRoot)
	return mux
}

func joomla404(w http.ResponseWriter) {
	cmsHTML(w, 404, "<html><head><title>404 - Page not found</title></head>"+
		"<body><h1>404</h1><p>Category not found</p></body></html>")
}

func joomlaRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.php" {
		joomla404(w) // configuration.php~ and friends: honest miss
		return
	}
	cmsHTML(w, 200, "<!DOCTYPE html><html><head><title>Seeded Twin - Home</title>"+
		`<meta name="generator" content="Joomla! - Open Source Content Management">`+
		`<script src="/media/system/js/core.min.js"></script>`+
		`<link rel="stylesheet" href="/templates/cassiopeia/css/template.min.css">`+
		"</head><body><h1>Seeded Joomla fingerprint twin</h1>"+
		`<a href="/index.php?option=com_content&amp;view=article&amp;id=1">Article</a>`+
		"<p>No real data.</p></body></html>")
}

func joomlaAdmin(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("joomla_session_seeded"); err == nil && c.Value == "seeded-lab" {
		cmsHTML(w, 200, "<html><head><title>Control Panel - Seeded Twin - Administration</title></head>"+
			"<body>Joomla Control Panel (seeded twin)</body></html>")
		return
	}
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		// Seeded lab login only (admin/seeded-lab).
		if r.Form.Get("username") == "admin" && r.Form.Get("passwd") == "seeded-lab" {
			http.SetCookie(w, &http.Cookie{Name: "joomla_session_seeded", Value: "seeded-lab", Path: "/"})
			w.Header().Set("Location", "/administrator/index.php")
			w.WriteHeader(http.StatusFound)
			return
		}
	}
	cmsHTML(w, 200, "<html><head><title>Seeded Twin - Administration</title>"+
		`<meta name="generator" content="Joomla! - Open Source Content Management"></head><body>`+
		`<form action="/administrator/index.php" method="post" id="form-login">`+
		`<label>Username <input name="username" type="text"></label>`+
		`<label>Password <input name="passwd" type="password"></label>`+
		`<input type="hidden" name="option" value="com_login">`+
		`<button type="submit">Log in</button></form></body></html>`)
}
