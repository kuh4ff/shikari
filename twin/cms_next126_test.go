package twin

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// NEXT126: CMS twin surface probe (design Surface 2+3). WordPress
// and Joomla each get their own loopback listener (separate CMS
// roots, like separate vhosts -- admin.127.0.0.1 does not resolve
// to loopback here, so a port is the honest lab vhost), the main
// twin stays the clean negative control.
func TestNext126CMSSurface(t *testing.T) {
	srv := New(0)
	surf, stop, err := srv.StartCMSSurface(CMSPorts{})
	if err != nil {
		t.Fatalf("StartCMSSurface: %v", err)
	}
	defer stop()
	for name, addr := range map[string]string{"wordpress": surf.WordPress, "joomla": surf.Joomla} {
		if !strings.HasPrefix(addr, "127.0.0.1:") {
			t.Fatalf("%s addr %q not loopback", name, addr)
		}
	}
	if surf.WordPress == surf.Joomla {
		t.Fatalf("wordpress and joomla share listener %s", surf.WordPress)
	}
	client := &http.Client{Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(addr, path string) (int, http.Header, string) {
		t.Helper()
		resp, err := client.Get("http://" + addr + path)
		if err != nil {
			t.Fatalf("GET %s%s: %v", addr, path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}
	// --- WordPress fingerprint + per-flow surface ---
	code, hdr, body := get(surf.WordPress, "/")
	if code != 200 || !strings.Contains(body, `name="generator" content="WordPress `+WPSeedVersion+`"`) ||
		!strings.Contains(body, "/wp-content/themes/") || !strings.Contains(body, "/wp-includes/") {
		t.Fatalf("wp root code=%d body=%.200q", code, body)
	}
	if !strings.Contains(hdr.Get("Link"), "/wp-json/") {
		t.Fatalf("wp root Link header %q missing REST discovery", hdr.Get("Link"))
	}
	if code, _, body = get(surf.WordPress, "/readme.html"); code != 200 ||
		!strings.Contains(body, "Version "+WPSeedVersion) {
		t.Fatalf("wp readme code=%d body=%.120q", code, body)
	}
	if code, _, body = get(surf.WordPress, "/wp-json/"); code != 200 ||
		!strings.Contains(body, `"wp/v2"`) || !strings.Contains(body, `"oembed/1.0"`) ||
		!strings.Contains(body, "/wp/v2/users") {
		t.Fatalf("wp-json index code=%d body=%.200q", code, body)
	}
	if code, _, body = get(surf.WordPress, "/wp-json/wp/v2/users"); code != 200 ||
		!strings.Contains(body, `"slug":"admin"`) {
		t.Fatalf("wp users code=%d body=%.200q", code, body)
	}
	// wpscan f4: author enumeration redirect.
	if code, hdr, _ = get(surf.WordPress, "/?author=1"); code != 302 ||
		!strings.Contains(hdr.Get("Location"), "/author/admin/") {
		t.Fatalf("wp author=1 code=%d loc=%q", code, hdr.Get("Location"))
	}
	// xmlrpc: GET notice + POST system.listMethods.
	if code, _, body = get(surf.WordPress, "/xmlrpc.php"); code != 200 ||
		!strings.Contains(body, "XML-RPC server accepts POST requests only") {
		t.Fatalf("xmlrpc GET code=%d body=%.120q", code, body)
	}
	resp, err := client.Post("http://"+surf.WordPress+"/xmlrpc.php", "text/xml",
		strings.NewReader(`<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName><params></params></methodCall>`))
	if err != nil {
		t.Fatalf("xmlrpc POST: %v", err)
	}
	xb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(xb), "pingback.ping") || !strings.Contains(string(xb), "wp.getUsersBlogs") {
		t.Fatalf("xmlrpc listMethods body=%.200q", xb)
	}
	// Seeded plugin present, absent plugin 404 (hit+miss both).
	if code, _, body = get(surf.WordPress, "/wp-content/plugins/akismet/readme.txt"); code != 200 ||
		!strings.Contains(body, "Stable tag:") {
		t.Fatalf("akismet readme code=%d", code)
	}
	if code, _, _ = get(surf.WordPress, "/wp-content/plugins/no-such-plugin/readme.txt"); code != 404 {
		t.Fatalf("absent plugin code=%d want 404", code)
	}
	if code, _, body = get(surf.WordPress, "/wp-content/uploads/"); code != 200 ||
		!strings.Contains(body, "Index of /wp-content/uploads") {
		t.Fatalf("uploads listing code=%d body=%.120q", code, body)
	}
	if code, _, body = get(surf.WordPress, "/wp-login.php"); code != 200 ||
		!strings.Contains(body, `name="log"`) || !strings.Contains(body, `name="pwd"`) {
		t.Fatalf("wp-login code=%d", code)
	}
	// Exposure negatives: debug.log / wp-config backup absent.
	for _, p := range []string{"/wp-content/debug.log", "/wp-config.php.bak", "/.env"} {
		if code, _, _ = get(surf.WordPress, p); code != 404 {
			t.Fatalf("wp %s code=%d want 404 negative", p, code)
		}
	}
	// --- Joomla fingerprint + per-flow surface ---
	if code, _, body = get(surf.Joomla, "/"); code != 200 ||
		!strings.Contains(body, `name="generator" content="Joomla!`) ||
		!strings.Contains(body, "/media/system/js/") {
		t.Fatalf("joomla root code=%d body=%.200q", code, body)
	}
	if code, _, body = get(surf.Joomla, "/administrator/"); code != 200 ||
		!strings.Contains(body, "Joomla") || !strings.Contains(body, `name="username"`) {
		t.Fatalf("joomla admin code=%d body=%.200q", code, body)
	}
	// Version conflict by design: language manifest old, admin
	// manifest newer -- tool conflict behaviour is the proof.
	if code, _, body = get(surf.Joomla, "/language/en-GB/en-GB.xml"); code != 200 ||
		!strings.Contains(body, "<version>"+JoomlaSeedVersionOld+"</version>") {
		t.Fatalf("joomla lang xml code=%d body=%.160q", code, body)
	}
	if code, _, body = get(surf.Joomla, "/administrator/manifests/files/joomla.xml"); code != 200 ||
		!strings.Contains(body, "<version>"+JoomlaSeedVersionNew+"</version>") {
		t.Fatalf("joomla manifest code=%d body=%.160q", code, body)
	}
	if JoomlaSeedVersionOld == JoomlaSeedVersionNew {
		t.Fatalf("joomla version conflict seed collapsed to one version")
	}
	// Component present + absent; config exposure hit + miss.
	if code, _, _ = get(surf.Joomla, "/components/com_content/"); code != 200 {
		t.Fatalf("com_content code=%d", code)
	}
	if code, _, _ = get(surf.Joomla, "/components/com_no_such/"); code != 404 {
		t.Fatalf("absent component code=%d want 404", code)
	}
	if code, _, body = get(surf.Joomla, "/configuration.php.bak"); code != 200 ||
		!strings.Contains(body, "JConfig") {
		t.Fatalf("configuration.php.bak code=%d", code)
	}
	if code, _, _ = get(surf.Joomla, "/configuration.php~"); code != 404 {
		t.Fatalf("configuration.php~ code=%d want 404 miss", code)
	}
	// Cross-CMS negative: WP surface is not Joomla and vice versa.
	if code, _, body = get(surf.WordPress, "/administrator/manifests/files/joomla.xml"); code == 200 &&
		strings.Contains(body, JoomlaSeedVersionNew) {
		t.Fatalf("wordpress listener serves joomla manifest -- surfaces merged")
	}
	if code, _, body = get(surf.Joomla, "/wp-json/"); code == 200 && strings.Contains(body, `"wp/v2"`) {
		t.Fatalf("joomla listener serves wp-json -- surfaces merged")
	}
	// Main twin negative control: CMS paths 404, root has no CMS
	// fingerprint (clean control must stay clean).
	main := New(0)
	addr, stopMain, err := main.Start()
	if err != nil {
		t.Fatalf("main Start: %v", err)
	}
	defer stopMain()
	if code, _, body = get(addr, "/"); code != 200 ||
		strings.Contains(body, "WordPress") || strings.Contains(body, "Joomla") {
		t.Fatalf("main root polluted with CMS fingerprint code=%d body=%.160q", code, body)
	}
	for _, p := range []string{"/wp-json/", "/readme.html", "/administrator/", "/language/en-GB/en-GB.xml"} {
		if code, _, _ = get(addr, p); code != 404 {
			t.Fatalf("main twin %s code=%d want 404 negative control", p, code)
		}
	}
	if len(CMSImpossible) == 0 {
		t.Fatalf("CMSImpossible empty -- lab limits must stay named")
	}
}
