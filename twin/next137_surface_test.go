package twin

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// NEXT137: Next.js + IIS twin surface. Each tech apne loopback
// listener par (CMS precedent: port hi honest lab vhost hai),
// main twin root clean negative control rehta hai.
func TestNext137NextIISSurface(t *testing.T) {
	srv := New(0)
	surf, stop, err := srv.StartNextIISSurface(NextIISPorts{})
	if err != nil {
		t.Fatalf("StartNextIISSurface: %v", err)
	}
	defer stop()
	for name, addr := range map[string]string{"nextjs": surf.NextJS, "iis": surf.IIS} {
		if !strings.HasPrefix(addr, "127.0.0.1:") {
			t.Fatalf("%s addr %q not loopback", name, addr)
		}
	}
	if surf.NextJS == surf.IIS {
		t.Fatalf("nextjs and iis share listener %s", surf.NextJS)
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
	// --- Next.js fingerprint + manifest surface ---
	code, hdr, body := get(surf.NextJS, "/")
	if code != 200 || !strings.Contains(body, "__NEXT_DATA__") ||
		!strings.Contains(body, "/_next/static/chunks/") ||
		!strings.Contains(body, NextSeedBuildID) {
		t.Fatalf("next root code=%d body=%.200q", code, body)
	}
	if hdr.Get("X-Powered-By") != "Next.js" {
		t.Fatalf("next root X-Powered-By %q", hdr.Get("X-Powered-By"))
	}
	if code, _, body = get(surf.NextJS, "/_next/static/"+NextSeedBuildID+"/_buildManifest.js"); code != 200 ||
		!strings.Contains(body, "__BUILD_MANIFEST") || !strings.Contains(body, "/dashboard") {
		t.Fatalf("buildManifest code=%d body=%.200q", code, body)
	}
	if code, _, body = get(surf.NextJS, "/_next/data/"+NextSeedBuildID+"/index.json"); code != 200 ||
		!strings.Contains(body, "pageProps") {
		t.Fatalf("next data code=%d body=%.120q", code, body)
	}
	if code, _, _ = get(surf.NextJS, "/_next/data/wrong-build/index.json"); code != 404 {
		t.Fatalf("next data wrong buildId code=%d want 404 (negative)", code)
	}
	if code, _, body = get(surf.NextJS, "/api/hello"); code != 200 ||
		!strings.Contains(body, `"name":"lab-next"`) {
		t.Fatalf("next api code=%d body=%.120q", code, body)
	}
	// --- IIS fingerprint + tilde differential ---
	code, hdr, body = get(surf.IIS, "/default.aspx")
	if code != 200 || !strings.Contains(body, "lab-iis") {
		t.Fatalf("iis default.aspx code=%d body=%.120q", code, body)
	}
	if !strings.Contains(hdr.Get("Server"), "Microsoft-IIS/") ||
		hdr.Get("X-AspNet-Version") == "" {
		t.Fatalf("iis headers server=%q aspnet=%q", hdr.Get("Server"), hdr.Get("X-AspNet-Version"))
	}
	// Tilde 8.3 differential: seeded short name exists -> 404,
	// unknown prefix -> 400 (IIS shape). Dono named proof.
	if code, _, _ = get(surf.IIS, "/labfil*~1*/.aspx"); code != 404 {
		t.Fatalf("iis tilde existing code=%d want 404", code)
	}
	if code, _, _ = get(surf.IIS, "/zzzqqq*~1*/.aspx"); code != 400 {
		t.Fatalf("iis tilde unknown code=%d want 400 (negative control)", code)
	}
	if code, _, _ = get(surf.IIS, "/web.config"); code != 403 {
		t.Fatalf("iis web.config code=%d want 403", code)
	}
	if code, _, _ = get(surf.IIS, "/no-such-page.aspx"); code != 404 {
		t.Fatalf("iis missing aspx code=%d want 404", code)
	}
	// --- Main root negative control: no Next/IIS fingerprint ---
	mainAddr, stopMain, err := srv.Start()
	if err != nil {
		t.Fatalf("main Start: %v", err)
	}
	defer stopMain()
	if code, hdr, body = get(mainAddr, "/"); code != 200 ||
		strings.Contains(body, "__NEXT_DATA__") ||
		strings.Contains(hdr.Get("Server"), "Microsoft-IIS") {
		t.Fatalf("main root polluted code=%d server=%q", code, hdr.Get("Server"))
	}
	if code, _, _ = get(mainAddr, "/default.aspx"); code == 200 {
		t.Fatalf("main root serves aspx (negative control toota)")
	}
}
