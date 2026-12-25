package provision

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixtureArchive(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range entries {
		if err := tw.WriteHeader(&tar.Header{
			Name: "nuclei-templates-abc/" + name,
			Mode: 0o644, Size: int64(len(body)),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func fixtureManifest() ([]WordlistFile, map[string][]byte) {
	data := map[string][]byte{
		"common.txt":   []byte("admin\nlogin\n"),
		"subs.txt":     []byte("api\nwww\n"),
		"params.txt":   []byte("id\nq\n"),
		"LICENSE-test": []byte("MIT\n"),
	}
	manifest := []WordlistFile{
		{Key: WordlistWebContent, CacheRel: "common.txt", SHA256: sha256Hex(data["common.txt"]), Lines: 2},
		{Key: WordlistDNS, CacheRel: "subs.txt", SHA256: sha256Hex(data["subs.txt"]), Lines: 2},
		{Key: WordlistParams, CacheRel: "params.txt", SHA256: sha256Hex(data["params.txt"]), Lines: 2},
		{Key: "", CacheRel: "LICENSE-test", SHA256: sha256Hex(data["LICENSE-test"])},
	}
	return manifest, data
}

func TestProvisionInstallSubsetAndIndex(t *testing.T) {
	manifest, data := fixtureManifest()
	archive := fixtureArchive(t, map[string]string{
		"LICENSE.md": "MIT\n",
		"http/technologies/wordpress-detect.yaml": "id: wordpress-detect\ninfo:\n  name: WP\n",
		"http/exposures/config.yaml":              "id: config-exposure\n",
		"dast/xss/reflected.yaml":                 "id: reflected-xss\n",
		"helpers/payloads/words.txt":              "a\n",
		"code/evil.yaml":                          "id: code-template\n",
		"headless/browser.yaml":                   "id: headless-template\n",
		"javascript/dom.yaml":                     "id: js-template\n",
	})
	root := filepath.Join(t.TempDir(), "cache")
	res, err := installWithManifest(root, data, archive, sha256Hex(archive), manifest)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if res.Wordlists != 3 || res.TemplateIDs != 3 {
		t.Fatalf("result %+v, want 3 wordlists / 3 template ids", res)
	}
	tmpl := filepath.Join(root, "nuclei-templates")
	for _, rel := range []string{
		"http/technologies/wordpress-detect.yaml", "dast/xss/reflected.yaml",
		"helpers/payloads/words.txt", "LICENSE.md", "templates-index.json",
	} {
		if _, err := os.Stat(filepath.Join(tmpl, rel)); err != nil {
			t.Fatalf("kept file missing %s: %v", rel, err)
		}
	}
	for _, rel := range []string{"code", "headless", "javascript"} {
		if _, err := os.Stat(filepath.Join(tmpl, rel)); !os.IsNotExist(err) {
			t.Fatalf("excluded subset %s was extracted", rel)
		}
	}
	// f6 template-id resolution via index.
	p, ok := ResolveTemplateID(tmpl, "wordpress-detect")
	if !ok || !strings.HasSuffix(p, "wordpress-detect.yaml") {
		t.Fatalf("ResolveTemplateID = %q %v", p, ok)
	}
	if _, ok := ResolveTemplateID(tmpl, "code-template"); ok {
		t.Fatalf("excluded code template resolved")
	}
	if _, ok := ResolveTemplateID(tmpl, "../etc/passwd"); ok {
		t.Fatalf("path-shaped id resolved")
	}
	if _, err := os.Stat(filepath.Join(root, "NOTICE.md")); err != nil {
		t.Fatalf("NOTICE.md missing: %v", err)
	}
}

func TestProvisionHashMismatchRefuses(t *testing.T) {
	manifest, data := fixtureManifest()
	archive := fixtureArchive(t, map[string]string{
		"http/a.yaml": "id: a\n",
	})
	root := filepath.Join(t.TempDir(), "cache")
	if _, err := installWithManifest(root, data, archive, strings.Repeat("0", 64), manifest); err == nil {
		t.Fatalf("archive hash mismatch installed")
	}
	bad := map[string][]byte{}
	for k, v := range data {
		bad[k] = v
	}
	bad["common.txt"] = []byte("tampered\n")
	if _, err := installWithManifest(root, bad, archive, sha256Hex(archive), manifest); err == nil {
		t.Fatalf("wordlist hash mismatch installed")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatalf("refused install left cache root behind")
	}
}

func TestProvisionFlowMappingDistinct(t *testing.T) {
	flows := ProvisionedFlows()
	if len(flows) != 14 {
		t.Fatalf("provisioned flows = %d %v, want 14 distinct (ffuf5+arjun2+nuclei6+dnsx.f5)", len(flows), flows)
	}
	seen := map[string]bool{}
	for _, f := range flows {
		if seen[f] {
			t.Fatalf("duplicate flow %s", f)
		}
		seen[f] = true
		if !NeedsProvision(f) {
			t.Fatalf("%s in list but NeedsProvision false", f)
		}
	}
	// Purpose-split wordlists: vhost/dnsx share DNS list,
	// arjun param list is not the content list.
	if k, _ := WordlistKeyForFlow("ffuf.vhost"); k != WordlistDNS {
		t.Fatalf("vhost key %q", k)
	}
	if k, _ := WordlistKeyForFlow("arjun.fb1-ranked-get-flow"); k != WordlistParams {
		t.Fatalf("arjun key %q", k)
	}
	if s, _ := TemplateShardForFlow("nuclei.dast-fuzz"); s != "dast" {
		t.Fatalf("dast shard %q", s)
	}
	if s, _ := TemplateShardForFlow("nuclei.tech-shard"); s != "http" {
		t.Fatalf("tech shard %q", s)
	}
	// Pins are real hex digests, commits full-length.
	for _, f := range WordlistFiles {
		if len(f.SHA256) != 64 {
			t.Fatalf("wordlist %s pin not sha256 hex", f.Upstream)
		}
	}
	if len(SecListsCommit) != 40 || len(NucleiTemplatesCommit) != 40 ||
		len(NucleiTemplatesArchiveSHA256) != 64 {
		t.Fatalf("pin shapes wrong")
	}
}

func TestProvisionResolveWordlistTamperMiss(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SHIKARI_PROVISION_DIR", dir)
	// Cache file with wrong bytes must resolve as a miss.
	wl := filepath.Join(dir, "wordlists")
	if err := os.MkdirAll(wl, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wl, "common.txt"), []byte("tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := ResolveWordlist(WordlistWebContent); ok {
		t.Fatalf("tampered cache wordlist resolved")
	}
	st := GetStatus()
	if st.Ready() || len(st.WordlistsMiss) != 3 {
		t.Fatalf("status %+v, want not-ready with 3 missing", st)
	}
}
