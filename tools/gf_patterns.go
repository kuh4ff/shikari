package tools

// Hunt-next7 gf pattern supply, shared by the bridge lane
// and the legacy external runner. Lab proof: this gf
// build resolves its pattern dir from the passwd home
// (~/.gf), NOT $HOME -- patterns staged under a fresh
// hunt HOME listed 0 and ran "no such pattern", while
// passwd-home/.gf/xss.json listed and matched. Supply
// checked $HOME only, so a fresh-HOME hunt could never
// prove a gf class. Both homes, both shapes.
//
// gf ships no patterns and its upstream pattern pack is
// a separate download the hunt never consented to, so
// every fresh install gapped gf missing-input forever.
// The bundled patterns below are SHIKARI's own param-name
// routing regexes (original); they install only when
// absent -- an operator pattern file always wins, never
// overwritten. A gf match is a routing hint, never a
// finding.

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

// GFPatternDirs are the dirs gf itself reads pattern
// files from ($HOME first so an operator pattern there
// wins lookup, then passwd home — gf binary wahi padhta
// hai, isliye GFEnsureBundledPattern dono me install
// karta hai).
func GFPatternDirs() []string {
	seen := map[string]bool{}
	var dirs []string
	add := func(home string) {
		if home == "" {
			return
		}
		for _, d := range []string{
			filepath.Join(home, ".config", "gf"),
			filepath.Join(home, ".gf"),
		} {
			if !seen[d] {
				seen[d] = true
				dirs = append(dirs, d)
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		add(home)
	}
	if u, err := user.Current(); err == nil {
		add(u.HomeDir)
	}
	return dirs
}

// GFBundledPatterns are SHIKARI's own gf class patterns.
var GFBundledPatterns = map[string]string{
	"xss":      `{"flags":"-iE","pattern":"(q|query|search|keyword|name|title|comment|message|input|text|term)="}`,
	"sqli":     `{"flags":"-iE","pattern":"(id|user_id|product|cat|category|order|sort|item|num)="}`,
	"ssrf":     `{"flags":"-iE","pattern":"(url|uri|link|src|source|target|dest|callback|webhook|fetch|proxy)="}`,
	"redirect": `{"flags":"-iE","pattern":"(redirect|return|next|continue|dest|destination|goto|out|to)="}`,
	"lfi":      `{"flags":"-iE","pattern":"(file|path|template|include|doc|document|folder|dir|load|read)="}`,
}

// gfPatternBodyUsable reports whether a pattern file body
// actually carries a pattern. A "{}" / empty-pattern stub
// (NEXT25 lab: /root/.config/gf/xss.json was exactly "{}")
// is junk, not an operator pattern: gf itself dies on it
// ("contains no pattern(s)"), and treating it as operator
// content poisoned the supply forever -- the bundled
// pattern never installed and every gf run degraded.
// Only a body with a non-empty "pattern" string -- or a
// non-empty "patterns" array, the other shape gfNativeMatch
// accepts (NEXT25 merge: treating that shape as junk made
// the supply overwrite a real operator file with the
// bundled pattern) -- counts as operator content that must
// never be overwritten.
func gfPatternBodyUsable(body string) bool {
	var doc struct {
		Pattern  string   `json:"pattern"`
		Patterns []string `json:"patterns"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		return false
	}
	if strings.TrimSpace(doc.Pattern) != "" {
		return true
	}
	for _, p := range doc.Patterns {
		if strings.TrimSpace(p) != "" {
			return true
		}
	}
	return false
}

func gfPatternFileUsable(path string) bool {
	data, err := os.ReadFile(path)
	return err == nil && gfPatternBodyUsable(string(data))
}

// GFPatternInstalled reports a usable pattern file on
// disk, or a bundled class (installable on the execute
// path). A junk stub file does not count.
func GFPatternInstalled(class string) bool {
	for _, dir := range GFPatternDirs() {
		if gfPatternFileUsable(filepath.Join(dir, class+".json")) {
			return true
		}
	}
	_, bundled := GFBundledPatterns[class]
	return bundled
}

// GFEnsureBundledPattern makes a class pattern visible
// in every gf pattern dir (execute path only): an
// existing operator file in any dir is propagated
// as-is (never shadowed by the bundled pattern in a
// preferred dir, never overwritten); only when no dir
// has the class does the bundled pattern install.
// Best-effort: a read-only home leaves the named
// missing-input gap standing.
func GFEnsureBundledPattern(class string) {
	dirs := GFPatternDirs()
	body := ""
	for _, dir := range dirs {
		p := filepath.Join(dir, class+".json")
		if data, err := os.ReadFile(p); err == nil &&
			gfPatternBodyUsable(string(data)) {
			body = string(data)
			break
		}
	}
	if body == "" {
		bundled, ok := GFBundledPatterns[class]
		if !ok {
			return
		}
		body = bundled + "\n"
	}
	for _, dir := range dirs {
		p := filepath.Join(dir, class+".json")
		// Usable operator pattern: never overwritten. A
		// junk stub ("{}") is replaced by the supplied
		// body -- gf cannot run on it at all.
		if gfPatternFileUsable(p) {
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err == nil {
			_ = os.WriteFile(p, []byte(body), 0o644)
		}
	}
}
