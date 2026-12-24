package external

// Nuclei matcher evidence (integration pass, 18 Dec 2026).
//
// Lane C's validate gate confirms a tools_nuclei candidate only
// when its proof carries matchers>=2 (a multi-matcher template is
// two signals; a same-template re-match alone is one signal
// twice). The hunt proof never recorded the count, so every
// nuclei candidate parked needs-review. The count + condition
// are read from the template file nuclei actually ran
// (template-path in the hit, else a search of the selected
// template dir by template id). Unreadable template = matchers=0
// condition=unknown: the gate stays needs-review, never guessed.

import (
	"os"
	"path/filepath"
	"strings"
)

// nucleiTemplateMatchers returns (matcher count, condition) for
// the strongest matcher block in the template: the block with the
// most matchers, with its matchers-condition (default "or" per
// nuclei semantics when the key is absent).
func nucleiTemplateMatchers(templatePath, selectedDir, templateID string) (int, string) {
	path := strings.TrimSpace(templatePath)
	if path == "" || !fileExists(path) {
		path = findTemplateByID(selectedDir, templateID)
	}
	if path == "" {
		return 0, "unknown"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, "unknown"
	}
	return countTemplateMatchers(string(data))
}

// fileExists is the package helper in secrets_extra.go (integration
// apply fix: this file originally redeclared it and broke the build;
// a directory template path fails ReadFile above -> matchers=0
// unknown, same honest outcome).

// findTemplateByID walks the selected template dir for a YAML
// file whose id line matches. Bounded walk; first match wins.
func findTemplateByID(dir, templateID string) string {
	if dir == "" || templateID == "" {
		return ""
	}
	found := ""
	seen := 0
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		name := strings.ToLower(d.Name())
		if !strings.HasSuffix(name, ".yaml") && !strings.HasSuffix(name, ".yml") {
			return nil
		}
		seen++
		if seen > 20000 {
			return filepath.SkipAll
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		for _, line := range strings.Split(string(data), "\n") {
			t := strings.TrimSpace(line)
			if strings.HasPrefix(t, "id:") && strings.TrimSpace(strings.TrimPrefix(t, "id:")) == templateID {
				found = p
				return filepath.SkipAll
			}
			if strings.HasPrefix(t, "info:") {
				break // id precedes info in every nuclei template
			}
		}
		return nil
	})
	return found
}

// countTemplateMatchers parses matcher blocks out of template
// YAML without a YAML dependency: a block starts at a
// "matchers:" key, its items are the "- " list entries at the
// first item's indent, and the block ends at the first line
// dedented to (or past) the matchers key. The condition is the
// nearest preceding "matchers-condition:" in the same request
// block. Returns the largest block.
func countTemplateMatchers(yaml string) (int, string) {
	lines := strings.Split(yaml, "\n")
	best, bestCond := 0, "unknown"
	cond := "or"
	for i := 0; i < len(lines); i++ {
		raw := strings.TrimRight(lines[i], " \t\r")
		trim := strings.TrimSpace(raw)
		if strings.HasPrefix(trim, "matchers-condition:") {
			c := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trim, "matchers-condition:")))
			if c == "and" || c == "or" {
				cond = c
			}
			continue
		}
		if trim != "matchers:" {
			continue
		}
		keyIndent := indentOf(raw)
		itemIndent := -1
		count := 0
		for j := i + 1; j < len(lines); j++ {
			l := strings.TrimRight(lines[j], " \t\r")
			t := strings.TrimSpace(l)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			ind := indentOf(l)
			if ind <= keyIndent {
				break
			}
			if strings.HasPrefix(t, "- ") || t == "-" {
				if itemIndent == -1 {
					itemIndent = ind
				}
				if ind == itemIndent {
					count++
				}
			}
		}
		if count > best {
			best, bestCond = count, cond
		}
		cond = "or" // next request block starts fresh
	}
	if best == 0 {
		return 0, "unknown"
	}
	return best, bestCond
}

func indentOf(s string) int {
	n := 0
	for n < len(s) && (s[n] == ' ' || s[n] == '\t') {
		n++
	}
	return n
}
