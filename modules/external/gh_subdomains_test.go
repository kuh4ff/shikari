package external

// Batch 9 github-subdomains + gitlab-subdomains tests
// (cred-lane): both PAT shapes, parser scope filter, argv,
// gate, and fake-binary end-to-end runs. Synthetic tokens only.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/keys"
)

const b9CodeSearchOut = `api.example.com
www.example.com
EXAMPLE.com
other.com
evil-example.com
deep.api.example.com
`

func TestBatch9ParseCodeSearchNames(t *testing.T) {
	names, dropped := parseCodeSearchNames([]byte(b9CodeSearchOut), "example.com")
	// example.com itself, api, www, deep.api — 4 kept;
	// other.com + evil-example.com dropped (2).
	if len(names) != 4 || names[0] != "api.example.com" || names[3] != "www.example.com" {
		t.Errorf("names = %v", names)
	}
	if dropped != 2 {
		t.Errorf("dropped = %d, want 2 (other.com, evil-example.com)", dropped)
	}
}

func TestBatch9GitHubPATShapesAcceptBothForms(t *testing.T) {
	// Batch 1's shape check already accepts both forms —
	// verify it in code (Appendix B Q3: the preference stays
	// the user's; the runner must not distinguish them).
	for _, tok := range []string{b9GitHubClassic, b9GitHubFine} {
		if err := keys.ValidateShape("github", keys.Entry{Value: tok}); err != nil {
			t.Errorf("ValidateShape(github, %q...) = %v, want nil", tok[:10], err)
		}
	}
	if err := keys.ValidateShape("github", keys.Entry{Value: "not-a-token"}); err == nil {
		t.Error("ValidateShape(github, not-a-token) = nil, want an error")
	}
	if err := keys.ValidateShape("gitlab", keys.Entry{Value: b9GitLabToken}); err != nil {
		t.Errorf("ValidateShape(gitlab, %q...) = %v, want nil", b9GitLabToken[:10], err)
	}
}

func TestBatch9CodeSearchArgvHasNoToken(t *testing.T) {
	gh := githubArgv("github-subdomains", "example.com", "/tmp/out.txt")
	if len(gh) != 7 || gh[3] != "-q" || gh[4] != "-k" || gh[5] != "-o" {
		t.Errorf("github argv = %v, want [github-subdomains -d example.com -q -k -o /tmp/out.txt] (batch06)", gh)
	}
	for _, a := range gh {
		if a == "-t" {
			t.Error("github argv passes -t (token on argv is forbidden)")
		}
	}
	gl := gitlabArgv("gitlab-subdomains", "example.com", "/tmp/out.txt")
	if len(gl) != 3 { // batch06: no -o in installed gitlab build
		t.Errorf("gitlab argv = %v, want [gitlab-subdomains -d example.com] stdout-only (batch06)", gl)
	}
	for _, a := range gl {
		if a == "-t" {
			t.Error("gitlab argv passes -t (token on argv is forbidden)")
		}
	}
}

func TestBatch9RunGitHubSubdomainsMissingTokenSkips(t *testing.T) {
	neutraliseB9Env(t)
	emptyCredentialStore(t)
	s := testScope()
	s.Target = "example.com"
	if _, st := RunGitHubSubdomains(s, t.TempDir(), nil); st.Ran || !strings.Contains(st.Note, "keys add github") {
		t.Errorf("missing-token run = %+v, want a skip naming `keys add github`", st)
	}
	if _, st := RunGitLabSubdomains(s, t.TempDir(), nil); st.Ran || !strings.Contains(st.Note, "keys add gitlab") {
		t.Errorf("missing-token run = %+v, want a skip naming `keys add gitlab`", st)
	}
}

func TestBatch9RunCodeSearchFakeBinary(t *testing.T) {
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"github": {Value: b9GitHubClassic, LastStatus: keys.StatusOK},
		"gitlab": {Value: b9GitLabToken, LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "github-subdomains", "gitlab-subdomains")
	capture := b9Capture(t, b9CodeSearchOut)
	s := testScope()
	s.Target = "example.com"
	outDir := t.TempDir()

	names, st := RunGitHubSubdomains(s, outDir, nil)
	if !st.Ran {
		t.Fatalf("fake github-subdomains run did not run: %+v", st)
	}
	if len(names) != 4 {
		t.Errorf("github names = %v, want 4 scope-kept names", names)
	}
	cap := readCapture(t, capture)
	if !strings.Contains(cap, "GITHUB_TOKEN="+b9GitHubClassic) {
		t.Errorf("fake github-subdomains never saw GITHUB_TOKEN in its env:\n%s", cap)
	}
	if !strings.Contains(cap, "argv: -d example.com -q -k -o ") {
		t.Errorf("fake github-subdomains argv wrong:\n%s", cap)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "github-subdomains.json"))
	if err != nil {
		t.Fatalf("github-subdomains.json not written: %v", err)
	}
	var sum CodeSearchSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("github-subdomains.json is not valid JSON: %v", err)
	}
	if sum.Total != 4 || sum.Dropped != 2 || !sum.Token {
		t.Errorf("github-subdomains.json = %+v", sum)
	}
	if strings.Contains(string(data), b9GitHubClassic) {
		t.Error("github-subdomains.json contains the token — summaries must never hold credentials")
	}

	// Same run for the GitLab twin (fine-grained shape is
	// exercised by the GitHub run above via the shared body;
	// the GitLab token shape is asserted in
	// TestBatch9GitHubPATShapesAcceptBothForms).
	names, st = RunGitLabSubdomains(s, outDir, nil)
	if !st.Ran || len(names) != 4 {
		t.Fatalf("fake gitlab-subdomains run = %+v, names = %v", st, names)
	}
	cap = readCapture(t, capture)
	if !strings.Contains(cap, "GITLAB_TOKEN="+b9GitLabToken) {
		t.Errorf("fake gitlab-subdomains never saw GITLAB_TOKEN in its env:\n%s", cap)
	}
}

func TestBatch9RunCodeSearchFineGrainedToken(t *testing.T) {
	// The fine-grained shape must also reach the tool: same
	// run, github_pat_ token in the store.
	neutraliseB9Env(t)
	fixtureStore(t, map[string]*keys.Entry{
		"github": {Value: b9GitHubFine, LastStatus: keys.StatusOK},
	})
	fakeToolsDir(t, "github-subdomains")
	capture := b9Capture(t, b9CodeSearchOut)
	s := testScope()
	s.Target = "example.com"
	if _, st := RunGitHubSubdomains(s, t.TempDir(), nil); !st.Ran {
		t.Fatalf("fine-grained run did not run: %+v", st)
	}
	if cap := readCapture(t, capture); !strings.Contains(cap, "GITHUB_TOKEN="+b9GitHubFine) {
		t.Errorf("fine-grained token never reached the child env:\n%s", cap)
	}
}
