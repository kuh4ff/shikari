package external

import "testing"

func TestBatch06ChaosRealShape(t *testing.T) {
	raw := []byte(`{"domain":"example.com","subdomains":["*","*.cfe","api"]}`)
	names := parseChaos(raw, "example.com")
	if len(names) != 3 {
		t.Fatalf("chaos names=%v want apex+cfe+api", names)
	}
	argv := chaosArgv("chaos", "example.com")
	if argv[len(argv)-1] != "-duc" {
		t.Fatalf("chaos argv=%v want -duc last", argv)
	}
}

func TestBatch06CodeSearchArgvParser(t *testing.T) {
	gh := githubArgv("github-subdomains", "example.com", "out.txt")
	foundK := false
	for _, a := range gh {
		if a == "-k" {
			foundK = true
		}
		if a == "-t" {
			t.Fatal("github argv must never carry -t token")
		}
	}
	if !foundK {
		t.Fatalf("github argv=%v want -k", gh)
	}
	gl := gitlabArgv("gitlab-subdomains", "example.com", "out.txt")
	if len(gl) != 3 {
		t.Fatalf("gitlab argv=%v want stdout-only [-d target]", gl)
	}
	names, dropped := parseCodeSearchNames([]byte("*.api.example.com\nhttps://www.example.com:8443/x\napi.example.com\nother.com\n"), "example.com")
	if len(names) != 2 || dropped != 1 {
		t.Fatalf("names=%v dropped=%d", names, dropped)
	}
}
