package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestBatch08NaabuHostsAndKatana(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	hosts := LiveInScopeHosts([]SubdomainResult{
		{Name: "example.com", Live: true},
		{Name: "api.example.com", Live: true},
		{Name: "api.example.com", Live: true},
		{Name: "dead.example.com", Live: false},
		{Name: "evil.other.com", Live: true},
	}, s)
	if len(hosts) != 1 || hosts[0] != "api.example.com" {
		t.Fatalf("LiveInScopeHosts = %v", hosts)
	}
	args := strings.Join(NaabuListArgs("hosts.txt", 5), " ")
	if !strings.Contains(args, "-list hosts.txt") || !strings.Contains(args, "-rate 5") {
		t.Fatalf("NaabuListArgs %s", args)
	}
	k := strings.Join(KatanaArgs("https://api.example.com", 5), " ")
	for _, want := range []string{"-rl 5", "-c 2", "-p 1", "-duc", "-fs fqdn", "-or", "-ob", "-mdp 500"} {
		if !strings.Contains(k, want) {
			t.Fatalf("KatanaArgs missing %s: %s", want, k)
		}
	}
	recs, err := ParseKatanaRecords([]byte(`{"request":{"method":"GET","endpoint":"https://example.com/p2"}}`))
	if err != nil || len(recs) != 1 || recs[0].URL != "https://example.com/p2" {
		t.Fatalf("katana endpoint parse: %+v %v", recs, err)
	}
	if got := strings.Join(RateArgs("tlsx", 5), " "); strings.Contains(got, "-rl") {
		t.Fatalf("tlsx RateArgs must not use -rl: %s", got)
	}
}
