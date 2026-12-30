package main

// NEXT129 probe: real dnsx (lab, twin DNS) emits a dangling
// CNAME as status_code NOERROR + cname[] + no a[] -- the
// NXDOMAIN answer carries no JSON line at all. The lane3
// producer required NXDOMAIN+CNAME, a shape dnsx never
// emits, so dns.cname-dangling could never mint from dnsx
// and the takeover trio starved forever. Clean control:
// CNAME with an A record mints nothing.

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
)

func TestNext129DanglingProducerRealDnsxShape(t *testing.T) {
	scope := &core.Scope{Target: "twin.lab", InScope: []string{"*.twin.lab", "twin.lab"}}
	job := multiflow.Job{FlowID: "dnsx.resolve-gate", Tool: "dnsx", Target: "old.twin.lab"}
	out := []byte(strings.Join([]string{
		`{"host":"old.twin.lab","ttl":300,"resolver":["127.0.0.1:15353"],"cname":["gone.twin.lab"],"status_code":"NOERROR"}`,
		`{"host":"www.twin.lab","ttl":300,"resolver":["127.0.0.1:15353"],"a":["127.0.0.1"],"cname":["app.twin.lab"],"status_code":"NOERROR"}`,
	}, "\n"))
	byKind := lane3Kinds(multiflowParseLane3Output(job, out, scope, nil))
	if len(byKind["dns.cname-dangling"]) != 1 ||
		byKind["dns.cname-dangling"][0].Target != "old.twin.lab" {
		t.Fatalf("dangling = %+v want old.twin.lab only", byKind["dns.cname-dangling"])
	}
}
