package tools

import (
	"strings"
	"testing"
)

// Multiflow lane (audit RC-3): seeded nmap/naabu variants must
// build DISTINCT argv -- exact/top-ports/udp/scripted/os and
// top100/cdn/verify/udp/full never collapse into one shape.
func TestFlowArgvNmapNaabuVariantFarq(t *testing.T) {
	reg := SeedFlowRegistry()
	build := func(id string, mutate func(*FlowArgvInput)) string {
		tool, f := flowByID(t, reg, id)
		in := fullFlowArgvInput()
		if mutate != nil {
			mutate(&in)
		}
		res, err := BuildFlowArgv(tool, f, in)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return strings.Join(res.Argv, " ")
	}
	seen := map[string]string{}
	for id, want := range map[string]string{
		"nmap.exact-port-version":    "-p 80,443",
		"nmap.f2-top-ports-fallback": "--top-ports 100",
		"nmap.udp-service":           "-sU",
		"nmap.scripted-service":      "--script ssh-hostkey,ssh-auth-methods",
		"nmap.f5-os-guess":           "-O",
		"naabu.top100-sweep":         "-top-ports 100",
		"naabu.f2-cdn-narrowed":      "-p 80,443,8080,8443",
		"naabu.f4-targeted-verify":   "-p 80,443",
		"naabu.f5-udp":               "-sU",
		"naabu.full-ports":           "-p -",
	} {
		argv := build(id, func(in *FlowArgvInput) {
			if id == "naabu.top100-sweep" {
				in.Ports = "" // sweep shape; pinned set is f4-verify
			}
		})
		if !strings.Contains(argv, want) {
			t.Fatalf("%s argv %q missing %q", id, argv, want)
		}
		if prev, dup := seen[argv]; dup {
			t.Fatalf("%s argv identical to %s: %q", id, prev, argv)
		}
		seen[argv] = id
	}
	// Scripted without an allowlisted service is a named gap,
	// never a default script set.
	tool, f := flowByID(t, reg, "nmap.scripted-service")
	in := fullFlowArgvInput()
	in.Service = "telnet"
	if _, err := BuildFlowArgv(tool, f, in); err == nil ||
		!strings.Contains(err.Error(), "missing-input") {
		t.Fatalf("scripted telnet must gap missing-input, got %v", err)
	}
	// Top-ports fallback builds without a port set (naabu absent).
	argv := build("nmap.f2-top-ports-fallback", func(in *FlowArgvInput) { in.Ports = "" })
	if strings.Contains(argv, " -p ") {
		t.Fatalf("fallback must not pin ports: %q", argv)
	}
}
