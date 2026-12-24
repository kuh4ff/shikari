package multiflow

// NmapVariants is the audit's 8-variant nmap table
// (multiflow-audit.md §3) as data: trigger, gate, produces,
// supersedes and a rough budget cost per variant. It is a
// pilot table wired by multiflow_wire.go (main package):
// observe mode accounts these jobs, on mode executes them via
// BuildNmapArgv. ArgvShape is documentation; argv.go builds
// the real argv.
//
// Costs are budget units scaled to the audit's rate math
// (top-20 ≈ 4s, top-1000 ≈ 200s, full ≈ 3.6h/host at rate 5):
// full-tcp costs 100 so a normal phase budget defers it by
// name instead of letting it eat the hunt.
func NmapVariants() []Variant {
	scriptable := map[string]bool{
		"ssh": true, "ftp": true, "smtp": true, "http": true,
		"https": true, "smb": true, "mysql": true, "redis": true,
		"mongodb": true,
	}
	return []Variant{
		{
			FlowID: "nmap.fast-top20", Tool: "nmap",
			TriggerKinds: []string{"host.live"},
			Match: func(s Signal) bool {
				return s.Attrs["naabu"] == "missing" || s.Attrs["naabu"] == "empty" ||
					s.Attrs["quick"] == "true"
			},
			Produces:    []string{"port.open", "service.identified"},
			MaxJobs:     20,
			Cost:        1,
			Priority:    20,
			ArgvShape:   "nmap -Pn -sV --top-ports 20 <target>",
			TriggerNote: "host live, naabu missing/empty, or quick identity wanted",
		},
		{
			FlowID: "nmap.exact-port-version", Tool: "nmap",
			TriggerKinds: []string{"port.open"},
			Match: func(s Signal) bool {
				// Aggregate per-host signal only; per-port
				// port.open facts (scope=port) are provenance,
				// not one job per port.
				return s.Attrs["scope"] != "port" && s.Attrs["web"] != "nonstandard"
			},
			Produces:    []string{"service.identified"},
			MaxJobs:     50,
			Cost:        1,
			Priority:    50,
			ArgvShape:   "nmap -Pn -sV -p <open-port-csv> <target>",
			TriggerNote: "naabu found >=1 open port; per host, on that host's own open set (fingerprint = port set)",
		},
		{
			FlowID: "nmap.top1000-sweep", Tool: "nmap",
			TriggerKinds: []string{"host.live"},
			Match: func(s Signal) bool {
				return s.Attrs["naabu"] == "empty" && s.Attrs["live"] == "true"
			},
			Produces:    []string{"port.open", "service.identified"},
			Supersedes:  []string{"nmap.fast-top20"},
			MaxJobs:     20,
			Cost:        10,
			Priority:    30,
			ArgvShape:   "nmap -Pn -sV --top-ports 1000 <target>",
			TriggerNote: "contradiction: naabu top-100 found 0 but httpx says host live (coverage gap)",
		},
		{
			FlowID: "nmap.scripted-service", Tool: "nmap",
			Gate:         "approve:portscan",
			TriggerKinds: []string{"service.identified"},
			Match:        func(s Signal) bool { return scriptable[s.Attrs["service"]] },
			Produces:     []string{"service.scripted"},
			Cost:         2,
			Priority:     40,
			ArgvShape:    "nmap -Pn -sV -p <port> --script <named-allowlist> <target>",
			TriggerNote:  "service identified; named allowlist only (ssh-hostkey, ftp-anon, ssl-cert, ...), never vuln/brute categories",
		},
		{
			FlowID: "nmap.udp-top20", Tool: "nmap",
			Gate:         "approve:portscan",
			TriggerKinds: []string{"dns.srv-hint"},
			Produces:     []string{"port.open", "service.identified"},
			Cost:         3,
			Priority:     25,
			ArgvShape:    "nmap -Pn -sU -sV --top-ports 20 <target>",
			TriggerNote:  "SRV hint (dnsx/dnsrecon) or DNS/VPN/SIP signs on TCP",
		},
		{
			FlowID: "nmap.full-tcp", Tool: "nmap",
			Gate:         "approve:portscan",
			TriggerKinds: []string{"host.interesting"},
			Produces:     []string{"port.open"},
			Supersedes:   []string{"nmap.fast-top20", "nmap.top1000-sweep"},
			MaxJobs:      3,
			Cost:         100,
			Priority:     10,
			ArgvShape:    "nmap -Pn -p- <target> then exact-port-version on found ports",
			TriggerNote:  "host proven interesting (non-web service, admin surface); budget-math ETA must fit phase budget",
		},
		{
			FlowID: "nmap.f5-os-guess", Tool: "nmap",
			Gate:         "approve:portscan",
			TriggerKinds: []string{"service.identified"},
			Match:        func(s Signal) bool { return s.Attrs["os"] == "ambiguous" },
			Produces:     []string{"host.os"},
			Cost:         2,
			Priority:     15,
			ArgvShape:    "nmap -Pn -O -p <open> <target>",
			TriggerNote:  "OS ambiguous from versions and knowing it changes the next step; no privilege = named skip, never faked",
		},
		{
			FlowID: "nmap.verify-recheck", Tool: "nmap",
			TriggerKinds: []string{"port.changed", "run.degraded"},
			Produces:     []string{"port.open", "service.identified"},
			Cost:         1,
			Priority:     45,
			ArgvShape:    "nmap -Pn -sV -p <changed-port> <target>",
			TriggerNote:  "new live host later, port state changed, or first run degraded/timeout (one retry, new fingerprint)",
		},
	}
}
