package multiflow

// Variant argv builders for the nmap/naabu pilot. Each variant
// builds a DISTINCT argv (audit RC-3: the old flowargv builder
// collapsed exact/top-ports/os/scripted into one argv, and
// scripted always gapped). Builders never execute; the caller
// runs argv through the existing lease choke point.
//
// Safety shape: argv is []string, never a shell string. Host
// and ports are validated here (no flags, no shell operators,
// ports 1-65535). NSE scripts come only from the registered
// per-service allowlist below -- a caller can name a service,
// never a script, so vuln/brute/exploit categories are
// unreachable by construction.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ScriptAllowlist maps an identified service to the named NSE
// scripts the scripted-service variant may run. Banner/info
// class only; no vuln, brute, exploit or auth-bypass scripts.
var ScriptAllowlist = map[string][]string{
	"ssh":     {"ssh-hostkey", "ssh-auth-methods"},
	"ftp":     {"ftp-anon"},
	"smtp":    {"smtp-commands"},
	"http":    {"http-title", "http-headers"},
	"https":   {"http-title", "http-headers", "ssl-cert", "ssl-enum-ciphers"},
	"ssl":     {"ssl-cert", "ssl-enum-ciphers"},
	"smb":     {"smb-protocols"},
	"mysql":   {"mysql-info"},
	"redis":   {"redis-info"},
	"mongodb": {"mongodb-info"},
	"dns":     {"dns-nsid"},
	"snmp":    {"snmp-info"},
}

// ScriptSetFor returns the allowlisted script csv for a
// service, or "" when the service has no allowlist entry.
func ScriptSetFor(service string) string {
	scripts := ScriptAllowlist[strings.ToLower(strings.TrimSpace(service))]
	return strings.Join(scripts, ",")
}

func validHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || strings.HasPrefix(host, "-") {
		return false
	}
	for _, r := range host {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' || r == ':'
		if !ok {
			return false
		}
	}
	return true
}

// ParsePortsCSV validates a comma port list, dedups and sorts.
func ParsePortsCSV(csv string) ([]int, error) {
	seen := map[int]bool{}
	var ports []int
	for _, part := range strings.Split(csv, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", part)
		}
		if !seen[n] {
			seen[n] = true
			ports = append(ports, n)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports")
	}
	sort.Ints(ports)
	return ports, nil
}

func portsCSV(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// BuildNmapArgv builds the argv for one nmap variant job.
// portsCSV is the trigger's open-port set (required by
// exact/scripted/os/verify, ignored by top-N/full/udp-top20).
// service names the identified service for scripted-service;
// the script set itself comes from ScriptAllowlist only.
// rate <= 0 derives the safest rate (1), never the fastest.
func BuildNmapArgv(flowID, host, ports, service string, rate int) ([]string, error) {
	if !validHost(host) {
		return nil, fmt.Errorf("invalid host %q", host)
	}
	if rate <= 0 {
		rate = 1
	}
	r := strconv.Itoa(rate)
	needPorts := func() (string, error) {
		parsed, err := ParsePortsCSV(ports)
		if err != nil {
			return "", fmt.Errorf("%s needs open-port set: %w", flowID, err)
		}
		return portsCSV(parsed), nil
	}
	switch flowID {
	case "nmap.fast-top20":
		return []string{"nmap", "--unprivileged", "-Pn", "-sV", "--version-light", "-oX", "-", "--top-ports", "20", "--max-rate", r, host}, nil
	case "nmap.top1000-sweep":
		return []string{"nmap", "--unprivileged", "-Pn", "-sV", "--version-light", "-oX", "-", "--top-ports", "1000", "--max-rate", r, host}, nil
	case "nmap.exact-port-version", "nmap.verify-recheck":
		csv, err := needPorts()
		if err != nil {
			return nil, err
		}
		return []string{"nmap", "--unprivileged", "-Pn", "-sV", "--version-light", "-oX", "-", "--max-rate", r, "-p", csv, host}, nil
	case "nmap.udp-top20":
		return []string{"nmap", "-Pn", "-sU", "-sV", "-oX", "-", "--top-ports", "20", "--max-rate", r, host}, nil
	case "nmap.scripted-service":
		csv, err := needPorts()
		if err != nil {
			return nil, err
		}
		scripts := ScriptSetFor(service)
		if scripts == "" {
			return nil, fmt.Errorf("no allowlisted script set for service %q", service)
		}
		return []string{"nmap", "--unprivileged", "-Pn", "-sV", "--version-light", "-oX", "-", "--max-rate", r, "-p", csv, "--script", scripts, host}, nil
	case "nmap.f5-os-guess":
		csv, err := needPorts()
		if err != nil {
			return nil, err
		}
		return []string{"nmap", "-Pn", "-O", "-oX", "-", "--max-rate", r, "-p", csv, host}, nil
	case "nmap.full-tcp":
		// Two-step by design: -p- discovery without -sV; the
		// found ports feed exact-port-version as a new job.
		return []string{"nmap", "--unprivileged", "-Pn", "-oX", "-", "--max-rate", r, "-p-", host}, nil
	default:
		return nil, fmt.Errorf("unknown nmap variant %q", flowID)
	}
}

// BuildNaabuArgv builds the argv for one naabu variant job.
func BuildNaabuArgv(flowID, host string, rate int) ([]string, error) {
	if !validHost(host) {
		return nil, fmt.Errorf("invalid host %q", host)
	}
	if rate <= 0 {
		rate = 1
	}
	r := strconv.Itoa(rate)
	base := []string{"naabu", "-host", host}
	tail := []string{"-rate", r, "-silent", "-json", "-duc", "-Pn", "-verify", "-retries", "1", "-timeout", "2s"}
	switch flowID {
	case "naabu.top100-sweep":
		return append(append(base, "-top-ports", "100"), tail...), nil
	case "naabu.top1000-sweep":
		return append(append(base, "-top-ports", "1000"), tail...), nil
	case "naabu.full-ports":
		return append(append(base, "-p", "-"), tail...), nil
	case "naabu.f5-udp":
		return append(append(base, "-top-ports", "100", "-sU"), tail...), nil
	default:
		return nil, fmt.Errorf("unknown naabu variant %q", flowID)
	}
}

// NaabuVariants is the naabu half of the pilot graph: top100
// per live host, top1000 on the empty-but-live contradiction,
// full/UDP only on interesting/SRV facts behind approve.
func NaabuVariants() []Variant {
	return []Variant{
		{
			FlowID: "naabu.top100-sweep", Tool: "naabu",
			TriggerKinds: []string{"host.live"},
			Produces:     []string{"port.open"},
			MaxJobs:      50,
			Cost:         1,
			Priority:     35,
			ArgvShape:    "naabu -host <host> -top-ports 100",
			TriggerNote:  "every live in-scope host gets its own sweep job",
		},
		{
			FlowID: "naabu.top1000-sweep", Tool: "naabu",
			TriggerKinds: []string{"host.live"},
			Match: func(s Signal) bool {
				return s.Attrs["naabu"] == "empty" && s.Attrs["live"] == "true"
			},
			Produces:    []string{"port.open"},
			Supersedes:  []string{"naabu.top100-sweep"},
			MaxJobs:     20,
			Cost:        5,
			Priority:    28,
			ArgvShape:   "naabu -host <host> -top-ports 1000",
			TriggerNote: "contradiction: top-100 found 0 but host live (coverage gap)",
		},
		{
			FlowID: "naabu.full-ports", Tool: "naabu",
			Gate:         "approve:portscan",
			TriggerKinds: []string{"host.interesting"},
			Produces:     []string{"port.open"},
			Supersedes:   []string{"naabu.top100-sweep", "naabu.top1000-sweep"},
			MaxJobs:      3,
			Cost:         100,
			Priority:     10,
			ArgvShape:    "naabu -host <host> -p -",
			TriggerNote:  "host proven interesting; budget-math must fit",
		},
		{
			FlowID: "naabu.f5-udp", Tool: "naabu",
			Gate:         "approve:portscan",
			TriggerKinds: []string{"dns.srv-hint"},
			Produces:     []string{"port.open"},
			MaxJobs:      10,
			Cost:         3,
			Priority:     25,
			ArgvShape:    "naabu -host <host> -top-ports 100 -sU",
			TriggerNote:  "SRV hint says UDP services likely",
		},
	}
}

// PilotVariants is the wired variant table: nmap 8 + naabu 4.
// Every other catalog flow stays on the legacy selection path
// until its own trigger/builder lane lands -- named limit,
// never a fake job.
func PilotVariants() []Variant {
	return append(NmapVariants(), NaabuVariants()...)
}
