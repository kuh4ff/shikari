package multiflow

// Derived chain signals (pipeline lane, 25 Dec 2026): the
// last two producer-less trigger kinds in the variant table,
// port.changed and run.degraded, both consumed only by
// nmap.verify-recheck. Until now that variant could never
// mint: no producer emitted either kind (lane3 named both
// signal-producer-missing), so a changed port set between
// checkpoints and a degraded first port run both ended the
// chain silently.
//
//   - port.changed: the worklist remembers the last
//     aggregate port.open set per target (scope=host, not
//     the web=nonstandard subset, not per-port provenance).
//     A later aggregate set for the same target that differs
//     mints port.changed{ports=<symmetric difference csv>,
//     prev_ports, new_ports} -- the changed-port argv input
//     verify-recheck builds -p from. The first set is the
//     baseline and mints nothing; an identical re-seed mints
//     nothing. This covers checkpoint re-seed (prior set
//     seeded, new set produced) and same-run producer
//     disagreement (naabu vs nmap aggregate) alike.
//   - run.degraded: a port-producer job (variant Produces
//     port.open / service.identified) that ends Err, or ran
//     with Result.Degraded set (partial/timeout output whose
//     signals still feed the worklist), mints
//     run.degraded{flow, tool, reason, ports?}. One retry
//     only: a job itself triggered by run.degraded or
//     port.changed never re-mints it, so verify-recheck
//     cannot loop. Blocked jobs launched nothing and mint
//     nothing. Non-port jobs mint nothing -- a katana parse
//     failure is not a port fact and must not spam an nmap
//     recheck on a URL target.
//
// Gate semantics untouched: derived signals only create jobs;
// every gate/budget/dedup check still applies to them.

import (
	"sort"
	"strconv"
	"strings"
)

// derivePortChanged inspects one incoming signal; for an
// aggregate port.open whose set differs from the remembered
// set for that target it returns the port.changed signal to
// enqueue (nil otherwise) and updates the remembered set.
func (w *Worklist) derivePortChanged(s Signal) *Signal {
	if s.Kind != "port.open" || s.Attrs["scope"] == "port" ||
		s.Attrs["web"] == "nonstandard" {
		return nil
	}
	ports := normalisePortsCSV(s.Attrs["ports"])
	if ports == "" || s.Target == "" {
		return nil
	}
	if w.portSets == nil {
		w.portSets = make(map[string]string)
	}
	prev, had := w.portSets[s.Target]
	w.portSets[s.Target] = ports
	if !had || prev == ports {
		return nil
	}
	changed := portsSymDiff(prev, ports)
	if changed == "" {
		return nil
	}
	return &Signal{
		Kind:        "port.changed",
		Target:      s.Target,
		Fingerprint: Fingerprint(s.Target, "port.changed", prev, ports),
		Attrs: map[string]string{
			"ports": changed, "prev_ports": prev,
			"new_ports": ports, "host": s.Target,
		},
		SourceJob: s.SourceJob,
	}
}

// deriveRunDegraded mints run.degraded for a failed or
// partial port-producer job, or nil when the job is not a
// port producer or is itself the recheck retry.
func deriveRunDegraded(job Job, v Variant, reason string) *Signal {
	if job.TriggerKind == "run.degraded" || job.TriggerKind == "port.changed" {
		return nil
	}
	portProducer := false
	for _, p := range v.Produces {
		if p == "port.open" || p == "service.identified" {
			portProducer = true
		}
	}
	if !portProducer {
		return nil
	}
	if len(reason) > 160 {
		reason = reason[:160]
	}
	attrs := map[string]string{
		"flow": job.FlowID, "tool": job.Tool,
		"reason": reason, "host": job.Target,
	}
	if p := normalisePortsCSV(job.Attrs["ports"]); p != "" {
		attrs["ports"] = p
	}
	return &Signal{
		Kind:        "run.degraded",
		Target:      job.Target,
		Fingerprint: Fingerprint(job.Target, "run.degraded", job.FlowID, attrs["ports"]),
		Attrs:       attrs,
		SourceJob:   job.ID(),
	}
}

func normalisePortsCSV(csv string) string {
	seen := map[int]bool{}
	var ports []int
	for _, part := range strings.Split(csv, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 1 || n > 65535 || seen[n] {
			continue
		}
		seen[n] = true
		ports = append(ports, n)
	}
	if len(ports) == 0 {
		return ""
	}
	sort.Ints(ports)
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

func portsSymDiff(a, b string) string {
	set := map[string]int{}
	for _, p := range strings.Split(a, ",") {
		set[p]++
	}
	for _, p := range strings.Split(b, ",") {
		set[p]--
	}
	var diff []int
	for p, n := range set {
		if n != 0 {
			if v, err := strconv.Atoi(p); err == nil {
				diff = append(diff, v)
			}
		}
	}
	sort.Ints(diff)
	parts := make([]string, len(diff))
	for i, p := range diff {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}
