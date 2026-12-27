package main

// Multiflow signal producers (audit Step 1, RC-4): payload
// facts, not name+confidence. Every signal below is derived
// from data the hunt already holds -- asset store hosts /
// services / candidates, inventory endpoints, the OAST
// readiness verdict computed at hunt start. Nothing is
// asserted from absence: a signal with no observed fact does
// not exist, and signal kinds with no producer at this layer
// are named signal-producer-missing instead of silently
// skipping their flows forever.

import (
	"sort"
	"strconv"
	"strings"

	"shikari/core/multiflow"
	"shikari/discovery"
)

// multiflowProducerMissing names signal kinds no producer
// can mint yet, plus the conditional producers lane3 added
// (multiflow_signals_lane3.go): ip.resolved is now produced
// from public IPs on in-scope store hosts; file.staged:*
// only from a validated staged-manifest.json; cidr.in-scope
// only from a literal CIDR scope entry. port.changed /
// run.degraded are variant triggers with no producer (prior
// port-set history / core result-shape change needed).
// Named, counted, never faked.
var multiflowProducerMissing = multiflowLane3ProducerMissing

type multiflowFacts struct {
	Inv          discovery.Inventory
	Store        *discovery.AssetStore // may be nil (no store yet)
	OASTReady    bool                  // oast.Valid verdict from cmdHunt
	LiveSessions int
}

var multiflowLoginServices = map[string]bool{
	"ssh": true, "ftp": true, "telnet": true, "rdp": true,
	"smb": true, "mysql": true, "postgres": true,
	"postgresql": true, "mssql": true, "vnc": true,
	"ldap": true, "winrm": true, "redis": true, "mongodb": true,
}

var multiflowSPATech = []string{
	"react", "vue", "angular", "next", "nuxt", "svelte", "ember", "backbone",
}

// multiflowSignals derives payload signals from observed
// facts. In-scope rows only; out-of-scope never mints a
// signal. Fingerprints are input-shaped (host+port set,
// host+port+service+version) so a changed input re-triggers
// and an unchanged one dedups in the worklist.
func multiflowSignals(f multiflowFacts) []multiflow.Signal {
	var sigs []multiflow.Signal
	target := strings.ToLower(strings.TrimSpace(f.Inv.Target))

	// Per-host service rollup from the store.
	type hostFacts struct {
		host     discovery.HostAsset
		services []discovery.ServiceAsset
		scanned  bool // a port scanner source touched this host
	}
	hosts := map[string]*hostFacts{}
	var hostOrder []string
	get := func(name string) *hostFacts {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return nil
		}
		hf, ok := hosts[name]
		if !ok {
			hf = &hostFacts{host: discovery.HostAsset{Name: name, InScope: true}}
			hosts[name] = hf
			hostOrder = append(hostOrder, name)
		}
		return hf
	}
	if f.Store != nil {
		for _, h := range f.Store.Hosts {
			if !h.InScope {
				continue
			}
			hf := get(h.Name)
			hf.host = h
			for _, src := range h.Sources {
				if src == "naabu" || src == "nmap" || src == "naabu-hosts" {
					hf.scanned = true
				}
			}
		}
		for _, sv := range f.Store.Services {
			if !sv.InScope {
				continue
			}
			if hf := get(sv.Host); hf != nil {
				hf.services = append(hf.services, sv)
				hf.scanned = true
			}
		}
	}
	// Inventory target with real endpoints is a live host even
	// before the store carries it.
	nonStatic, _, _ := f.Inv.EndpointCounts()
	if target != "" && nonStatic > 0 {
		hf := get(target)
		hf.host.Live = true
		hf.host.InScope = true
	}
	sort.Strings(hostOrder)

	for _, name := range hostOrder {
		hf := hosts[name]
		// port.open: aggregate per host (exact-port job input)
		// plus per host/port facts (provenance for scripted /
		// verify triggers).
		var tcpPorts []int
		interesting := ""
		for _, sv := range hf.services {
			proto := sv.Proto
			if proto == "" {
				proto = "tcp"
			}
			if proto == "tcp" {
				tcpPorts = append(tcpPorts, sv.Port)
			}
			sigs = append(sigs, multiflow.Signal{
				Kind: "port.open", Target: name,
				Fingerprint: multiflow.Fingerprint(name, proto, strconv.Itoa(sv.Port)),
				Attrs: map[string]string{
					"scope": "port", "port": strconv.Itoa(sv.Port),
					"proto": proto, "service": strings.ToLower(sv.Service),
				},
			})
			if svc := strings.ToLower(strings.TrimSpace(sv.Service)); svc != "" {
				attrs := map[string]string{
					"service": svc, "port": strconv.Itoa(sv.Port),
					"proto": proto, "product": sv.Product, "version": sv.Version,
				}
				if sv.Product != "" && sv.Version == "" {
					attrs["os"] = "ambiguous"
				}
				sigs = append(sigs, multiflow.Signal{
					Kind: "service.identified", Target: name,
					Fingerprint: multiflow.Fingerprint(name, proto, strconv.Itoa(sv.Port), svc, sv.Version),
					Attrs:       attrs,
				})
			}
			if interesting == "" {
				switch {
				case multiflowLoginServices[strings.ToLower(sv.Service)]:
					interesting = "login-service:" + strings.ToLower(sv.Service)
				case !discovery.WebPortSet[sv.Port]:
					interesting = "non-web-port:" + strconv.Itoa(sv.Port)
				}
			}
			// UDP service observed => SRV-class hint is real.
			if proto == "udp" {
				sigs = append(sigs, multiflow.Signal{
					Kind: "dns.srv-hint", Target: name,
					Fingerprint: multiflow.Fingerprint(name, "udp", strconv.Itoa(sv.Port)),
					Attrs:       map[string]string{"hint": "udp-service", "port": strconv.Itoa(sv.Port)},
				})
			}
		}
		if len(tcpPorts) > 0 {
			sort.Ints(tcpPorts)
			parts := make([]string, len(tcpPorts))
			for i, p := range tcpPorts {
				parts[i] = strconv.Itoa(p)
			}
			csv := strings.Join(parts, ",")
			sigs = append(sigs, multiflow.Signal{
				Kind: "port.open", Target: name,
				Fingerprint: multiflow.Fingerprint(name, csv),
				Attrs:       map[string]string{"scope": "host", "ports": csv, "proto": "tcp"},
			})
		}
		// dns.srv-hint from SRV-shaped CNAME targets.
		for _, cn := range hf.host.CNAME {
			lc := strings.ToLower(cn)
			for _, hint := range []string{"_sip", "_xmpp", "_kerberos", "_ldap", "_submission", "sip.", "xmpp."} {
				if strings.Contains(lc, hint) {
					sigs = append(sigs, multiflow.Signal{
						Kind: "dns.srv-hint", Target: name,
						Fingerprint: multiflow.Fingerprint(name, "cname", lc),
						Attrs:       map[string]string{"hint": "cname:" + hint},
					})
					break
				}
			}
		}
		if hf.host.Live {
			naabu := "missing"
			switch {
			case len(hf.services) > 0:
				naabu = "found"
			case hf.scanned:
				naabu = "empty"
			}
			attrs := map[string]string{"live": "true", "naabu": naabu}
			if len(hf.host.Tech) > 0 {
				attrs["tech"] = strings.ToLower(strings.Join(hf.host.Tech, ","))
			}
			sigs = append(sigs, multiflow.Signal{
				Kind: "host.live", Target: name,
				Fingerprint: multiflow.Fingerprint(name, "live", naabu),
				Attrs:       attrs,
			})
			// surface.spa from observed tech fingerprint.
			for _, tech := range hf.host.Tech {
				lt := strings.ToLower(tech)
				for _, spa := range multiflowSPATech {
					if strings.Contains(lt, spa) {
						sigs = append(sigs, multiflow.Signal{
							Kind: "surface.spa", Target: name,
							Fingerprint: multiflow.Fingerprint(name, "spa", lt),
							Attrs:       map[string]string{"tech": lt},
						})
					}
				}
			}
		}
		title := strings.ToLower(hf.host.Title)
		if interesting == "" && (strings.Contains(title, "admin") || strings.Contains(title, "login")) {
			interesting = "title:" + strings.Fields(title)[0]
		}
		if interesting != "" {
			sigs = append(sigs, multiflow.Signal{
				Kind: "host.interesting", Target: name,
				Fingerprint: multiflow.Fingerprint(name, "interesting", interesting),
				Attrs:       map[string]string{"reason": interesting},
			})
		}
	}

	// Inventory-shaped signals on the target host.
	if target != "" {
		jsBundles, routes, spaChunks := 0, 0, 0
		seenChunk := map[string]bool{}
		for _, ep := range f.Inv.Endpoints {
			if spaChunkPath(ep.Path) && !seenChunk[strings.ToLower(ep.Path)] {
				seenChunk[strings.ToLower(ep.Path)] = true
				spaChunks++
			}
			kind := ep.Kind
			if kind == "" {
				kind = discovery.EndpointKind(ep.Path, ep.Protocol)
			}
			if kind == "static" && strings.HasSuffix(strings.ToLower(ep.Path), ".js") {
				jsBundles++
			} else if kind != "static" {
				routes++
			}
		}
		// NEXT27: hashed bundle chunks are SPA evidence even
		// when API routes are many and httpx tech missed the
		// framework (muse.ai-profile twin: 2 chunks, tech
		// only server banner, old shell rule never minted).
		if spaChunks >= 2 {
			sigs = append(sigs, multiflow.Signal{
				Kind: "surface.spa", Target: target,
				Fingerprint: multiflow.Fingerprint(target, "spa-chunks", strconv.Itoa(spaChunks)),
				Attrs:       map[string]string{"via": "hashed-bundle-chunks", "chunks": strconv.Itoa(spaChunks)},
			})
		}
		// SPA shell shape: many bundles, almost no routes.
		if jsBundles >= 5 && routes <= 2 {
			sigs = append(sigs, multiflow.Signal{
				Kind: "surface.spa", Target: target,
				Fingerprint: multiflow.Fingerprint(target, "spa-shell", strconv.Itoa(jsBundles)),
				Attrs:       map[string]string{"js_bundles": strconv.Itoa(jsBundles), "routes": strconv.Itoa(routes)},
			})
		}
		// yield.thin: live surface but crawl found almost
		// nothing -- union/headless variants earn their run.
		liveHosts := 0
		for _, hf := range hosts {
			if hf.host.Live {
				liveHosts++
			}
		}
		if liveHosts > 0 && nonStatic <= 3 {
			sigs = append(sigs, multiflow.Signal{
				Kind: "yield.thin", Target: target,
				Fingerprint: multiflow.Fingerprint(target, "thin", strconv.Itoa(nonStatic), strconv.Itoa(liveHosts)),
				Attrs: map[string]string{
					"endpoints":  strconv.Itoa(nonStatic),
					"live_hosts": strconv.Itoa(liveHosts),
				},
			})
		}
		if f.OASTReady {
			sigs = append(sigs, multiflow.Signal{
				Kind: "oast.ready", Target: target,
				Fingerprint: multiflow.Fingerprint(target, "oast-ready"),
				Attrs:       map[string]string{"ready": "true"},
			})
		}
		if f.LiveSessions > 0 {
			sigs = append(sigs, multiflow.Signal{
				Kind: "session.own", Target: target,
				Fingerprint: multiflow.Fingerprint(target, "sessions", strconv.Itoa(f.LiveSessions)),
				Attrs:       map[string]string{"sessions": strconv.Itoa(f.LiveSessions)},
			})
		}
	}

	// endpoint.reflecting from candidate classes the hunt
	// actually produced (xss/reflection candidates). No
	// candidate, no signal -- reflection is never assumed.
	if f.Store != nil {
		for _, cd := range f.Store.Candidates {
			if !cd.InScope {
				continue
			}
			class := strings.ToLower(strings.TrimSpace(cd.Class))
			if strings.Contains(class, "xss") || strings.Contains(class, "reflect") {
				host := strings.ToLower(strings.TrimSpace(cd.Host))
				if host == "" {
					host = target
				}
				if host == "" {
					continue
				}
				sigs = append(sigs, multiflow.Signal{
					Kind: "endpoint.reflecting", Target: host,
					Fingerprint: multiflow.Fingerprint(host, class, cd.Value),
					Attrs:       map[string]string{"class": class, "value": cd.Value},
				})
			}
		}
	}
	return sigs
}

// multiflowSignalKinds counts distinct signal kinds produced,
// for the checkpoint summary line (distinct, deduped).
func multiflowSignalKinds(sigs []multiflow.Signal) map[string]int {
	out := map[string]int{}
	for _, s := range sigs {
		out[s.Kind]++
	}
	return out
}
