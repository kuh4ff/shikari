package discovery

// Wave9 Phase 5 (user order 03:19 IST): every live in-scope
// subdomain is full hunt surface — crawl + endpoint/param
// discovery + hunter chains per host, tech-based routing,
// prioritisation, per-host budgets under the one global rate
// limiter, cross-host template dedup (same app on 10 hosts is
// not blindly tested 10x, but per-host authz/IDOR is still
// checked), strict scope guard, mid-hunt subdomain auto-queue.
//
// Scope rules are non-negotiable: wildcard in-scope only;
// apex-only scope stays apex-only; out-of-scope subdomains are
// listed, never queued, never tested.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"shikari/core"
)

// HostPlan is one live in-scope host's hunt plan.
type HostPlan struct {
	Host        string
	Priority    int
	Reasons     []string
	Budget      int    // requests allocated under global budget
	TemplateKey string // cross-host dedup fingerprint
	Mode        string // full | dedup-reduced (authz/idor+config still checked)
	Routes      []string
}

// MultiHostPlan is the whole surface plan + honest exclusions.
type MultiHostPlan struct {
	Hosts       []HostPlan
	OutOfScope  []string // listed, never tested
	NotLive     []string
	TotalBudget int
	GlobalRate  int
}

var priorityNames = map[string]int{
	"admin": 50, "api": 45, "dev": 40, "staging": 40, "stage": 38,
	"test": 35, "portal": 35, "vpn": 35, "jenkins": 45, "gitlab": 45,
	"internal": 45, "auth": 45, "login": 40, "dashboard": 40,
	"app": 30, "beta": 30, "uat": 35, "qa": 30, "old": 25,
	"backup": 35, "db": 40, "mail": 15, "www": 10,
}

// HostPriority scores a host for hunt order: naming, tech,
// response behaviour. Higher hunts first.
func HostPriority(h HostAsset) (int, []string) {
	score := 0
	var reasons []string
	label := strings.Split(h.Name, ".")[0]
	if p, ok := priorityNames[label]; ok {
		score += p
		reasons = append(reasons, "name:"+label)
	}
	for _, part := range strings.Split(h.Name, ".") {
		if p, ok := priorityNames[part]; ok && part != label {
			score += p / 2
			reasons = append(reasons, "name-part:"+part)
		}
	}
	tech := strings.ToLower(strings.Join(h.Tech, " "))
	for _, t := range []string{"wordpress", "jenkins", "gitlab", "tomcat", "graphql", "php", "next.js", "spring", "laravel", "django"} {
		if strings.Contains(tech, t) {
			score += 15
			reasons = append(reasons, "tech:"+t)
		}
	}
	if h.Status >= 200 && h.Status < 300 {
		score += 10
		reasons = append(reasons, fmt.Sprintf("status:%d", h.Status))
	} else if h.Status == 401 || h.Status == 403 {
		score += 12
		reasons = append(reasons, fmt.Sprintf("auth-wall:%d", h.Status))
	}
	if len(h.CNAME) > 0 {
		score += 8
		reasons = append(reasons, "cname:takeover-check")
	}
	if h.Live {
		score += 5
	}
	return score, reasons
}

// TemplateKey fingerprints an app instance for cross-host dedup:
// tech + title + sorted endpoint path templates for the host.
// Same key on 10 hosts = same app; full hunt once, reduced
// (authz/IDOR + config) on the rest — never zero on the rest.
func TemplateKey(h HostAsset, endpoints []Endpoint) string {
	var paths []string
	for _, ep := range endpoints {
		if strings.EqualFold(ep.Subdomain, h.Name) {
			paths = append(paths, ep.Method+" "+ep.Path)
		}
	}
	sort.Strings(paths)
	tech := append([]string{}, h.Tech...)
	sort.Strings(tech)
	raw := strings.ToLower(strings.Join(tech, ",")) + "|" +
		strings.ToLower(strings.TrimSpace(h.Title)) + "|" +
		strings.Join(paths, ",")
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:16]
}

// PlanMultiHost builds the per-host hunt plan from the asset
// store. totalBudget is the global request budget (limiter rate
// x hunt seconds); allocation is priority-weighted with a floor
// so no live host starves and a cap so no host hammers.
func PlanMultiHost(st *AssetStore, s *core.Scope, totalBudget, globalRate int) MultiHostPlan {
	plan := MultiHostPlan{TotalBudget: totalBudget, GlobalRate: globalRate}
	type scored struct {
		h       HostAsset
		pri     int
		reasons []string
	}
	var live []scored
	for _, h := range st.Hosts {
		if s == nil || !s.HostAllowed(h.Name) {
			plan.OutOfScope = append(plan.OutOfScope, h.Name)
			continue
		}
		if !h.Live {
			plan.NotLive = append(plan.NotLive, h.Name)
			continue
		}
		pri, reasons := HostPriority(h)
		live = append(live, scored{h, pri, reasons})
	}
	sort.Slice(live, func(i, j int) bool {
		if live[i].pri != live[j].pri {
			return live[i].pri > live[j].pri
		}
		return live[i].h.Name < live[j].h.Name
	})
	sort.Strings(plan.OutOfScope)
	sort.Strings(plan.NotLive)
	if len(live) == 0 || totalBudget <= 0 {
		for _, sc := range live {
			plan.Hosts = append(plan.Hosts, HostPlan{
				Host: sc.h.Name, Priority: sc.pri, Reasons: sc.reasons,
				TemplateKey: TemplateKey(sc.h, st.Endpoints), Mode: "full",
				Routes: TechRoutes(sc.h.Tech, sc.h.CNAME),
			})
		}
		return plan
	}
	// priority-weighted allocation with floor + cap
	weights := make([]int, len(live))
	totalW := 0
	for i, sc := range live {
		weights[i] = 10 + sc.pri
		totalW += weights[i]
	}
	floor := totalBudget / (len(live) * 4)
	if floor < 1 {
		floor = 1
	}
	capPer := totalBudget / 2
	if len(live) == 1 {
		capPer = totalBudget
	}
	allocated := 0
	seenTemplate := map[string]string{}
	for i, sc := range live {
		budget := totalBudget * weights[i] / totalW
		if budget < floor {
			budget = floor
		}
		if budget > capPer {
			budget = capPer
		}
		if allocated+budget > totalBudget {
			budget = totalBudget - allocated
		}
		if budget < 0 {
			budget = 0
		}
		allocated += budget
		tk := TemplateKey(sc.h, st.Endpoints)
		mode := "full"
		reasons := append([]string{}, sc.reasons...)
		if first, dup := seenTemplate[tk]; dup {
			mode = "dedup-reduced"
			reasons = append(reasons, "same-template-as:"+first+" (authz/idor+config still checked)")
		} else {
			seenTemplate[tk] = sc.h.Name
		}
		plan.Hosts = append(plan.Hosts, HostPlan{
			Host: sc.h.Name, Priority: sc.pri, Reasons: reasons,
			Budget: budget, TemplateKey: tk, Mode: mode,
			Routes: append([]string{"crawl", "endpoint-discovery", "hunter-chains"},
				TechRoutes(sc.h.Tech, sc.h.CNAME)...),
		})
	}
	return plan
}

// QueueNewHost auto-queues a mid-hunt discovered subdomain:
// in-scope + live only, deduped, inserted by priority. Returns
// queued=false with reason for OOS/not-live/duplicate — OOS is
// listed in the plan, never tested.
func (p *MultiHostPlan) QueueNewHost(h HostAsset, s *core.Scope, endpoints []Endpoint) (bool, string) {
	if s == nil || !s.HostAllowed(h.Name) {
		p.OutOfScope = appendUniqueStr(p.OutOfScope, h.Name)
		sort.Strings(p.OutOfScope)
		return false, "out-of-scope: listed, never tested"
	}
	if !h.Live {
		p.NotLive = appendUniqueStr(p.NotLive, h.Name)
		return false, "not-live"
	}
	for _, hp := range p.Hosts {
		if strings.EqualFold(hp.Host, h.Name) {
			return false, "duplicate: already queued"
		}
	}
	pri, reasons := HostPriority(h)
	hp := HostPlan{Host: h.Name, Priority: pri, Reasons: reasons,
		TemplateKey: TemplateKey(h, endpoints), Mode: "full",
		Routes: append([]string{"crawl", "endpoint-discovery", "hunter-chains"},
			TechRoutes(h.Tech, h.CNAME)...)}
	// budget: floor share carved from total (never exceeds global)
	if p.TotalBudget > 0 {
		hp.Budget = p.TotalBudget / (len(p.Hosts) + 1) / 2
		if hp.Budget < 1 {
			hp.Budget = 1
		}
	}
	// dedup mode if template already hunted
	for _, existing := range p.Hosts {
		if existing.TemplateKey == hp.TemplateKey {
			hp.Mode = "dedup-reduced"
			hp.Reasons = append(hp.Reasons, "same-template-as:"+existing.Host+" (authz/idor+config still checked)")
			break
		}
	}
	idx := sort.Search(len(p.Hosts), func(i int) bool {
		return p.Hosts[i].Priority < pri
	})
	p.Hosts = append(p.Hosts, HostPlan{})
	copy(p.Hosts[idx+1:], p.Hosts[idx:])
	p.Hosts[idx] = hp
	return true, "queued"
}

func appendUniqueStr(s []string, v string) []string {
	for _, x := range s {
		if strings.EqualFold(x, v) {
			return s
		}
	}
	return append(s, v)
}

// RenderMultiHostGrid renders the TUI per-subdomain progress
// grid: host, priority, mode, budget, routes; OOS listed last
// as never-tested. progress maps host -> state label.
func RenderMultiHostGrid(plan MultiHostPlan, progress map[string]string) []string {
	lines := []string{fmt.Sprintf("subdomain hunt surface: %d live in-scope hosts, global budget %d req @ %d/s, %d out-of-scope (never tested)",
		len(plan.Hosts), plan.TotalBudget, plan.GlobalRate, len(plan.OutOfScope))}
	for _, hp := range plan.Hosts {
		state := progress[hp.Host]
		if state == "" {
			state = "queued"
		}
		lines = append(lines, fmt.Sprintf("%-32s pri=%-3d %-14s budget=%-5d [%s] %s",
			hp.Host, hp.Priority, hp.Mode, hp.Budget, state, strings.Join(hp.Routes, ",")))
	}
	for _, oos := range plan.OutOfScope {
		lines = append(lines, fmt.Sprintf("%-32s OUT-OF-SCOPE listed, never tested", oos))
	}
	return lines
}
