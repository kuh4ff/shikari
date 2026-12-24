package selfheal

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Proposal + permission gate (plan/63 §3).
//
// With AI ON the planner may research an error ONLINE (web
// search via browser.search for the error text) and PROPOSE a
// fix. This file is the proposal path only:
//
//   - ResearchQueries builds the search queries from the
//     failure (the planner runs them; this package makes no
//     network calls and no live model calls).
//   - NewProposal builds the proposal struct with source URLs
//     the research returned.
//   - Gate enforces the permission rule: a proposal is
//     IMPLEMENTED only with the user's explicit permission for
//     THAT fix. Default is deny. There is no auto-implementation
//     path anywhere in this package — Apply refuses unless the
//     exact proposal ID was explicitly granted.
//
// A proposal is never executed by this package itself: Apply
// runs a caller-supplied function only after the gate opened,
// so the blast radius of any fix stays with the caller that
// owns the code being changed.

// Source is one research citation behind a proposal.
type Source struct {
	URL   string `json:"url"`
	Title string `json:"title"`
}

// Proposal is a researched fix for one failure, awaiting the
// user's explicit permission. It is advisory text only —
// applying it is a separate, gated step.
type Proposal struct {
	ID        string    `json:"id"` // e.g. "selfheal-katana-zero-urls-1"
	Failure   Mode      `json:"failure"`
	Title     string    `json:"title"`
	Summary   string    `json:"summary"`
	Steps     []string  `json:"steps"`   // concrete implementation steps, in order
	Sources   []Source  `json:"sources"` // research citations (URLs the planner verified)
	Risk      string    `json:"risk"`    // what could go wrong if applied
	Queries   []string  `json:"queries"` // the searches that produced the sources
	CreatedAt time.Time `json:"created_at"`
	// RequiresApproval is always true: no proposal in this
	// package is ever auto-applied.
	RequiresApproval bool `json:"requires_approval"`
}

// ResearchQueries builds the web-search queries the planner
// runs (via browser.search) for a failure. The queries name
// the error text, never any secret, cookie or key.
func ResearchQueries(failure Mode, errorText string) []string {
	err := strings.TrimSpace(Redact(errorText))
	if len(err) > 120 {
		err = err[:120]
	}
	switch failure {
	case KatanaZeroURLs:
		return []string{
			"katana crawler returns 0 URLs JavaScript SPA no links ProjectDiscovery",
			"katana -headless -jc JavaScript endpoint discovery SPA",
		}
	case SentryTokenDiff, UnstableBaseline:
		return []string{
			"Sentry sentry-trace baggage header per-request random value breaks response diff comparison",
			"normalize volatile tokens before diffing HTTP responses sentry-trace UUID",
		}
	case AIGatewayBlocked:
		return []string{
			"OpenAI Responses API HTTP 403 client_not_allowed gateway blocked",
			"AI gateway 403 fallback to rule engine without retry",
		}
	case ToolBinaryMissing:
		return []string{
			"Go exec.LookPath binary not found bundled fallback PATH resolution",
		}
	case VendorRootWrong:
		return []string{
			"payload vendor root path resolution parent directory bug Go filepath",
		}
	case SBOMClobber:
		return []string{
			"CycloneDX SBOM merge existing components instead of overwrite Go",
		}
	case CookieExpired:
		return []string{
			"session cookie expired re-prompt fresh cookie CLI 401 403 live check",
		}
	case ErrorStatusAsDiff:
		return []string{
			"Cloudflare 530 forged Host header virtual host false positive error status",
		}
	case SPAShellConfirm:
		return []string{
			"SPA shell guest 200 false positive authenticated page detection JavaScript shell",
		}
	default:
		if err == "" {
			return []string{string(failure) + " shikari failure fix"}
		}
		return []string{err + " fix"}
	}
}

// NewProposal builds a proposal from research results. sources
// must be URLs the planner actually verified (from the search
// results); an empty source list means "no research found —
// proposal is ungrounded" and the proposal says so in Risk.
func NewProposal(failure Mode, title, summary string, steps []string, sources []Source, queries []string) Proposal {
	risk := "Low: advisory text only; applying it changes tool behaviour, so it needs the user's explicit go-ahead for this fix."
	if len(sources) == 0 {
		risk = "UNGROUNDED: no research source verified this fix — do not apply without the user checking the steps first."
	}
	return Proposal{
		ID:               fmt.Sprintf("selfheal-%s-1", failure),
		Failure:          failure,
		Title:            title,
		Summary:          Redact(summary),
		Steps:            redactAll(steps),
		Sources:          sources,
		Risk:             risk,
		Queries:          queries,
		CreatedAt:        time.Now().UTC(),
		RequiresApproval: true,
	}
}

func redactAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, Redact(s))
	}
	return out
}

// ErrNotApproved is returned by Gate.Apply when the proposal
// was never explicitly granted. Default deny: silence is not
// permission, and a grant for one proposal never covers another.
var ErrNotApproved = errors.New("selfheal: proposal not approved — explicit user permission for this fix is required before it may be applied")

// ErrGrantNeedsExplicit is returned by Gate.Grant when the
// caller did not pass explicit=true.
var ErrGrantNeedsExplicit = errors.New("selfheal: grant requires explicit=true — a blanket or implied approval never opens the gate")

// Approval records one explicit grant.
type Approval struct {
	ProposalID string    `json:"proposal_id"`
	Approver   string    `json:"approver"` // who granted it, e.g. "user"
	Note       string    `json:"note"`     // the user's exact words, redacted
	GrantedAt  time.Time `json:"granted_at"`
}

// Gate is the permission gate for proposals. Zero value is
// usable (deny-all until Grant).
type Gate struct {
	granted map[string]Approval
	denied  map[string]bool
}

// Request records that a proposal is awaiting the user's
// decision and returns the one-line question to ask them.
// It never auto-approves.
func (g *Gate) Request(p Proposal) string {
	return fmt.Sprintf("selfheal proposal %s (%s): %s — apply it? Reply with an explicit yes for this fix, or no. Default is no.", p.ID, p.Failure, p.Title)
}

// Grant opens the gate for exactly one proposal ID, and only
// when explicit is true. A blanket approval, a yes to a
// different fix, or silence never satisfies this.
func (g *Gate) Grant(proposalID, approver, note string, explicit bool) error {
	if !explicit {
		return ErrGrantNeedsExplicit
	}
	if g.granted == nil {
		g.granted = map[string]Approval{}
	}
	g.granted[proposalID] = Approval{ProposalID: proposalID, Approver: approver, Note: Redact(note), GrantedAt: time.Now().UTC()}
	return nil
}

// Deny records an explicit refusal. A denied proposal stays
// denied even if Grant is later called without a fresh explicit
// grant for it — Deny clears any prior grant for the ID.
func (g *Gate) Deny(proposalID string) {
	if g.denied == nil {
		g.denied = map[string]bool{}
	}
	g.denied[proposalID] = true
	delete(g.granted, proposalID)
}

// CanApply reports whether the exact proposal ID holds a live
// explicit grant. Default (no grant): false.
func (g *Gate) CanApply(proposalID string) bool {
	if g == nil || g.granted == nil {
		return false
	}
	if g.denied != nil && g.denied[proposalID] {
		return false
	}
	_, ok := g.granted[proposalID]
	return ok
}

// Apply runs fn — the implementation of the proposal — only
// when the gate holds an explicit grant for proposalID.
// Without one it returns ErrNotApproved and fn never runs.
// A successful apply consumes the grant (one grant == one
// application); re-applying needs a fresh explicit grant.
func (g *Gate) Apply(proposalID string, fn func() error) error {
	if !g.CanApply(proposalID) {
		return ErrNotApproved
	}
	if fn == nil {
		return fmt.Errorf("selfheal: proposal %s approved but no implementation was supplied", proposalID)
	}
	if err := fn(); err != nil {
		return err
	}
	delete(g.granted, proposalID)
	return nil
}
