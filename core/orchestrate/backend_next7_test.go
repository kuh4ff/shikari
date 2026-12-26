package orchestrate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Union Count must be distinct merged results, not the sum of
// per-source counts (duplicates deduped in State).
func TestNext7UnionCountDistinct(t *testing.T) {
	mk := func(names ...string) Runner {
		return func(ctx context.Context, st *State) (*StepOutput, error) {
			return &StepOutput{Count: len(names), Subdomains: names, Note: names[0]}, nil
		}
	}
	d := &DAG{Steps: []*Step{{ID: StepSubdomains, Outputs: []string{KeySubdomains}, Required: true,
		Primary: mk("example.com", "a.example.com"),
		Union: []NamedRunner{
			{Name: "amass", Run: mk("example.com", "b.example.com")},
			{Name: "assetfinder", Run: mk("c.example.com")},
		},
		Timeout: time.Second}}}
	res := d.Run(context.Background(), NewState("example.com", "https://example.com"))
	if len(res.State.Subdomains) != 4 {
		t.Fatalf("distinct=%v want 4", res.State.Subdomains)
	}
	if res.Steps[0].Count != 4 {
		t.Fatalf("Count=%d want 4 distinct (not 5 summed)", res.Steps[0].Count)
	}
}

// Primary error + union success: step is OK but the primary
// failure must be named in the note, never hidden.
func TestNext7UnionSuccessNamesPrimaryFailure(t *testing.T) {
	d := &DAG{Sleep: func(time.Duration) {}, Steps: []*Step{{ID: StepSubdomains, Outputs: []string{KeySubdomains}, Required: true,
		Primary: func(ctx context.Context, st *State) (*StepOutput, error) {
			return nil, errors.New("primary boom")
		},
		Union: []NamedRunner{{Name: "amass", Run: func(ctx context.Context, st *State) (*StepOutput, error) {
			return &StepOutput{Count: 1, Subdomains: []string{"a.example.com"}, Note: "amass ok"}, nil
		}}},
		MaxRetries: 1, Timeout: time.Second}}}
	res := d.Run(context.Background(), NewState("example.com", "https://example.com"))
	if res.Steps[0].Status != StatusOK {
		t.Fatalf("status=%s want ok via union", res.Steps[0].Status)
	}
	if !strings.Contains(res.Steps[0].Note, "primary") || !strings.Contains(res.Steps[0].Note, "boom") {
		t.Fatalf("note=%q must name primary failure", res.Steps[0].Note)
	}
}

// Clean hunt: hunters ran, found 0 candidates. Validate and
// report must still run (report is the deliverable); 0 findings
// is a result, not missing input. Adapters declare EmptyOK.
func TestNext7CleanHuntStillReports(t *testing.T) {
	ran := map[StepID]bool{}
	mk := func(id StepID, out *StepOutput) Runner {
		return func(ctx context.Context, st *State) (*StepOutput, error) {
			ran[id] = true
			return out, nil
		}
	}
	d := &DAG{Steps: []*Step{
		{ID: StepSubdomains, Outputs: []string{KeySubdomains}, Required: true, Timeout: time.Second,
			Primary: mk(StepSubdomains, &StepOutput{Count: 1, Subdomains: []string{"example.com"}})},
		{ID: StepLiveHosts, Inputs: []string{KeySubdomains}, Outputs: []string{KeyLiveHosts}, Required: true, Timeout: time.Second,
			Primary: mk(StepLiveHosts, &StepOutput{Count: 1, LiveHosts: []string{"example.com"}})},
		{ID: StepPorts, Inputs: []string{KeyLiveHosts}, Outputs: []string{KeyPorts}, Timeout: time.Second,
			Primary: mk(StepPorts, &StepOutput{Count: 0, EmptyOK: true})},
		{ID: StepCrawl, Inputs: []string{KeyLiveHosts}, Outputs: []string{KeyURLs}, Required: true, Timeout: time.Second,
			Primary: mk(StepCrawl, &StepOutput{Count: 1, URLs: []string{"https://example.com/"}})},
		{ID: StepEndpoints, Inputs: []string{KeyLiveHosts}, Outputs: []string{KeyEndpoints}, Required: true, Timeout: time.Second,
			Primary: mk(StepEndpoints, &StepOutput{Count: 1, Endpoints: []string{"https://example.com/"}})},
		{ID: StepFingerprint, Inputs: []string{KeyLiveHosts}, Outputs: []string{KeyFingerprint}, Timeout: time.Second,
			Primary: mk(StepFingerprint, &StepOutput{Count: 0, EmptyOK: true})},
		{ID: StepTargetType, Inputs: []string{KeyEndpoints}, Outputs: []string{KeyTargetType}, Timeout: time.Second,
			Primary: mk(StepTargetType, &StepOutput{Count: 0, EmptyOK: true})},
		{ID: StepHunters, Inputs: []string{KeyEndpoints}, Outputs: []string{KeyCandidates}, Timeout: time.Second,
			Primary: mk(StepHunters, &StepOutput{Count: 0, Candidates: 0, EmptyOK: true, Note: "hunters ran: 0 candidates"})},
		{ID: StepValidate, Inputs: []string{KeyCandidates}, Outputs: []string{KeyConfirmed}, Timeout: time.Second,
			Primary: mk(StepValidate, &StepOutput{Count: 0, Confirmed: 0, EmptyOK: true, Note: "validate ran: 0 confirmed"})},
		{ID: StepReport, Inputs: []string{KeyCandidates}, Outputs: []string{KeyReport}, Timeout: time.Second,
			Primary: mk(StepReport, &StepOutput{Count: 1, EmptyOK: true, Note: "report written"})},
	}}
	res := d.Run(context.Background(), NewState("example.com", "https://example.com"))
	if !ran[StepValidate] || !ran[StepReport] {
		t.Fatalf("clean hunt: validate ran=%v report ran=%v steps=%+v", ran[StepValidate], ran[StepReport], res.Steps)
	}
	if !res.OK {
		t.Fatalf("clean hunt must be OK, err=%q steps=%+v", res.Err, res.Steps)
	}
	for _, s := range res.Steps {
		if s.Status == StatusSkipped {
			t.Fatalf("step %s skipped on clean hunt: %s", s.ID, s.Reason)
		}
	}
	if steps, _ := res.NeedsRerun(); len(steps) != 0 {
		t.Fatalf("clean hunt NeedsRerun=%v want none", steps)
	}
}
