package browser

import (
	"context"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/sessions"
)

func authTestSession() sessions.Session {
	return sessions.Session{
		Role:   "test-a",
		Target: "example.test",
		Cookies: []sessions.Cookie{
			{Name: "sid", Value: "own-secret", Domain: "example.test", Path: "/", HTTPOnly: true},
			{Name: "other", Value: "nope", Domain: "other.test", Path: "/"},
		},
		Headers: map[string]string{"Authorization": "Bearer own-token"},
	}
}

func TestNewAuthPlanGuards(t *testing.T) {
	scope := testScope("example.test")
	sess := authTestSession()
	bases := []string{"https://example.test/"}

	if _, err := NewAuthPlan(sess, scope, bases, false, false); err == nil ||
		!strings.Contains(err.Error(), "own-account") {
		t.Fatalf("no attestation must refuse: %v", err)
	}
	plan, err := NewAuthPlan(sess, scope, bases, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Cookies) != 1 || plan.Cookies[0].Name != "sid" {
		t.Fatalf("domain filtering failed: %+v", plan.Cookies)
	}
	if plan.Headers["Authorization"] == "" || plan.HeadersWithheld {
		t.Fatalf("single-host Bearer must be kept: %+v", plan)
	}
	if strings.Contains(plan.Summary(), "own-secret") || strings.Contains(plan.Summary(), "own-token") {
		t.Fatal("summary leaks secret values")
	}
	// Cross-target base refused.
	if _, err := NewAuthPlan(sess, &core.Scope{
		Target: "example.test", InScope: []string{"other.test"},
		AllowedMethods: []string{"GET"},
	}, []string{"https://other.test/"}, true, false); err == nil {
		t.Fatal("cross-target injection must refuse")
	}
	// Unbound session needs explicit allowUnbound.
	unbound := sess
	unbound.Target = ""
	if _, err := NewAuthPlan(unbound, scope, bases, true, false); err == nil {
		t.Fatal("unbound session must refuse without allowUnbound")
	}
	plan2, err := NewAuthPlan(unbound, scope, bases, true, true)
	if err != nil {
		t.Fatal(err)
	}
	// Unbound: Bearer withheld (CDP headers ride everywhere).
	if !plan2.HeadersWithheld || len(plan2.Headers) != 0 {
		t.Fatalf("unbound Bearer must be withheld: %+v", plan2)
	}
	// Empty session (sessions=0 reality) refuses honestly.
	empty := sessions.Session{Role: "test-a", Target: "example.test"}
	if _, err := NewAuthPlan(empty, scope, bases, true, false); err == nil {
		t.Fatal("empty session must refuse")
	}
}

type authMockDriver struct {
	*MockDriver
	cookies []AuthCookie
	headers map[string]string
}

func (d *authMockDriver) SetAuthCookies(ctx context.Context, cookies []AuthCookie) error {
	d.cookies = cookies
	return nil
}
func (d *authMockDriver) SetExtraHeaders(ctx context.Context, headers map[string]string) error {
	d.headers = headers
	return nil
}

// Authenticated crawl: injection happens, result is role-tagged
// with distinct endpoint keys (param names, no values), and the
// A/B diff seeds IDOR surface.
func TestAuthCrawlInjectsAndTags(t *testing.T) {
	scope := testScope("example.test")
	plan, err := NewAuthPlan(authTestSession(), scope,
		[]string{"https://example.test/"}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	m := &authMockDriver{MockDriver: NewMockDriver()}
	w, _ := testWriter(t, "authlaneB")
	c := NewCrawler(m, scope, w, CrawlOptions{
		Bases: []string{"https://example.test/"}, Depth: 0, Auth: plan,
	})
	m.EmitNetwork(NetworkEvent{
		CDPRequestID: "1", Method: "GET",
		URL:          "https://example.test/api/orders?orderId=42",
		ResourceType: "xhr",
	})
	m.EmitNetwork(NetworkEvent{
		CDPRequestID: "2", Method: "GET",
		URL:          "https://example.test/api/orders?orderId=43",
		ResourceType: "xhr",
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.cookies) != 1 || m.headers["Authorization"] == "" {
		t.Fatalf("injection missing: cookies=%v headers=%v", m.cookies, m.headers)
	}
	if res.AuthRole != "test-a" {
		t.Fatalf("AuthRole=%q", res.AuthRole)
	}
	if len(res.Endpoints) != 1 ||
		res.Endpoints[0] != "GET example.test/api/orders?orderId" {
		t.Fatalf("distinct endpoints=%v (values must not appear)", res.Endpoints)
	}
	onlyA, _, _ := DiffAuthSurface(res.Endpoints,
		[]string{"GET example.test/api/me"})
	if len(onlyA) != 1 {
		t.Fatalf("onlyA=%v", onlyA)
	}
}

// A driver without injection capability fails closed: no
// unauthenticated crawl under an auth label.
func TestAuthCrawlFailClosedDriver(t *testing.T) {
	scope := testScope("example.test")
	plan, err := NewAuthPlan(authTestSession(), scope,
		[]string{"https://example.test/"}, true, false)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := testWriter(t, "authlaneB2")
	c := NewCrawler(NewMockDriver(), scope, w, CrawlOptions{
		Bases: []string{"https://example.test/"}, Depth: 0, Auth: plan,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.Crawl(ctx); err == nil ||
		!strings.Contains(err.Error(), "cannot inject") {
		t.Fatalf("want fail-closed injection error, got %v", err)
	}
}
