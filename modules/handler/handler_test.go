package handler

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"github.com/doors-dev/doors-caddy/common"
)

// stubClusterDNS maps the test upstream hostnames to fixed pod IPs so the
// normal-request path resolves deterministically without touching the network.
func stubClusterDNS(t *testing.T) {
	ips := map[string]string{
		"app.example.com":  "10.0.0.5",
		"app2.example.com": "10.0.1.5",
	}
	stubLookup(t, func(_ context.Context, _, host string) ([]netip.Addr, error) {
		ip, ok := ips[host]
		if !ok {
			return nil, fmt.Errorf("no DNS stub for %q", host)
		}
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	})
}

type nextHandler func(http.ResponseWriter, *http.Request) error

func (f nextHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	return f(w, r)
}

var testSecretHex = base64.StdEncoding.EncodeToString([]byte("16-byte-key-here"))

func mustParseAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}

func provisionedModule(t *testing.T, opts ...func(*Module)) *Module {
	t.Helper()
	m := &Module{
		Secret: testSecretHex,
		Upstreams: []*Upstream{
			{CIDR: "10.0.0.0/24", Host: "app.example.com", Port: 8080},
		},
	}
	for _, opt := range opts {
		opt(m)
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	return m
}

func withUpstream(cidr, host string, port int) func(*Module) {
	return func(m *Module) {
		m.Upstreams = append(m.Upstreams, &Upstream{CIDR: cidr, Host: host, Port: port})
	}
}

func withCookieName(name string) func(*Module) {
	return func(m *Module) {
		m.CookieName = name
	}
}

func testRequest(method, path, host string) *http.Request {
	r := httptest.NewRequest(method, path, nil)
	if host != "" {
		r.Host = host
	}
	ctx := context.WithValue(r.Context(), caddyhttp.VarsCtxKey, make(map[string]any))
	r = r.WithContext(ctx)
	return r
}

func getUpstreamsVar(r *http.Request) []*reverseproxy.Upstream {
	return common.GetUpstreams(r)
}

// dials extracts the Dial strings from a slice of upstreams (for diagnostics).
func dials(upstreams []*reverseproxy.Upstream) []string {
	out := make([]string, len(upstreams))
	for i, u := range upstreams {
		out[i] = u.Dial
	}
	return out
}

// assertDials asserts that upstreams dial exactly the given targets, regardless
// of order. Pinning the exact resolved dials (not just the count) makes a
// resolveAll mutation that dialed raw hostnames, or picked the wrong port, fail.
func assertDials(t *testing.T, upstreams []*reverseproxy.Upstream, want ...string) {
	t.Helper()
	got := dials(upstreams)
	if len(got) != len(want) {
		t.Fatalf("expected %d upstreams %v, got %d: %v", len(want), want, len(got), got)
	}
	set := make(map[string]int, len(got))
	for _, d := range got {
		set[d]++
	}
	for _, w := range want {
		if set[w] == 0 {
			t.Errorf("missing expected dial %q; got %v", w, got)
			continue
		}
		set[w]--
	}
}

func TestSystemRequest_ValidToken_MatchingCIDR(t *testing.T) {
	m := provisionedModule(t)
	ip := "10.0.0.5"
	token := m.cipher.Encode(mustParseAddr(ip))
	req := testRequest("GET", "/~/"+token+"/api/data", "example.com")

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler was not called")
	}

	upstreams := getUpstreamsVar(req)
	if len(upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %d", len(upstreams))
	}
	expectedDial := ip + ":8080"
	if upstreams[0].Dial != expectedDial {
		t.Errorf("expected direct-to-pod Dial %q, got %q", expectedDial, upstreams[0].Dial)
	}
}

func TestSystemRequest_InvalidToken(t *testing.T) {
	m := provisionedModule(t)
	req := testRequest("GET", "/~/bad-token/api", "example.com")

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Error("next handler should NOT be called for 410 Gone")
	}
	if rr.Code != http.StatusGone {
		t.Errorf("expected 410 Gone, got %d", rr.Code)
	}
}

func TestSystemRequest_TokenNoCIDRMatch(t *testing.T) {
	m := provisionedModule(t)
	ip := "192.168.1.5"
	token := m.cipher.Encode(mustParseAddr(ip))
	req := testRequest("GET", "/~/"+token+"/api", "example.com")

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Error("next handler should NOT be called for CIDR mismatch")
	}
	if rr.Code != http.StatusGone {
		t.Errorf("expected 410 Gone, got %d", rr.Code)
	}
}

func TestSystemRequest_PathWithRest(t *testing.T) {
	m := provisionedModule(t)
	ip := "10.0.0.99"
	token := m.cipher.Encode(mustParseAddr(ip))
	req := testRequest("GET", "/~/"+token+"/api/v2/resource?q=1", "example.com")

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler should be called")
	}

	upstreams := getUpstreamsVar(req)
	if len(upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %d", len(upstreams))
	}
	expectedDial := ip + ":8080"
	if upstreams[0].Dial != expectedDial {
		t.Errorf("expected Dial %q, got %q", expectedDial, upstreams[0].Dial)
	}
}

func TestNormalRequest_SingleUpstream(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t)
	req := testRequest("GET", "/normal/path", "example.com")

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler not called")
	}

	upstreams := getUpstreamsVar(req)
	if len(upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %d", len(upstreams))
	}
	if upstreams[0].Dial != "10.0.0.5:8080" {
		t.Errorf("expected resolved pod IP 10.0.0.5:8080, got %q", upstreams[0].Dial)
	}
}

// TestNormalRequest_SingleUpstream_IgnoresCookie proves the single-upstream path
// ignores the cookie by construction (setCommonUpstreams takes the len==1 branch
// before ever reading the cookie). The cookie encodes 10.0.0.99 — an IP inside
// the upstream's CIDR but DIFFERENT from what the host resolves to (10.0.0.5).
// The dial must be the HOST's resolved pod (10.0.0.5:8080), not the cookie's IP;
// a mutation that pinned the cookie IP on the single-upstream path would produce
// 10.0.0.99:8080 and fail here.
func TestNormalRequest_SingleUpstream_IgnoresCookie(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t)
	cookieIP := "10.0.0.99" // in 10.0.0.0/24, but not the resolved pod IP
	token := m.cipher.Encode(mustParseAddr(cookieIP))
	req := testRequest("GET", "/normal/path", "example.com")
	req.AddCookie(&http.Cookie{Name: "doors_upstream", Value: token})

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler not called")
	}

	upstreams := getUpstreamsVar(req)
	if len(upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %d", len(upstreams))
	}
	if upstreams[0].Dial != "10.0.0.5:8080" {
		t.Errorf("single upstream must dial the host's resolved pod 10.0.0.5:8080 (not the cookie IP %s), got %q", cookieIP, upstreams[0].Dial)
	}
}

func TestNormalRequest_MultiUpstream_ValidCookie(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t,
		withUpstream("10.0.1.0/24", "app2.example.com", 8081),
		withCookieName("doors_upstream"),
	)
	ip := "10.0.1.5"
	token := m.cipher.Encode(mustParseAddr(ip))
	req := testRequest("GET", "/normal/path", "example.com")
	req.AddCookie(&http.Cookie{Name: "doors_upstream", Value: token})

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler not called")
	}

	upstreams := getUpstreamsVar(req)
	if len(upstreams) != 1 {
		t.Fatalf("expected 1 pinned upstream, got %d", len(upstreams))
	}
	if upstreams[0].Dial != "10.0.1.5:8081" {
		t.Errorf("expected pinned pod 10.0.1.5:8081, got %q", upstreams[0].Dial)
	}
}

func TestNormalRequest_MultiUpstream_NoCookie(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t,
		withUpstream("10.0.1.0/24", "app2.example.com", 8081),
		withCookieName("doors_upstream"),
	)
	req := testRequest("GET", "/normal/path", "example.com")

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler not called")
	}

	// Fall back to ALL upstreams, each dialing its own host's RESOLVED pod IP
	// (not the raw hostname). Pinning the exact dials kills a resolveAll mutation
	// that dialed app.example.com:8080 / app2.example.com:8081.
	upstreams := getUpstreamsVar(req)
	assertDials(t, upstreams, "10.0.0.5:8080", "10.0.1.5:8081")
}

func TestNormalRequest_MultiUpstream_InvalidCookie(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t,
		withUpstream("10.0.1.0/24", "app2.example.com", 8081),
		withCookieName("doors_upstream"),
	)
	req := testRequest("GET", "/normal/path", "example.com")
	req.AddCookie(&http.Cookie{Name: "doors_upstream", Value: "not-a-valid-token"})

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler not called")
	}

	// Undecodable cookie -> fall back to all upstreams, each dialing its host's
	// resolved pod IP.
	upstreams := getUpstreamsVar(req)
	assertDials(t, upstreams, "10.0.0.5:8080", "10.0.1.5:8081")
}

func TestNormalRequest_MultiUpstream_CIDRMismatch(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t,
		withUpstream("10.0.1.0/24", "app2.example.com", 8081),
		withCookieName("doors_upstream"),
	)
	ip := "192.168.1.5"
	token := m.cipher.Encode(mustParseAddr(ip))
	req := testRequest("GET", "/normal/path", "example.com")
	req.AddCookie(&http.Cookie{Name: "doors_upstream", Value: token})

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler not called")
	}

	// Cookie decodes but matches no CIDR -> fall back to all upstreams, each
	// dialing its host's resolved pod IP.
	upstreams := getUpstreamsVar(req)
	assertDials(t, upstreams, "10.0.0.5:8080", "10.0.1.5:8081")
}

// TestNormalRequest_MultiUpstream_CookieMatch_ResolveFails asserts fail-closed
// semantics: when a valid cookie pins the request to a specific upstream whose
// host FAILS DNS resolution, the handler must clear the upstreams (nil) so the
// request 503s. It must NOT fall back to resolveAll / all upstreams, which would
// route the pinned session to a different (or stale, pooled) pod. This fails if
// handler.go's cookie-match resolution error path falls back instead of calling
// SetUpstreams(r, nil).
func TestNormalRequest_MultiUpstream_CookieMatch_ResolveFails(t *testing.T) {
	// First upstream resolves; the second (app2.example.com) errors.
	stubLookup(t, func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "app.example.com" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
		}
		return nil, fmt.Errorf("nxdomain for %q", host)
	})
	m := provisionedModule(t,
		withUpstream("10.0.1.0/24", "app2.example.com", 8081),
		withCookieName("doors_upstream"),
	)
	// Cookie IP lands in the SECOND upstream's CIDR (10.0.1.0/24) — the one that
	// fails DNS.
	token := m.cipher.Encode(mustParseAddr("10.0.1.5"))
	req := testRequest("GET", "/normal/path", "example.com")
	req.AddCookie(&http.Cookie{Name: "doors_upstream", Value: token})

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler not called")
	}

	upstreams := getUpstreamsVar(req)
	if len(upstreams) != 0 {
		t.Fatalf("fail-closed: pinned upstream failed to resolve, expected 0 upstreams (503), got %d: %v",
			len(upstreams), dials(upstreams))
	}
}

// TestSystemRequest_MultiUpstream_PerUpstreamPort proves a system request dials
// the MATCHED upstream's port, not a hard-coded Upstreams[0].Port. The token IP
// lands in the second upstream's CIDR (whose port is 8081), so the dial must be
// <ip>:8081. A mutation pinning Upstreams[0].Port would produce :8080 and fail.
// (The system path uses the token IP directly and does no DNS, so no stub.)
func TestSystemRequest_MultiUpstream_PerUpstreamPort(t *testing.T) {
	m := provisionedModule(t,
		withUpstream("10.0.1.0/24", "app2.example.com", 8081),
		withCookieName("doors_upstream"),
	)
	ip := "10.0.1.7" // inside the second upstream's CIDR (:8081)
	token := m.cipher.Encode(mustParseAddr(ip))
	req := testRequest("GET", "/~/"+token+"/x", "example.com")

	rr := httptest.NewRecorder()
	called := false
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		called = true
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !called {
		t.Fatal("next handler not called")
	}

	upstreams := getUpstreamsVar(req)
	if len(upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %d", len(upstreams))
	}
	if upstreams[0].Dial != "10.0.1.7:8081" {
		t.Errorf("system request must dial the matched upstream's port: expected 10.0.1.7:8081, got %q", upstreams[0].Dial)
	}
}
