package handler

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"syscall"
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

// dialFailure is the error reverse_proxy returns when it cannot reach any
// upstream: a HandlerError wrapping the connection error.
func dialFailure() error {
	return caddyhttp.Error(http.StatusBadGateway, &net.OpError{
		Op:   "dial",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 8080},
		Err:  syscall.ECONNREFUSED,
	})
}

func systemRequest(t *testing.T, m *Module, ip string) *http.Request {
	t.Helper()
	return testRequest("GET", "/~/"+m.cipher.Encode(mustParseAddr(ip))+"/api", "example.com")
}

func TestSystemRequest_DeadPod_Gone(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		return dialFailure()
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rr.Code != http.StatusGone {
		t.Errorf("expected 410 Gone for an unreachable pinned pod, got %d", rr.Code)
	}
}

func TestSystemRequest_DeadPod_AfterWrite_NotRewritten(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("streamed"))
		return dialFailure()
	}))
	if err == nil {
		t.Fatal("expected the error to pass through once the response has started")
	}
	if rr.Code != http.StatusOK {
		t.Errorf("expected the already-sent 200 to stand, got %d", rr.Code)
	}
	if rr.Body.String() != "streamed" {
		t.Errorf("expected the streamed body to survive, got %q", rr.Body.String())
	}
}

func TestSystemRequest_ClientCancelled_NotGone(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		return caddyhttp.Error(http.StatusBadGateway, &net.OpError{
			Op: "dial", Net: "tcp", Err: context.Canceled,
		})
	}))
	if err == nil {
		t.Fatal("expected a cancelled client to pass through, not become 410")
	}
	if rr.Code == http.StatusGone {
		t.Error("a cancelled request must not be reported as Gone")
	}
}

// Go wraps some cancellations in unexported error types errors.Is cannot see;
// reverse_proxy matches them by message, so this path must too.
func TestSystemRequest_CancelledByMessage_NotGone(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		return caddyhttp.Error(http.StatusBadGateway, &net.OpError{
			Op: "read", Net: "tcp", Err: errors.New("operation was canceled"),
		})
	}))
	if err == nil {
		t.Fatal("expected a cancelled request to pass through, not become 410")
	}
	if rr.Code == http.StatusGone {
		t.Error("a cancelled request must not be reported as Gone")
	}
}

func TestSystemRequest_UpstreamError_NotGone(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		return caddyhttp.Error(http.StatusBadGateway, errors.New("upstream answered badly"))
	}))
	if err == nil {
		t.Fatal("expected a non-transport error to pass through")
	}
	if rr.Code == http.StatusGone {
		t.Error("an upstream error must not be reported as Gone")
	}
}

func TestSystemRequest_DialTimeout_Gone(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		return caddyhttp.Error(http.StatusGatewayTimeout, &net.OpError{
			Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded,
		})
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rr.Code != http.StatusGone {
		t.Errorf("expected 410 Gone for a blackholed pod (504), got %d", rr.Code)
	}
}

func TestSystemRequest_DeadPod_AfterBodyWrite_NotRewritten(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		_, _ = w.Write([]byte("streamed"))
		return dialFailure()
	}))
	if err == nil {
		t.Fatal("expected the error to pass through once bytes have been written")
	}
	if rr.Code == http.StatusGone {
		t.Error("a started response must not be rewritten as Gone")
	}
}

func TestSystemRequest_DeadPod_AfterReadFrom_NotRewritten(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		if _, err := io.Copy(w, strings.NewReader("streamed")); err != nil {
			t.Fatalf("copy: %v", err)
		}
		return dialFailure()
	}))
	if err == nil {
		t.Fatal("expected the error to pass through once the body has been copied")
	}
	if rr.Code == http.StatusGone {
		t.Error("a response started via ReadFrom must not be rewritten as Gone")
	}
}

func TestCommonRequest_DialFailure_NotGone(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t)
	req := testRequest("GET", "/page", "example.com")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		return dialFailure()
	}))
	if err == nil {
		t.Fatal("expected the error to pass through on the common path")
	}
	if rr.Code == http.StatusGone {
		t.Error("only token-pinned requests may be reported as Gone")
	}
}
