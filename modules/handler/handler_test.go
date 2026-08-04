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
	"reflect"
	"strings"
	"syscall"
	"testing"
	"unsafe"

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

// realDialError builds a reverseproxy.DialError, whose embedded error field is unexported and so
// reachable only by reflection.
func realDialError(t *testing.T, inner error) error {
	t.Helper()
	v := reflect.New(reflect.TypeOf(reverseproxy.DialError{})).Elem()
	f := v.Field(0)
	reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem().Set(reflect.ValueOf(inner))
	err, ok := v.Interface().(error)
	if !ok {
		t.Fatal("reverseproxy.DialError no longer implements error")
	}
	return err
}

// dialFailure is what reverse_proxy returns for an unreachable upstream.
func dialFailure(t *testing.T) error {
	t.Helper()
	return dialFailureWrapped(t, &net.OpError{
		Op:   "dial",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 8080},
		Err:  syscall.ECONNREFUSED,
	})
}

// postDialFailure is a connection lost after a successful dial, which a live pod also produces.
func postDialFailure() error {
	return caddyhttp.Error(http.StatusBadGateway, &net.OpError{
		Op:   "read",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 8080},
		Err:  syscall.ECONNRESET,
	})
}

// dialFailureWrapped wraps inner as caddy's transport does.
func dialFailureWrapped(t *testing.T, inner error) error {
	t.Helper()
	return caddyhttp.Error(http.StatusBadGateway, realDialError(t, inner))
}

// TestUpstreamUnreachable_ThroughDialError covers errors as caddy delivers them, wrapped in
// DialError.
func TestUpstreamUnreachable_ThroughDialError(t *testing.T) {
	timeout := &net.OpError{
		Op:   "dial",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("10.42.1.60"), Port: 8080},
		Err:  os.ErrDeadlineExceeded,
	}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"dial timeout through DialError", dialFailureWrapped(t, timeout), true},
		{"connection refused through DialError", dialFailureWrapped(t, &net.OpError{
			Op: "dial", Net: "tcp",
			Addr: &net.TCPAddr{IP: net.ParseIP("10.42.1.60"), Port: 8080},
			Err:  syscall.ECONNREFUSED,
		}), true},
		{"host unreachable", dialFailureWrapped(t, &net.OpError{
			Op: "dial", Net: "tcp",
			Addr: &net.TCPAddr{IP: net.ParseIP("10.42.1.60"), Port: 8080},
			Err:  syscall.EHOSTUNREACH,
		}), true},
		{"cancelled dial", dialFailureWrapped(t, &net.OpError{
			Op: "dial", Net: "tcp", Err: errors.New("operation was canceled"),
		}), true},
		{"post-dial reset (healthy pod possible)", postDialFailure(), false},
		{"upstream read timeout", caddyhttp.Error(http.StatusGatewayTimeout, &net.OpError{
			Op: "read", Net: "tcp", Err: os.ErrDeadlineExceeded,
		}), false},
		{"no upstreams available", caddyhttp.Error(http.StatusServiceUnavailable,
			errors.New("no upstreams available")), false},
		{"dial error flattened by %v", caddyhttp.Error(http.StatusBadGateway,
			fmt.Errorf("making dial info: %v", &net.OpError{Op: "dial", Net: "tcp"})), false},
		{"nil", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := upstreamUnreachable(tc.err); got != tc.want {
				t.Errorf("upstreamUnreachable(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestSystemRequest_DeadPod_RetriesOnLiveDeployment: a dial timeout to a pod that is no longer the
// live one is retried against the live deployment, whose instance answers 410 itself.
func TestSystemRequest_DeadPod_RetriesOnLiveDeployment(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.9")

	var dials []string
	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		ups := common.GetUpstreams(r)
		if len(ups) != 1 {
			t.Fatalf("expected exactly one upstream, got %d", len(ups))
		}
		dials = append(dials, ups[0].Dial)
		if len(dials) == 1 {
			return dialFailureWrapped(t, &net.OpError{
				Op: "dial", Net: "tcp",
				Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.9"), Port: 8080},
				Err:  os.ErrDeadlineExceeded,
			})
		}
		w.WriteHeader(http.StatusGone)
		return nil
	}))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(dials) != 2 {
		t.Fatalf("expected 2 attempts, got %d (%v)", len(dials), dials)
	}
	if dials[0] != "10.0.0.9:8080" {
		t.Errorf("first attempt dialled %q, want the pinned pod 10.0.0.9:8080", dials[0])
	}
	if dials[1] != "10.0.0.5:8080" {
		t.Errorf("retry dialled %q, want the live deployment 10.0.0.5:8080", dials[1])
	}
	if rr.Code != http.StatusGone {
		t.Errorf("status = %d, want the 410 produced by the live instance", rr.Code)
	}
}

// TestSystemRequest_UnreachableButStillLive_NoRetry: the pinned pod is still the live one, so the
// failure is transient and must surface as 502 for the client to retry, not a forced reload.
func TestSystemRequest_UnreachableButStillLive_NoRetry(t *testing.T) {
	stubClusterDNS(t)
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	attempts := 0
	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		attempts++
		return dialFailureWrapped(t, &net.OpError{
			Op: "dial", Net: "tcp",
			Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 8080},
			Err:  os.ErrDeadlineExceeded,
		})
	}))
	if err == nil {
		t.Fatal("expected the proxy error to surface, got nil")
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1 (no retry when the pinned pod is the live one)", attempts)
	}
	if rr.Code == http.StatusGone {
		t.Error("must not report Gone for a pod that is still the live deployment")
	}
}

// TestSystemRequest_DeadPod_ResolutionFails_NoRetry: with no live address to retry against, the
// proxy error surfaces unchanged.
func TestSystemRequest_DeadPod_ResolutionFails_NoRetry(t *testing.T) {
	stubLookup(t, func(_ context.Context, _, _ string) ([]netip.Addr, error) {
		return nil, errors.New("dns down")
	})
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.9")

	attempts := 0
	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		attempts++
		return dialFailure(t)
	}))
	if err == nil {
		t.Fatal("expected the proxy error to surface, got nil")
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1", attempts)
	}
	if rr.Code == http.StatusGone {
		t.Error("must not report Gone when the live deployment could not be resolved")
	}
}

func systemRequest(t *testing.T, m *Module, ip string) *http.Request {
	t.Helper()
	return testRequest("GET", "/~/"+m.cipher.Encode(mustParseAddr(ip))+"/api", "example.com")
}

func TestSystemRequest_DeadPod_AfterWrite_NotRewritten(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("streamed"))
		return dialFailure(t)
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

func TestSystemRequest_DeadPod_AfterBodyWrite_NotRewritten(t *testing.T) {
	m := provisionedModule(t)
	req := systemRequest(t, m, "10.0.0.5")

	rr := httptest.NewRecorder()
	err := m.ServeHTTP(rr, req, nextHandler(func(w http.ResponseWriter, r *http.Request) error {
		_, _ = w.Write([]byte("streamed"))
		return dialFailure(t)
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
		return dialFailure(t)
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
		return dialFailure(t)
	}))
	if err == nil {
		t.Fatal("expected the error to pass through on the common path")
	}
	if rr.Code == http.StatusGone {
		t.Error("only token-pinned requests may be reported as Gone")
	}
}
