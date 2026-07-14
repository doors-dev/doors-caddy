package handler

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest"
)

// stubLookup replaces the package DNS resolver for the duration of a test.
func stubLookup(t *testing.T, fn func(ctx context.Context, network, host string) ([]netip.Addr, error)) {
	t.Helper()
	prev := lookupIP
	lookupIP = fn
	t.Cleanup(func() { lookupIP = prev })
}

var testSecret = base64.StdEncoding.EncodeToString([]byte("16-byte-key-here"))

func validModule() *Module {
	return &Module{
		Secret: testSecret,
		Upstreams: []*Upstream{
			{CIDR: "10.0.0.0/24", Host: "app.example.com", Port: 8080},
		},
	}
}

func TestProvision_Valid(t *testing.T) {
	m := validModule()
	err := m.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.cipher == nil {
		t.Error("cipher not set")
	}
}

func TestProvision_MissingSecret(t *testing.T) {
	m := validModule()
	m.Secret = ""
	err := m.Provision(caddy.Context{})
	if err == nil || !strings.Contains(err.Error(), "secret is required") {
		t.Errorf("expected 'secret is required', got: %v", err)
	}
}

func TestProvision_NoUpstreams(t *testing.T) {
	m := &Module{Secret: testSecret}
	err := m.Provision(caddy.Context{})
	if err == nil || !strings.Contains(err.Error(), "at least one upstream is required") {
		t.Errorf("expected 'at least one upstream is required', got: %v", err)
	}
}

func TestProvision_MultiUpstream_NoCookie(t *testing.T) {
	m := &Module{
		Secret: testSecret,
		Upstreams: []*Upstream{
			{CIDR: "10.0.0.0/24", Host: "app1.example.com", Port: 8080},
			{CIDR: "10.0.1.0/24", Host: "app2.example.com", Port: 8080},
		},
	}
	err := m.Provision(caddy.Context{})
	if err == nil || !strings.Contains(err.Error(), "cookie_name is required") {
		t.Errorf("expected 'cookie_name is required', got: %v", err)
	}
}

func TestProvision_SingleUpstream_NoCookie(t *testing.T) {
	m := validModule()
	m.CookieName = ""
	err := m.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestProvision_MissingCIDR(t *testing.T) {
	m := validModule()
	m.Upstreams[0].CIDR = ""
	err := m.Provision(caddy.Context{})
	if err == nil || !strings.Contains(err.Error(), "cidr is required") {
		t.Errorf("expected 'cidr is required', got: %v", err)
	}
}

func TestProvision_MissingHost(t *testing.T) {
	m := validModule()
	m.Upstreams[0].Host = ""
	err := m.Provision(caddy.Context{})
	if err == nil || !strings.Contains(err.Error(), "host is required") {
		t.Errorf("expected 'host is required', got: %v", err)
	}
}

func TestProvision_MissingPort(t *testing.T) {
	m := validModule()
	m.Upstreams[0].Port = 0
	err := m.Provision(caddy.Context{})
	if err == nil || !strings.Contains(err.Error(), "port is required") {
		t.Errorf("expected 'port is required', got: %v", err)
	}
}

func TestProvision_InvalidPort(t *testing.T) {
	tests := []struct {
		port int
	}{
		{-1},    // negative
		{65536}, // above max
	}
	for _, tt := range tests {
		m := validModule()
		m.Upstreams[0].Port = tt.port
		err := m.Provision(caddy.Context{})
		if err == nil || !strings.Contains(err.Error(), "port must be between 1 and 65535") {
			t.Errorf("port %d: expected port range error, got: %v", tt.port, err)
		}
	}
}

func TestProvision_InvalidCIDR(t *testing.T) {
	m := validModule()
	m.Upstreams[0].CIDR = "not-a-cidr"
	err := m.Provision(caddy.Context{})
	if err == nil || !strings.Contains(err.Error(), "invalid upstreams[0].cidr") {
		t.Errorf("expected CIDR error, got: %v", err)
	}
}

func TestProvision_InvalidSecret(t *testing.T) {
	m := validModule()
	m.Secret = "not-base64!!!"
	err := m.Provision(caddy.Context{})
	if err == nil {
		t.Fatal("expected error for invalid secret")
	}
}

func TestUnmarshalCaddyfile_Full(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret c2VjcmV0
	upstream {
		pod_cidr 10.0.0.0/24
		host app.example.com
		upstream_port 8080
	}
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.Secret != "c2VjcmV0" {
		t.Errorf("expected secret c2VjcmV0, got %q", m.Secret)
	}
	if len(m.Upstreams) != 1 {
		t.Fatalf("expected 1 upstream, got %d", len(m.Upstreams))
	}
	if m.Upstreams[0].CIDR != "10.0.0.0/24" {
		t.Errorf("expected CIDR 10.0.0.0/24, got %q", m.Upstreams[0].CIDR)
	}
	if m.Upstreams[0].Host != "app.example.com" {
		t.Errorf("expected host app.example.com, got %q", m.Upstreams[0].Host)
	}
	if m.Upstreams[0].Port != 8080 {
		t.Errorf("expected port 8080, got %d", m.Upstreams[0].Port)
	}
}

func TestUnmarshalCaddyfile_MultipleUpstreams(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret c2VjcmV0
	upstream {
		pod_cidr 10.0.0.0/24
		host app1.example.com
		upstream_port 8080
	}
	upstream {
		pod_cidr 10.0.1.0/24
		host app2.example.com
		upstream_port 8081
	}
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(m.Upstreams) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(m.Upstreams))
	}
	if m.Upstreams[1].Port != 8081 {
		t.Errorf("expected port 8081, got %d", m.Upstreams[1].Port)
	}
}

func TestUnmarshalCaddyfile_UnknownSubdirective(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret c2VjcmV0
	unknown_directive value
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "unknown subdirective") {
		t.Errorf("expected 'unknown subdirective', got: %v", err)
	}
}

func TestUnmarshalCaddyfile_UnknownUpstreamSub(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret c2VjcmV0
	upstream {
		pod_cidr 10.0.0.0/24
		host app.example.com
		upstream_port 8080
		unknown_field value
	}
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "unknown upstream subdirective") {
		t.Errorf("expected 'unknown upstream subdirective', got: %v", err)
	}
}

func TestUnmarshalCaddyfile_MissingSecretArg(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil {
		t.Fatal("expected error for missing secret argument")
	}
}

func TestUnmarshalCaddyfile_ExtraArgs(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret c2VjcmV0 extra
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil {
		t.Fatal("expected error for extra arguments")
	}
}

func TestUnmarshalCaddyfile_InvalidPort(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret c2VjcmV0
	upstream {
		pod_cidr 10.0.0.0/24
		host app.example.com
		upstream_port abc
	}
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "invalid upstream_port") {
		t.Errorf("expected 'invalid upstream_port', got: %v", err)
	}
}

func TestUnmarshalCaddyfile_CookieName(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret c2VjcmV0
	cookie_name upstream
	upstream {
		pod_cidr 10.0.0.0/24
		host app.example.com
		upstream_port 8080
	}
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.CookieName != "upstream" {
		t.Errorf("expected cookie_name upstream, got %q", m.CookieName)
	}
}

func TestUnmarshalCaddyfile_CookieNameMissingArg(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	cookie_name
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil {
		t.Fatal("expected error for missing cookie_name argument")
	}
}

// TestUnmarshalCaddyfile_ReadmeMultiUpstream parses the README's multi-upstream
// Caddyfile example (secret + cookie_name + two non-overlapping upstream blocks)
// end to end: it must parse AND provision without error.
func TestUnmarshalCaddyfile_ReadmeMultiUpstream(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret ` + testSecret + `
	cookie_name upstream
	upstream {
		pod_cidr 10.0.1.0/24
		host svc.namespace.svc.cluster.local
		upstream_port 8080
	}
	upstream {
		pod_cidr 10.0.2.0/24
		host svc-2.namespace.svc.cluster.local
		upstream_port 8080
	}
}`)
	var m Module
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	if len(m.Upstreams) != 2 {
		t.Fatalf("expected 2 upstreams, got %d", len(m.Upstreams))
	}
	if m.CookieName != "upstream" {
		t.Errorf("expected cookie_name upstream, got %q", m.CookieName)
	}
}

func TestUnmarshalCaddyfile_DuplicateSecret(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	secret c2VjcmV0
	secret othervalue
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "duplicate subdirective") {
		t.Errorf("expected 'duplicate subdirective', got: %v", err)
	}
}

func TestUnmarshalCaddyfile_DuplicateCookieName(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_handler {
	cookie_name a
	cookie_name b
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "duplicate subdirective") {
		t.Errorf("expected 'duplicate subdirective', got: %v", err)
	}
}

func TestUnmarshalCaddyfile_DuplicateUpstreamSub(t *testing.T) {
	tests := []struct {
		name  string
		block string
	}{
		{"pod_cidr", `pod_cidr 10.0.0.0/24
		pod_cidr 10.0.1.0/24
		host app.example.com
		upstream_port 8080`},
		{"host", `pod_cidr 10.0.0.0/24
		host app1.example.com
		host app2.example.com
		upstream_port 8080`},
		{"upstream_port", `pod_cidr 10.0.0.0/24
		host app.example.com
		upstream_port 8080
		upstream_port 8081`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := caddyfile.NewTestDispenser(`doors_handler {
	upstream {
		` + tt.block + `
	}
}`)
			var m Module
			err := m.UnmarshalCaddyfile(d)
			if err == nil || !strings.Contains(err.Error(), "duplicate upstream subdirective") {
				t.Errorf("expected 'duplicate upstream subdirective', got: %v", err)
			}
		})
	}
}

func TestProvision_OverlappingCIDR(t *testing.T) {
	tests := []struct {
		name         string
		cidrA, cidrB string
	}{
		{"identical", "10.0.0.0/24", "10.0.0.0/24"},
		{"subset", "10.0.0.0/24", "10.0.0.0/25"},
		{"superset", "10.0.0.0/25", "10.0.0.0/24"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &Module{
				Secret:     testSecret,
				CookieName: "upstream",
				Upstreams: []*Upstream{
					{CIDR: tt.cidrA, Host: "app1.example.com", Port: 8080},
					{CIDR: tt.cidrB, Host: "app2.example.com", Port: 8081},
				},
			}
			err := m.Provision(caddy.Context{})
			if err == nil || !strings.Contains(err.Error(), "overlap") {
				t.Errorf("expected overlap error, got: %v", err)
			}
		})
	}
}

func TestProvision_NonOverlappingCIDR(t *testing.T) {
	m := &Module{
		Secret:     testSecret,
		CookieName: "upstream",
		Upstreams: []*Upstream{
			{CIDR: "10.0.1.0/24", Host: "app1.example.com", Port: 8080},
			{CIDR: "10.0.2.0/24", Host: "app2.example.com", Port: 8081},
		},
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("unexpected error for non-overlapping CIDRs: %v", err)
	}
}

func staticLookup(addrs ...string) func(context.Context, string, string) ([]netip.Addr, error) {
	ips := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		ips[i] = netip.MustParseAddr(a)
	}
	return func(context.Context, string, string) ([]netip.Addr, error) { return ips, nil }
}

func TestUpstreamResolve_ResolvesToIP(t *testing.T) {
	stubLookup(t, staticLookup("10.0.0.7"))
	u := &Upstream{Host: "app.example.com", Port: 8080}
	result, err := u.Resolve(context.Background(), dnsTTL, dnsTimeout, zap.NewNop())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Dial != "10.0.0.7:8080" {
		t.Errorf("expected Dial 10.0.0.7:8080, got %q", result.Dial)
	}
}

func TestUpstreamResolve_PortPreserved(t *testing.T) {
	stubLookup(t, staticLookup("10.0.0.7"))
	for _, port := range []int{80, 443, 3000, 65535} {
		t.Run(fmt.Sprintf("port_%d", port), func(t *testing.T) {
			u := &Upstream{Host: "app.example.com", Port: port}
			result, err := u.Resolve(context.Background(), dnsTTL, dnsTimeout, zap.NewNop())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if _, portStr, _ := net.SplitHostPort(result.Dial); portStr != strconv.Itoa(port) {
				t.Errorf("expected port %d, got %s", port, portStr)
			}
		})
	}
}

// TestUpstreamResolve_Unmap ensures an IPv4-mapped IPv6 result becomes a plain
// IPv4 dial string, not the bracketed ::ffff: form.
func TestUpstreamResolve_Unmap(t *testing.T) {
	stubLookup(t, staticLookup("::ffff:10.0.0.9"))
	u := &Upstream{Host: "app.example.com", Port: 8080}
	result, err := u.Resolve(context.Background(), dnsTTL, dnsTimeout, zap.NewNop())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Dial != "10.0.0.9:8080" {
		t.Errorf("expected unmapped 10.0.0.9:8080, got %q", result.Dial)
	}
}

// TestUpstreamResolve_Caches asserts a second call within the TTL reuses the
// cached address instead of performing a second lookup.
func TestUpstreamResolve_Caches(t *testing.T) {
	var calls atomic.Int64
	stubLookup(t, func(context.Context, string, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
	})
	u := &Upstream{Host: "app.example.com", Port: 8080}
	for i := 0; i < 5; i++ {
		if _, err := u.Resolve(context.Background(), time.Minute, dnsTimeout, zap.NewNop()); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("expected 1 DNS lookup across 5 cached calls, got %d", got)
	}
}

// TestUpstreamResolve_Stale asserts an expired entry triggers a fresh lookup.
func TestUpstreamResolve_Stale(t *testing.T) {
	var calls atomic.Int64
	stubLookup(t, func(context.Context, string, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
	})
	u := &Upstream{Host: "app.example.com", Port: 8080}
	// ttl 0: every call is stale.
	for i := 0; i < 3; i++ {
		if _, err := u.Resolve(context.Background(), 0, dnsTimeout, zap.NewNop()); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("expected 3 lookups with ttl=0, got %d", got)
	}
}

// TestUpstreamResolve_FailClosed asserts a resolution failure returns an error
// and does NOT fall back to dialing the hostname.
func TestUpstreamResolve_FailClosed(t *testing.T) {
	stubLookup(t, func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("nxdomain")
	})
	u := &Upstream{Host: "app.example.com", Port: 9090}
	result, err := u.Resolve(context.Background(), dnsTTL, dnsTimeout, zaptest.NewLogger(t))
	if err == nil {
		t.Fatalf("expected error, got upstream %+v", result)
	}
	if result != nil {
		t.Errorf("expected nil upstream on failure, got %+v", result)
	}
}

// TestUpstreamResolve_CtxCancelled asserts a caller waiting on an in-flight
// lookup bails when its request context is cancelled.
func TestUpstreamResolve_CtxCancelled(t *testing.T) {
	release := make(chan struct{})
	var started sync.WaitGroup
	started.Add(1)
	var once sync.Once
	stubLookup(t, func(context.Context, string, string) ([]netip.Addr, error) {
		once.Do(started.Done)
		<-release // block the in-flight lookup
		return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
	})
	defer close(release)

	u := &Upstream{Host: "app.example.com", Port: 8080}
	// Leader goroutine claims the refresh slot and blocks in the stub.
	go u.Resolve(context.Background(), dnsTTL, dnsTimeout, zap.NewNop())
	started.Wait()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := u.Resolve(ctx, dnsTTL, dnsTimeout, zap.NewNop()); err == nil {
		t.Error("expected cancelled context to abort the waiting caller")
	}
}

// TestUpstreamResolve_Collapses asserts concurrent misses share one lookup.
func TestUpstreamResolve_Collapses(t *testing.T) {
	var calls atomic.Int64
	release := make(chan struct{})
	stubLookup(t, func(context.Context, string, string) ([]netip.Addr, error) {
		calls.Add(1)
		<-release
		return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
	})
	u := &Upstream{Host: "app.example.com", Port: 8080}

	const n = 20
	var wg sync.WaitGroup
	var start sync.WaitGroup
	start.Add(n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			start.Done()
			start.Wait() // release all goroutines together
			if _, err := u.Resolve(context.Background(), time.Minute, dnsTimeout, zap.NewNop()); err != nil {
				t.Errorf("resolve: %v", err)
			}
		}()
	}
	// Give goroutines time to pile onto the in-flight lookup, then release it.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Errorf("expected concurrent misses to collapse to 1 lookup, got %d", got)
	}
}

// TestUpstreamResolve_FailureCollapses asserts concurrent callers hitting a
// failing host share one lookup (negative cache) instead of serializing a
// separate lookup each.
// A null element in the JSON upstreams array must be a clean provisioning
// error, not a nil-pointer panic during config load.
func TestProvision_NullUpstream(t *testing.T) {
	m := &Module{
		Secret:    testSecret,
		Upstreams: []*Upstream{nil},
	}
	err := m.Provision(caddy.Context{})
	if err == nil {
		t.Fatal("expected error for null upstream, got nil")
	}
	if !strings.Contains(err.Error(), "null") {
		t.Errorf("expected 'null' in error, got: %v", err)
	}
}

func TestUpstreamResolve_FailureCollapses(t *testing.T) {
	var calls atomic.Int64
	release := make(chan struct{})
	stubLookup(t, func(context.Context, string, string) ([]netip.Addr, error) {
		calls.Add(1)
		<-release
		return nil, errors.New("nxdomain")
	})
	u := &Upstream{Host: "app.example.com", Port: 8080}

	const n = 20
	var wg, start sync.WaitGroup
	start.Add(n)
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			start.Done()
			start.Wait()
			if _, err := u.Resolve(context.Background(), time.Minute, dnsTimeout, zap.NewNop()); err == nil {
				t.Error("expected error from failing host")
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Errorf("expected concurrent failures to collapse to 1 lookup, got %d", got)
	}
}

func TestModuleResolveAll_SkipsUnresolvable(t *testing.T) {
	stubLookup(t, func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "good.example.com" {
			return []netip.Addr{netip.MustParseAddr("10.0.0.7")}, nil
		}
		return nil, errors.New("nxdomain")
	})
	m := &Module{
		logger:  zap.NewNop(),
		ttl:     dnsTTL,
		timeout: dnsTimeout,
		Upstreams: []*Upstream{
			{Host: "good.example.com", Port: 8080},
			{Host: "bad.example.com", Port: 9090},
		},
	}
	results := m.resolveAll(context.Background())
	if len(results) != 1 {
		t.Fatalf("expected 1 resolvable upstream, got %d", len(results))
	}
	if results[0].Dial != "10.0.0.7:8080" {
		t.Errorf("unexpected dial %q", results[0].Dial)
	}
}
