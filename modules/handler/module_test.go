package handler

import (
	"encoding/base64"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest"
)

var testSecret = base64.StdEncoding.EncodeToString([]byte("16-byte-key-here"))

func validModule() *Module {
	return &Module{
		Secret: testSecret,
		Upstreams: []Upstream{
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
		Upstreams: []Upstream{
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
				Upstreams: []Upstream{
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
		Upstreams: []Upstream{
			{CIDR: "10.0.1.0/24", Host: "app1.example.com", Port: 8080},
			{CIDR: "10.0.2.0/24", Host: "app2.example.com", Port: 8081},
		},
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("unexpected error for non-overlapping CIDRs: %v", err)
	}
}

func TestUpstreamResolve_Localhost(t *testing.T) {
	u := &Upstream{Host: "localhost", Port: 8080}
	logger := zap.NewNop()
	result := u.Resolve(logger)
	if result == nil {
		t.Fatal("expected non-nil result")
	}
	expectedPort := strconv.Itoa(u.Port)
	if !strings.HasSuffix(result.Dial, ":"+expectedPort) {
		t.Errorf("Dial should end with :%s, got %q", expectedPort, result.Dial)
	}
	host, _, err := net.SplitHostPort(result.Dial)
	if err != nil {
		t.Fatalf("failed to parse Dial %q: %v", result.Dial, err)
	}
	if host != "127.0.0.1" && host != "::1" {
		t.Errorf("expected resolved IP to be 127.0.0.1 or ::1, got %q", host)
	}
}

func TestUpstreamResolve_FailedFallback(t *testing.T) {
	u := &Upstream{Host: "this-host-cannot-exist-.invalid", Port: 9090}
	logger := zaptest.NewLogger(t)
	result := u.Resolve(logger)
	if result == nil {
		t.Fatal("expected non-nil result (fallback)")
	}
	expectedDial := net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
	if result.Dial != expectedDial {
		t.Errorf("expected fallback dial %q, got %q", expectedDial, result.Dial)
	}
}

func TestModuleResolve_SingleUpstream(t *testing.T) {
	m := &Module{
		logger: zap.NewNop(),
		Upstreams: []Upstream{
			{Host: "localhost", Port: 8080},
		},
	}
	results := m.Resolve()
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	host, _, err := net.SplitHostPort(results[0].Dial)
	if err != nil {
		t.Fatalf("failed to parse Dial: %v", err)
	}
	if host != "127.0.0.1" && host != "::1" {
		t.Errorf("expected resolved IP to be 127.0.0.1 or ::1, got %q", host)
	}
}

func TestModuleResolve_MultipleUpstreams(t *testing.T) {
	m := &Module{
		logger: zap.NewNop(),
		Upstreams: []Upstream{
			{Host: "localhost", Port: 8080},
			{Host: "this-host-cannot-exist-.invalid", Port: 9090},
		},
	}
	results := m.Resolve()
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	for i, upstream := range results {
		if upstream == nil {
			t.Errorf("result[%d] is nil", i)
			continue
		}
		if upstream.Dial == "" {
			t.Errorf("result[%d].Dial is empty", i)
		}
	}
}

func TestUpstreamResolve_PortPreserved(t *testing.T) {
	ports := []int{80, 443, 3000, 65535}
	for _, port := range ports {
		t.Run(fmt.Sprintf("port_%d", port), func(t *testing.T) {
			u := &Upstream{Host: "localhost", Port: port}
			logger := zap.NewNop()
			result := u.Resolve(logger)
			_, portStr, err := net.SplitHostPort(result.Dial)
			if err != nil {
				t.Fatalf("failed to parse Dial %q: %v", result.Dial, err)
			}
			if portStr != strconv.Itoa(port) {
				t.Errorf("expected port %d, got %s", port, portStr)
			}
		})
	}
}

func TestUpstreamResolve_ResolvesToIP(t *testing.T) {
	u := &Upstream{Host: "localhost", Port: 8080}
	result := u.Resolve(zap.NewNop())

	host, _, err := net.SplitHostPort(result.Dial)
	if err != nil {
		t.Fatalf("Dial %q is not a valid host:port: %v", result.Dial, err)
	}
	if ip := net.ParseIP(host); ip == nil {
		t.Errorf("resolved host %q is not a valid IP — resolution did not happen", host)
	}
}

func TestUpstreamResolve_DialNotHostname(t *testing.T) {
	u := &Upstream{Host: "localhost", Port: 8080}
	result := u.Resolve(zap.NewNop())

	wrongDial := net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
	if result.Dial == wrongDial {
		t.Errorf("Dial %q equals hostname-based fallback — resolution did not happen", result.Dial)
	}
}

func TestUpstreamResolve_EachCallFresh(t *testing.T) {
	u := &Upstream{Host: "localhost", Port: 8080}
	logger := zap.NewNop()
	r1 := u.Resolve(logger)
	r2 := u.Resolve(logger)

	if r1 == r2 {
		t.Error("each Resolve call should return a new *reverseproxy.Upstream")
	}

	h1, _, err := net.SplitHostPort(r1.Dial)
	if err != nil {
		t.Fatalf("r1.Dial invalid: %v", err)
	}
	h2, _, err := net.SplitHostPort(r2.Dial)
	if err != nil {
		t.Fatalf("r2.Dial invalid: %v", err)
	}
	if net.ParseIP(h1) == nil {
		t.Errorf("r1 host %q is not a valid IP", h1)
	}
	if net.ParseIP(h2) == nil {
		t.Errorf("r2 host %q is not a valid IP", h2)
	}
}
