package upstream

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"github.com/doors-dev/doors-caddy/common"
)

func TestUnmarshalCaddyfile_Bare(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_upstreams`)
	var m Module
	if err := m.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("unexpected error for bare form: %v", err)
	}
}

func TestUnmarshalCaddyfile_RejectsBlock(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_upstreams {
	something
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "no arguments or block") {
		t.Errorf("expected block-rejection error, got: %v", err)
	}
}

func TestUnmarshalCaddyfile_RejectsEmptyBlock(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_upstreams {
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "no arguments or block") {
		t.Errorf("expected block-rejection error, got: %v", err)
	}
}

func TestUnmarshalCaddyfile_RejectsInlineArg(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_upstreams extra`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil {
		t.Fatal("expected error for inline argument")
	}
	// The inline-argument branch (d.NextArg() -> d.ArgErr()) must be exercised
	// as its own path, distinct from the trailing-block check. d.ArgErr()
	// reports the offending token, so pin that exact message and confirm the
	// block-path message is NOT what fired here. If the inline-arg check were
	// removed, control would fall through to the trailing d.Next() check and
	// produce the "no arguments or block" message instead, failing this test.
	if !strings.Contains(err.Error(), "wrong argument count or unexpected line ending after 'extra'") {
		t.Errorf("expected inline-arg (ArgErr) message naming the offending token, got: %v", err)
	}
	if strings.Contains(err.Error(), "no arguments or block") {
		t.Errorf("inline-arg rejection took the trailing-block path instead of the ArgErr path: %v", err)
	}
}

func TestGetUpstreams_WithUpstreams(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	ctx := context.WithValue(req.Context(), caddyhttp.VarsCtxKey, make(map[string]any))
	req = req.WithContext(ctx)

	expected := []*reverseproxy.Upstream{
		{Dial: "host1:8080"},
		{Dial: "host2:8080"},
	}
	common.SetUpstreams(req, expected)

	m := Module{}
	got, err := m.GetUpstreams(req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(got) != len(expected) {
		t.Fatalf("expected %d upstreams, got %d", len(expected), len(got))
	}
	if got[0].Dial != "host1:8080" {
		t.Errorf("expected host1:8080, got %s", got[0].Dial)
	}
}

func TestGetUpstreams_NoUpstreams(t *testing.T) {
	req := httptest.NewRequest("GET", "/", nil)
	ctx := context.WithValue(req.Context(), caddyhttp.VarsCtxKey, make(map[string]any))
	req = req.WithContext(ctx)

	m := Module{}
	_, err := m.GetUpstreams(req)
	if err == nil {
		t.Fatal("expected error when no upstreams in context")
	}
	if err != errorNoUpstreams {
		t.Errorf("expected errorNoUpstreams, got: %v", err)
	}
}
