package handler

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/doors-dev/doors-caddy/modules/upstream"
)

func TestMain(m *testing.M) {
	Register()
	upstream.Register()
	os.Exit(m.Run())
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestPinnedPodGone_RetriesOnLiveDeployment drives the real caddy reverse_proxy: a system request
// pinned to a dead pod must be retried against the live deployment, which answers 410 itself.
func TestPinnedPodGone_RetriesOnLiveDeployment(t *testing.T) {
	var hits int32
	var gotPath, gotBody, gotXFF string
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		gotPath = r.URL.Path
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		gotXFF = strings.Join(r.Header.Values("X-Forwarded-For"), "|")
		w.WriteHeader(http.StatusGone)
	}))
	defer live.Close()

	livePort := live.Listener.Addr().(*net.TCPAddr).Port
	m := provisionedModule(t, func(m *Module) {
		m.Upstreams = []*Upstream{{CIDR: "127.0.0.0/8", Host: "localhost", Port: livePort}}
	})
	token := m.cipher.Encode(netip.MustParseAddr("127.0.0.9"))

	proxyPort := freePort(t)
	cfg := fmt.Sprintf(`{
	  "admin": {"disabled": true},
	  "apps": {"http": {"servers": {"test": {
	    "listen": [":%d"],
	    "routes": [{"handle": [
	      {"handler": "doors_handler", "secret": %q,
	       "upstreams": [{"cidr": "127.0.0.0/8", "host": "localhost", "port": %d}]},
	      {"handler": "reverse_proxy",
	       "dynamic_upstreams": {"source": "doors_upstreams"},
	       "transport": {"protocol": "http", "dial_timeout": "300ms"}}
	    ]}]
	  }}}}
	}`, proxyPort, testSecretHex, livePort)

	if err := caddy.Load([]byte(cfg), true); err != nil {
		t.Fatalf("caddy load: %v", err)
	}
	defer caddy.Stop()

	url := fmt.Sprintf("http://127.0.0.1:%d/~/%s/h/instance-that-is-gone/1", proxyPort, token)
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader("hook-payload"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusGone {
		t.Errorf("status = %d, want 410 from the live deployment", resp.StatusCode)
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("live backend hits = %d, want exactly 1", n)
	}
	if want := "/~/" + token + "/h/instance-that-is-gone/1"; gotPath != want {
		t.Errorf("path = %q, want %q", gotPath, want)
	}
	if gotBody != "hook-payload" {
		t.Errorf("body = %q, want %q (body must survive the failed dial)", gotBody, "hook-payload")
	}
	if strings.Contains(gotXFF, "|") || strings.Count(gotXFF, ",") > 0 {
		t.Errorf("X-Forwarded-For = %q, want a single value (headers must not accumulate across attempts)", gotXFF)
	}
}

// TestPinnedPodAlive_NoRetry keeps a reachable pinned pod on its own pod.
func TestPinnedPodAlive_NoRetry(t *testing.T) {
	var hits int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer live.Close()

	livePort := live.Listener.Addr().(*net.TCPAddr).Port
	m := provisionedModule(t, func(m *Module) {
		m.Upstreams = []*Upstream{{CIDR: "127.0.0.0/8", Host: "localhost", Port: livePort}}
	})
	token := m.cipher.Encode(netip.MustParseAddr("127.0.0.1"))

	proxyPort := freePort(t)
	cfg := fmt.Sprintf(`{
	  "admin": {"disabled": true},
	  "apps": {"http": {"servers": {"test": {
	    "listen": [":%d"],
	    "routes": [{"handle": [
	      {"handler": "doors_handler", "secret": %q,
	       "upstreams": [{"cidr": "127.0.0.0/8", "host": "localhost", "port": %d}]},
	      {"handler": "reverse_proxy",
	       "dynamic_upstreams": {"source": "doors_upstreams"},
	       "transport": {"protocol": "http", "dial_timeout": "300ms"}}
	    ]}]
	  }}}}
	}`, proxyPort, testSecretHex, livePort)

	if err := caddy.Load([]byte(cfg), true); err != nil {
		t.Fatalf("caddy load: %v", err)
	}
	defer caddy.Stop()

	url := fmt.Sprintf("http://127.0.0.1:%d/~/%s/h/live/1", proxyPort, token)
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Post(url, "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Errorf("status/body = %d/%q, want 200/ok", resp.StatusCode, string(body))
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("backend hits = %d, want exactly 1", n)
	}
}
