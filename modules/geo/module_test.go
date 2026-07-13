package geo

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"go.uber.org/zap"
)

func TestGeoUnmarshalCaddyfile_Full(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo {
	tarball_url https://example.com/geo-ip.tar.gz
	update_interval 12h
	download_timeout 60s
	example.com {
		US
		ca
	}
	other.example.com {
		gB
	}
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if m.TarballURL != "https://example.com/geo-ip.tar.gz" {
		t.Errorf("expected custom TarballURL, got %q", m.TarballURL)
	}
	if time.Duration(m.UpdateInterval) != 12*time.Hour {
		t.Errorf("expected 12h interval, got %v", time.Duration(m.UpdateInterval))
	}
	if time.Duration(m.DownloadTimeout) != 60*time.Second {
		t.Errorf("expected 60s timeout, got %v", time.Duration(m.DownloadTimeout))
	}
	if len(m.Redirects) != 2 {
		t.Fatalf("expected 2 domains, got %d", len(m.Redirects))
	}
	if codes := m.Redirects["example.com"]; len(codes) != 2 || codes[0] != "US" || codes[1] != "CA" {
		t.Errorf("expected [US CA], got %v", codes)
	}
	if codes := m.Redirects["other.example.com"]; len(codes) != 1 || codes[0] != "GB" {
		t.Errorf("expected [GB], got %v", codes)
	}
}

func TestGeoUnmarshalCaddyfile_DomainBlock(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo {
	example.com {
		us gb de
		fr
	}
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	codes := m.Redirects["example.com"]
	if len(codes) != 4 {
		t.Fatalf("expected 4 codes, got %d: %v", len(codes), codes)
	}
	expected := []string{"US", "GB", "DE", "FR"}
	for i, code := range codes {
		if code != expected[i] {
			t.Errorf("code[%d]: expected %q, got %q", i, expected[i], code)
		}
	}
}

func TestGeoUnmarshalCaddyfile_DuplicateDomain(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo {
	example.com {
		US
	}
}
doors_geo {
	example.com {
		GB
	}
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "duplicate domain block") {
		t.Errorf("expected 'duplicate domain block', got: %v", err)
	}
}

func TestGeoUnmarshalCaddyfile_InvalidCountryCode(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo {
	example.com { usa }
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "invalid country code") {
		t.Errorf("expected 'invalid country code', got: %v", err)
	}
}

func TestGeoUnmarshalCaddyfile_EmptyDomainBlock(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo {
	example.com { }
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "must contain at least one country code") {
		t.Errorf("expected 'must contain at least one country code', got: %v", err)
	}
}

func TestGeoUnmarshalCaddyfile_InvalidDuration(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo {
	update_interval notaduration
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "invalid update_interval") {
		t.Errorf("expected 'invalid update_interval', got: %v", err)
	}
}

func TestGeoUnmarshalCaddyfile_NoDomains(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo {
	tarball_url https://example.com/geo.tar.gz
	update_interval 12h
	download_timeout 60s
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "at least one domain block") {
		t.Errorf("expected 'at least one domain block' error, got: %v", err)
	}
}

func TestGeoUnmarshalCaddyfile_Empty(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo {
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "at least one domain block") {
		t.Errorf("expected 'at least one domain block' error, got: %v", err)
	}
}

func TestGeoUnmarshalCaddyfile_InlineArgs(t *testing.T) {
	d := caddyfile.NewTestDispenser(`doors_geo unexpected {
	example.com { US }
}`)
	var m Module
	err := m.UnmarshalCaddyfile(d)
	if err == nil || !strings.Contains(err.Error(), "no inline arguments") {
		t.Errorf("expected inline-arguments error, got: %v", err)
	}
}

func TestGeoProvision_Defaults(t *testing.T) {
	srv := archiveServer(t)
	defer srv.Close()

	m := &Module{
		TarballURL: srv.URL,
		Redirects: map[string][]string{
			"us.example.com": {"US"},
		},
	}
	err := m.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	m.Cleanup()

	if m.lookup["US"] != "us.example.com" {
		t.Errorf("expected US -> us.example.com, got %q", m.lookup["US"])
	}
	if m.TarballURL != srv.URL {
		t.Errorf("expected kept custom URL, got %q", m.TarballURL)
	}
	updateInterval := time.Duration(m.UpdateInterval)
	defaultInterval := 24 * time.Hour
	if updateInterval != defaultInterval {
		t.Errorf("expected 24h interval, got %v", updateInterval)
	}
	if time.Duration(m.DownloadTimeout) != 30*time.Second {
		t.Errorf("expected 30s timeout, got %v", time.Duration(m.DownloadTimeout))
	}
}

func TestGeoProvision_ReverseLookup(t *testing.T) {
	srv := archiveServer(t)
	defer srv.Close()

	m := &Module{
		TarballURL: srv.URL,
		Redirects: map[string][]string{
			"us.example.com": {"US", "CA"},
			"eu.example.com": {"DE", "FR"},
		},
	}
	err := m.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	m.Cleanup()

	if m.lookup["US"] != "us.example.com" {
		t.Errorf("expected US -> us.example.com, got %q", m.lookup["US"])
	}
	if m.lookup["CA"] != "us.example.com" {
		t.Errorf("expected CA -> us.example.com, got %q", m.lookup["CA"])
	}
	if m.lookup["DE"] != "eu.example.com" {
		t.Errorf("expected DE -> eu.example.com, got %q", m.lookup["DE"])
	}
	if m.lookup["FR"] != "eu.example.com" {
		t.Errorf("expected FR -> eu.example.com, got %q", m.lookup["FR"])
	}
}

func TestGeoProvision_CustomValues(t *testing.T) {
	srv := archiveServer(t)
	defer srv.Close()

	m := &Module{
		TarballURL:      srv.URL,
		UpdateInterval:  caddy.Duration(6 * time.Hour),
		DownloadTimeout: caddy.Duration(45 * time.Second),
		Redirects: map[string][]string{
			"example.com": {"US"},
		},
	}
	err := m.Provision(caddy.Context{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	m.Cleanup()

	if m.TarballURL != srv.URL {
		t.Errorf("expected custom TarballURL, got %q", m.TarballURL)
	}
	if time.Duration(m.UpdateInterval) != 6*time.Hour {
		t.Errorf("expected 6h interval, got %v", time.Duration(m.UpdateInterval))
	}
	if time.Duration(m.DownloadTimeout) != 45*time.Second {
		t.Errorf("expected 45s timeout, got %v", time.Duration(m.DownloadTimeout))
	}
}

func TestGeoProvision_InvalidTarballURL(t *testing.T) {
	m := &Module{
		TarballURL: "not a url",
		Redirects:  map[string][]string{"us.example.com": {"US"}},
	}
	err := m.Provision(caddy.Context{})
	if err == nil {
		t.Fatal("expected error for invalid tarball_url, got nil")
	}
	if !strings.Contains(err.Error(), "tarball_url") {
		t.Errorf("expected 'tarball_url' error, got: %v", err)
	}
}

func TestGeoProvision_NonHTTPTarballURL(t *testing.T) {
	m := &Module{
		TarballURL: "ftp://example.com/geo.tar.gz",
		Redirects:  map[string][]string{"us.example.com": {"US"}},
	}
	err := m.Provision(caddy.Context{})
	if err == nil {
		t.Fatal("expected error for non-http(s) tarball_url, got nil")
	}
	if !strings.Contains(err.Error(), "tarball_url") {
		t.Errorf("expected 'tarball_url' error, got: %v", err)
	}
}

func TestGeoProvision_NegativeUpdateInterval(t *testing.T) {
	m := &Module{
		TarballURL:     "https://example.com/geo.tar.gz",
		UpdateInterval: caddy.Duration(-time.Hour),
		Redirects:      map[string][]string{"us.example.com": {"US"}},
	}
	err := m.Provision(caddy.Context{})
	if err == nil {
		t.Fatal("expected error for negative update_interval, got nil")
	}
	if !strings.Contains(err.Error(), "update_interval") {
		t.Errorf("expected 'update_interval' error, got: %v", err)
	}
}

func TestGeoProvision_BelowFloorUpdateInterval(t *testing.T) {
	m := &Module{
		TarballURL:     "https://example.com/geo.tar.gz",
		UpdateInterval: caddy.Duration(30 * time.Second),
		Redirects:      map[string][]string{"us.example.com": {"US"}},
	}
	err := m.Provision(caddy.Context{})
	if err == nil {
		t.Fatal("expected error for below-floor update_interval, got nil")
	}
	if !strings.Contains(err.Error(), "update_interval") {
		t.Errorf("expected 'update_interval' error, got: %v", err)
	}
}

func TestGeoProvision_NegativeDownloadTimeout(t *testing.T) {
	m := &Module{
		TarballURL:      "https://example.com/geo.tar.gz",
		DownloadTimeout: caddy.Duration(-time.Second),
		Redirects:       map[string][]string{"us.example.com": {"US"}},
	}
	err := m.Provision(caddy.Context{})
	if err == nil {
		t.Fatal("expected error for negative download_timeout, got nil")
	}
	if !strings.Contains(err.Error(), "download_timeout") {
		t.Errorf("expected 'download_timeout' error, got: %v", err)
	}
}

func TestDownloadAndLookup(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}

	svc := &geoService{
		TarballURL: defaultTarballURL,
		Interval:   24 * time.Hour,
		Timeout:    2 * time.Minute,
		Logger:     zap.NewNop(),
	}
	svc.Launch()
	defer svc.Cancel()

	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if svc.v4.Load() != nil && svc.v6.Load() != nil {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	if svc.v4.Load() == nil || svc.v6.Load() == nil {
		t.Fatal("tables not populated within deadline")
	}

	tests := []struct {
		ip      string
		country string
	}{
		{"8.8.8.8", "US"},
		{"1.1.1.1", "AU"},
	}

	for _, tt := range tests {
		country, ok := svc.Lookup(netip.MustParseAddr(tt.ip))
		if !ok {
			t.Errorf("IP %s not found", tt.ip)
			continue
		}
		if country != tt.country {
			t.Errorf("IP %s: expected %s, got %s", tt.ip, tt.country, country)
		}
	}
}

func archiveServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	}))
}

// #19: JSON-configured country codes (which the Caddyfile path would uppercase)
// must be normalized to the uppercase codes the database stores.
func TestGeoProvision_UppercasesCountryCodes(t *testing.T) {
	srv := archiveServer(t)
	defer srv.Close()

	m := &Module{
		TarballURL: srv.URL,
		Redirects:  map[string][]string{"us.example.com": {"us", " ca "}},
	}
	if err := m.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	defer m.Cleanup()

	if m.lookup["US"] != "us.example.com" {
		t.Errorf("expected US normalized, got lookup=%v", m.lookup)
	}
	if m.lookup["CA"] != "us.example.com" {
		t.Errorf("expected CA normalized (trimmed+uppercased), got lookup=%v", m.lookup)
	}
}

// A country code mapped to two different domains is a config error, not a
// silent nondeterministic route.
func TestGeoProvision_RejectsCountryCollision(t *testing.T) {
	srv := archiveServer(t)
	defer srv.Close()

	m := &Module{
		TarballURL: srv.URL,
		Redirects: map[string][]string{
			"us.example.com": {"US", "CA"},
			"eu.example.com": {"CA"}, // CA collides with us.example.com
		},
	}
	err := m.Provision(caddy.Context{})
	if err == nil {
		m.Cleanup()
		t.Fatal("expected error for country mapped to two domains")
	}
	if !strings.Contains(err.Error(), "CA") {
		t.Errorf("expected collision error naming CA, got: %v", err)
	}
}

// A redirect domain key with a port must be rejected at config load, not
// silently produce a redirect loop at request time.
func TestGeoProvision_RejectsDomainWithPort(t *testing.T) {
	srv := archiveServer(t)
	defer srv.Close()

	m := &Module{
		TarballURL: srv.URL,
		Redirects:  map[string][]string{"us.example.com:8443": {"US"}},
	}
	err := m.Provision(caddy.Context{})
	if err == nil {
		m.Cleanup()
		t.Fatal("expected error for domain with port")
	}
	if !strings.Contains(err.Error(), "bare hostname") {
		t.Errorf("expected 'bare hostname' error, got: %v", err)
	}
}

// #16: modules with the same tarball URL and schedule share one background
// service instead of each launching its own updater.
func TestGeoProvision_SharesService(t *testing.T) {
	srv := archiveServer(t)
	defer srv.Close()

	mk := func() *Module {
		return &Module{
			TarballURL: srv.URL,
			Redirects:  map[string][]string{"us.example.com": {"US"}},
		}
	}
	m1, m2 := mk(), mk()
	if err := m1.Provision(caddy.Context{}); err != nil {
		t.Fatalf("m1 provision: %v", err)
	}
	defer m1.Cleanup()
	if err := m2.Provision(caddy.Context{}); err != nil {
		t.Fatalf("m2 provision: %v", err)
	}
	defer m2.Cleanup()

	if m1.service == nil || m1.service != m2.service {
		t.Error("modules sharing a tarball URL/schedule should share one *geoService")
	}
}
