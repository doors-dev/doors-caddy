package geo

import (
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/doors-dev/doors-caddy/common"
	"go.uber.org/zap"
)

const (
	defaultTarballURL = "https://github.com/ipverse/geo-ip-blocks/archive/refs/heads/master.tar.gz"
	minUpdateInterval = time.Minute
)

type Module struct {
	TarballURL      string              `json:"tarball_url,omitempty"`
	UpdateInterval  caddy.Duration      `json:"update_interval,omitempty"`
	DownloadTimeout caddy.Duration      `json:"download_timeout,omitempty"`
	Redirects       map[string][]string `json:"redirects,omitempty"`
	lookup          map[string]string
	service         *geoService
	logger          *zap.Logger
}

func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers." + common.DirectiveGeo,
		New: func() caddy.Module { return new(Module) },
	}
}

func (m *Module) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	m.Redirects = make(map[string][]string)
	for d.Next() {
		if d.NextArg() {
			return d.Errf("doors_geo takes no inline arguments, got %q", d.Val())
		}
		for d.NextBlock(0) {
			key := d.Val()
			switch key {
			case "tarball_url":
				if !d.NextArg() {
					return d.ArgErr()
				}
				m.TarballURL = d.Val()
				if d.NextArg() {
					return d.ArgErr()
				}
			case "update_interval":
				if !d.NextArg() {
					return d.ArgErr()
				}
				duration, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return d.Errf("invalid update_interval %q: %v", d.Val(), err)
				}
				m.UpdateInterval = caddy.Duration(duration)
				if d.NextArg() {
					return d.ArgErr()
				}
			case "download_timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				duration, err := caddy.ParseDuration(d.Val())
				if err != nil {
					return d.Errf("invalid download_timeout %q: %v", d.Val(), err)
				}
				m.DownloadTimeout = caddy.Duration(duration)
				if d.NextArg() {
					return d.ArgErr()
				}
			default:
				domain := key
				if _, exists := m.Redirects[domain]; exists {
					return d.Errf("duplicate domain block: %s", domain)
				}
				for nesting := d.Nesting(); d.NextBlock(nesting); {
					codes := append([]string{d.Val()}, d.RemainingArgs()...)
					for _, code := range codes {
						code = strings.ToUpper(strings.TrimSpace(code))
						if len(code) != 2 {
							return d.Errf("invalid country code %q", code)
						}
						m.Redirects[domain] = append(m.Redirects[domain], code)
					}
				}
				if len(m.Redirects[domain]) == 0 {
					return d.Errf("domain %q must contain at least one country code", domain)
				}
			}
		}
	}

	if len(m.Redirects) == 0 {
		return d.Err("doors_geo requires at least one domain block with country codes")
	}

	return nil
}

func (m *Module) Provision(ctx caddy.Context) (err error) {
	m.lookup = make(map[string]string)
	for domain, countries := range m.Redirects {
		for _, country := range countries {
			m.lookup[country] = domain
		}
	}
	if m.TarballURL == "" {
		m.TarballURL = defaultTarballURL
	}
	if u, err := url.ParseRequestURI(m.TarballURL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("geo module: invalid tarball_url %q: an absolute http/https URL is required", m.TarballURL)
	}
	if m.UpdateInterval < 0 {
		return fmt.Errorf("geo module: update_interval must not be negative, got %v", time.Duration(m.UpdateInterval))
	}
	if m.UpdateInterval == 0 {
		m.UpdateInterval = caddy.Duration(24 * time.Hour)
	}
	if time.Duration(m.UpdateInterval) < minUpdateInterval {
		return fmt.Errorf("geo module: update_interval must be at least %v, got %v", minUpdateInterval, time.Duration(m.UpdateInterval))
	}
	if m.DownloadTimeout < 0 {
		return fmt.Errorf("geo module: download_timeout must not be negative, got %v", time.Duration(m.DownloadTimeout))
	}
	if m.DownloadTimeout == 0 {
		m.DownloadTimeout = caddy.Duration(30 * time.Second)
	}
	m.logger = ctx.Logger(m)
	m.logger.Info("geo module: provisioning",
		zap.String("tarball_url", m.TarballURL),
		zap.Duration("update_interval", time.Duration(m.UpdateInterval)),
		zap.Duration("download_timeout", time.Duration(m.DownloadTimeout)),
		zap.Int("redirect_domains", len(m.Redirects)),
		zap.Int("lookup_entries", len(m.lookup)),
	)
	for country, domain := range m.lookup {
		m.logger.Debug("geo module: redirect mapping",
			zap.String("country", country),
			zap.String("domain", domain),
		)
	}
	m.service = &geoService{
		TarballURL: m.TarballURL,
		Logger:     ctx.Logger(m),
		Interval:   time.Duration(m.UpdateInterval),
		Timeout:    time.Duration(m.DownloadTimeout),
	}
	m.service.Launch()
	return nil
}

func (m *Module) Cleanup() error {
	if m.service == nil {
		return nil
	}
	m.service.Cancel()
	return nil
}

var (
	_ caddy.Provisioner           = (*Module)(nil)
	_ caddyhttp.MiddlewareHandler = (*Module)(nil)
	_ caddyfile.Unmarshaler       = (*Module)(nil)
)
