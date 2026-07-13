package handler

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"github.com/doors-dev/doors-caddy/common"
	"github.com/doors-dev/doors-caddy/lib"
	"go.uber.org/zap"
)

const (
	// dnsTTL bounds how stale a cached pod IP may be — the max window to pick up
	// a new pod during a rollout. dnsTimeout bounds a single resolution.
	dnsTTL     = 5 * time.Second
	dnsTimeout = 2 * time.Second
)

type Module struct {
	Secret     string      `json:"secret,omitempty"`
	CookieName string      `json:"cookie_name,omitempty"`
	Upstreams  []*Upstream `json:"upstreams,omitempty"`
	cipher     lib.TokenCipher
	logger     *zap.Logger
	ttl        time.Duration
	timeout    time.Duration
}

func (Module) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers." + common.DirectiveHandler,
		New: func() caddy.Module { return new(Module) },
	}
}

func (m *Module) Provision(ctx caddy.Context) (err error) {
	m.logger = ctx.Logger(m)
	m.logger.Info("doors module: provisioning",
		zap.Int("upstreams", len(m.Upstreams)),
	)
	if m.Secret == "" {
		return fmt.Errorf("secret is required")
	}
	if len(m.Upstreams) == 0 {
		return fmt.Errorf("at least one upstream is required")
	}
	if len(m.Upstreams) > 1 {
		if m.CookieName == "" {
			return fmt.Errorf("cookie_name is required when using more than 1 upstream")
		}
	}
	for i := range m.Upstreams {
		upstream := m.Upstreams[i]
		if upstream == nil {
			return fmt.Errorf("upstreams[%d] is null", i)
		}
		if upstream.CIDR == "" {
			return fmt.Errorf("upstreams[%d].cidr is required", i)
		}
		if upstream.Host == "" {
			return fmt.Errorf("upstreams[%d].host is required", i)
		}
		if upstream.Port == 0 {
			return fmt.Errorf("upstreams[%d].port is required", i)
		}
		if upstream.Port < 1 || upstream.Port > 65535 {
			return fmt.Errorf("upstreams[%d].port must be between 1 and 65535", i)
		}
		upstream.prefix, err = netip.ParsePrefix(upstream.CIDR)
		if err != nil {
			return fmt.Errorf("invalid upstreams[%d].cidr %q: %w", i, upstream.CIDR, err)
		}
		m.logger.Debug("doors module: upstream configured",
			zap.Int("index", i),
			zap.String("cidr", upstream.CIDR),
			zap.String("host", upstream.Host),
			zap.Int("port", upstream.Port),
		)
	}
	for i := range m.Upstreams {
		for j := i + 1; j < len(m.Upstreams); j++ {
			if m.Upstreams[i].prefix.Overlaps(m.Upstreams[j].prefix) {
				return fmt.Errorf("upstreams[%d].cidr %q overlaps upstreams[%d].cidr %q; upstream CIDRs must not overlap",
					i, m.Upstreams[i].CIDR, j, m.Upstreams[j].CIDR)
			}
		}
	}
	m.ttl = dnsTTL
	m.timeout = dnsTimeout
	m.cipher, err = lib.NewTokenCipher(m.Secret)
	return err
}

// resolveAll resolves every upstream host, skipping any that fail to resolve.
// An empty result makes doors_upstreams return an error, which fails the request
// closed (503) rather than routing it to a wrong or stale instance.
func (m *Module) resolveAll(ctx context.Context) []*reverseproxy.Upstream {
	result := make([]*reverseproxy.Upstream, 0, len(m.Upstreams))
	for _, u := range m.Upstreams {
		up, err := u.Resolve(ctx, m.ttl, m.timeout, m.logger)
		if err != nil {
			m.logger.Warn("doors handler: skipping unresolvable upstream",
				zap.String("host", u.Host), zap.Error(err))
			continue
		}
		result = append(result, up)
	}
	return result
}

var (
	_ caddy.Provisioner           = (*Module)(nil)
	_ caddyhttp.MiddlewareHandler = (*Module)(nil)
	_ caddyfile.Unmarshaler       = (*Module)(nil)
)

func (m *Module) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	var secretSet, cookieNameSet bool
	for d.NextBlock(0) {
		switch d.Val() {
		case "secret":
			if secretSet {
				return d.Errf("duplicate subdirective %q", d.Val())
			}
			secretSet = true
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.Secret = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "cookie_name":
			if cookieNameSet {
				return d.Errf("duplicate subdirective %q", d.Val())
			}
			cookieNameSet = true
			if !d.NextArg() {
				return d.ArgErr()
			}
			m.CookieName = d.Val()
			if d.NextArg() {
				return d.ArgErr()
			}
		case "upstream":
			if d.NextArg() {
				return d.ArgErr()
			}
			var upstream Upstream
			var cidrSet, hostSet, portSet bool
			nesting := d.Nesting()
			for d.NextBlock(nesting) {
				switch d.Val() {
				case "pod_cidr":
					if cidrSet {
						return d.Errf("duplicate upstream subdirective %q", d.Val())
					}
					cidrSet = true
					if !d.NextArg() {
						return d.ArgErr()
					}
					upstream.CIDR = d.Val()
					if d.NextArg() {
						return d.ArgErr()
					}
				case "host":
					if hostSet {
						return d.Errf("duplicate upstream subdirective %q", d.Val())
					}
					hostSet = true
					if !d.NextArg() {
						return d.ArgErr()
					}
					upstream.Host = d.Val()
					if d.NextArg() {
						return d.ArgErr()
					}
				case "upstream_port":
					if portSet {
						return d.Errf("duplicate upstream subdirective %q", d.Val())
					}
					portSet = true
					if !d.NextArg() {
						return d.ArgErr()
					}
					port, err := strconv.Atoi(d.Val())
					if err != nil {
						return d.Errf("invalid upstream_port %q", d.Val())
					}
					upstream.Port = port
					if d.NextArg() {
						return d.ArgErr()
					}
				default:
					return d.Errf("unknown upstream subdirective %q", d.Val())
				}
			}
			m.Upstreams = append(m.Upstreams, &upstream)
		default:
			return d.Errf("unknown subdirective %q", d.Val())
		}
	}

	return nil
}
