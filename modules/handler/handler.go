package handler

import (
	"net"
	"net/http"
	"strconv"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"github.com/doors-dev/doors-caddy/common"
	"go.uber.org/zap"
)

func (m *Module) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	m.logger.Debug("doors handler: request received",
		zap.String("host", r.Host),
		zap.String("url", r.URL.Path),
		zap.String("remote_addr", r.RemoteAddr),
		zap.String("method", r.Method),
	)
	token, ok := tokenFromPath(r.URL.Path)
	if !ok {
		m.setCommonUpstreams(r)
		return next.ServeHTTP(w, r)
	}
	m.logger.Debug("doors handler: system path matched",
		zap.String("path", r.URL.Path),
	)
	if !m.setSystemUpstreams(token, r) {
		w.WriteHeader(http.StatusGone)
		return nil
	}
	rec := caddyhttp.NewResponseRecorder(w, nil, nil)
	err := next.ServeHTTP(rec, r)
	if err == nil || rec.Status() != 0 || !upstreamUnreachable(err) {
		return err
	}
	m.logger.Debug("doors handler: pinned pod unreachable, reporting Gone",
		zap.String("path", r.URL.Path),
		zap.Error(err),
	)
	w.WriteHeader(http.StatusGone)
	return nil
}

func (m *Module) setSystemUpstreams(token string, r *http.Request) bool {
	ip, err := m.cipher.Decode(token)
	if err != nil {
		// Bad tokens are attacker-triggerable; Debug avoids a log flood.
		m.logger.Debug("doors handler: failed to decode system token",
			zap.Error(err),
			zap.String("method", r.Method),
			zap.String("path", r.URL.Path),
			zap.String("host", r.Host),
			zap.String("remote_addr", r.RemoteAddr),
		)
		return false
	}
	m.logger.Debug("doors handler: token decoded",
		zap.String("ip", ip.String()),
	)
	for _, upstream := range m.Upstreams {
		if !upstream.prefix.Contains(ip) {
			continue
		}
		m.logger.Debug("doors handler: CIDR match found for system request",
			zap.String("ip", ip.String()),
			zap.String("cidr", upstream.CIDR),
		)
		common.SetUpstreams(r, []*reverseproxy.Upstream{{
			Dial: net.JoinHostPort(
				ip.String(),
				strconv.Itoa(upstream.Port),
			),
		}})
		return true
	}
	m.logger.Debug("doors handler: no CIDR match for system request",
		zap.String("ip", ip.String()),
		zap.String("method", r.Method),
		zap.String("path", r.URL.Path),
	)
	return false
}

func (m *Module) setCommonUpstreams(r *http.Request) {
	if len(m.Upstreams) == 1 {
		m.logger.Debug("doors handler: using single upstream",
			zap.String("host", m.Upstreams[0].Host),
			zap.Int("port", m.Upstreams[0].Port),
		)
		common.SetUpstreams(r, m.resolveAll(r.Context()))
		return
	}
	token, ok := tokenFromCookie(m.CookieName, r)
	if !ok {
		m.logger.Debug("doors handler: no cookie, using all upstreams")
		common.SetUpstreams(r, m.resolveAll(r.Context()))
		return
	}
	ip, err := m.cipher.Decode(token)
	if err != nil {
		// Stale/forged cookies are attacker-triggerable; Debug avoids a flood.
		m.logger.Debug("doors handler: failed to decode cookie token",
			zap.Error(err),
			zap.String("cookie_name", m.CookieName),
			zap.String("method", r.Method),
			zap.String("path", r.URL.Path),
			zap.String("host", r.Host),
			zap.String("remote_addr", r.RemoteAddr),
		)
		common.SetUpstreams(r, m.resolveAll(r.Context()))
		return
	}
	m.logger.Debug("doors handler: cookie token decoded",
		zap.String("cookie_name", m.CookieName),
		zap.String("ip", ip.String()),
	)
	for _, upstream := range m.Upstreams {
		if !upstream.prefix.Contains(ip) {
			continue
		}
		m.logger.Debug("doors handler: CIDR match found for cookie request",
			zap.String("ip", ip.String()),
			zap.String("cidr", upstream.CIDR),
			zap.String("host", upstream.Host),
		)
		up, err := upstream.Resolve(r.Context(), m.ttl, m.timeout, m.logger)
		if err != nil {
			// Fail closed: no upstream -> 503. Do not fall back to dialing the
			// hostname, which would reuse stale pooled connections.
			m.logger.Warn("doors handler: cookie upstream resolution failed",
				zap.String("host", upstream.Host), zap.Error(err))
			common.SetUpstreams(r, nil)
			return
		}
		common.SetUpstreams(r, []*reverseproxy.Upstream{up})
		return
	}
	m.logger.Debug("doors handler: no CIDR match for cookie token, using all upstreams",
		zap.String("ip", ip.String()),
		zap.String("cookie_name", m.CookieName),
		zap.String("method", r.Method),
		zap.String("path", r.URL.Path),
	)
	common.SetUpstreams(r, m.resolveAll(r.Context()))
}
