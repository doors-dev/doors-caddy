package geo

import (
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/doors-dev/doors-caddy/common"
)

func Register() {
	caddy.RegisterModule(Module{})
	httpcaddyfile.RegisterHandlerDirective(common.DirectiveGeo, func(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
		var m Module
		err := m.UnmarshalCaddyfile(h.Dispenser)
		return &m, err
	})
	// Anchor before "reverse_proxy": doors_geo is a match-less catch-all, so it
	// runs just ahead of the upstream app but yields to explicitly-configured
	// terminal directives (redir, handle, route, respond, basic_auth, ...) that
	// order earlier. Those routes — health checks, auth, static responses — must
	// win over a geo redirect; geo only redirects requests that reach it.
	httpcaddyfile.RegisterDirectiveOrder(common.DirectiveGeo, httpcaddyfile.Before, "reverse_proxy")
}
