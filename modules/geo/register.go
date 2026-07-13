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
	// Anchor before "redir": in Caddy's default directive order "redir" sits
	// ahead of rewrite, handle, handle_path, route, respond, and reverse_proxy.
	// Ordering doors_geo before "redir" guarantees its geo redirect runs before
	// any terminating/redirect/routing handler can consume the request. Anchoring
	// before "reverse_proxy" (the old behaviour) let those earlier terminal
	// directives silently pre-empt the geo redirect.
	httpcaddyfile.RegisterDirectiveOrder(common.DirectiveGeo, httpcaddyfile.Before, "redir")
}
