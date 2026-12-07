// Command caddy is a Caddy binary with the standard modules plus the
// Doors modules (doors_geo, doors_handler, doors_upstreams). It is what the
// Docker image ships; it builds from this module's go.mod/go.sum, so the
// image uses exactly the dependency versions the plugin is tested with.
package main

import (
	caddycmd "github.com/caddyserver/caddy/v2/cmd"

	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/doors-dev/doors-caddy/plugin"
)

func main() {
	caddycmd.Main()
}
