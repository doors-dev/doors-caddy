package handler

import (
	"errors"
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
)

func tokenFromPath(path string) (string, bool) {
	if len(path) <= 3 || path[:3] != "/~/" {
		return "", false
	}
	rest := path[3:]
	i := strings.IndexByte(rest, '/')
	if i == -1 {
		return rest, true
	}
	if i == 0 {
		return "", false
	}
	return rest[:i], true
}

func tokenFromCookie(name string, r *http.Request) (string, bool) {
	c, err := r.Cookie(name)
	if err != nil {
		return "", false
	}
	return c.Value, true
}

// upstreamUnreachable reports whether err is a failure to dial the pinned pod. Caddy wraps dial
// failures in reverseproxy.DialError, which has no Unwrap; errors from an established connection
// are not wrapped and stay 502, since a live pod produces those too.
func upstreamUnreachable(err error) bool {
	var dialErr reverseproxy.DialError
	return errors.As(err, &dialErr)
}
