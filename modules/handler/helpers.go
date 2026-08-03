package handler

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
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

func upstreamUnreachable(err error) bool {
	if errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "operation was canceled") {
		return false
	}
	var opErr *net.OpError
	return errors.As(err, &opErr)
}
