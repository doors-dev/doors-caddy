package handler

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"go.uber.org/zap"
)

// lookupIP resolves a host to IPs. It is a package variable so tests can stub
// DNS without touching the network.
var lookupIP = net.DefaultResolver.LookupNetIP

// dnsFailTTL is a brief negative-cache window. It collapses a burst of
// concurrent callers hitting a failing host onto one lookup (they share the
// cached error instead of each launching a serialized retry), while still
// retrying roughly once per window so recovery stays sub-second.
const dnsFailTTL = time.Second

// entry is one resolution result, shared by all callers that observe it. ch is
// closed once the lookup completes; callers must receive from ch before reading
// any other field (this is the happens-before that makes the fields safe to
// read without a lock). dial is the resolved host:port, built once here so the
// hot path only wraps it in a fresh *reverseproxy.Upstream.
type entry struct {
	dial string
	err  error
	time time.Time
	ch   chan struct{}
}

type Upstream struct {
	CIDR    string `json:"cidr,omitempty"`
	Port    int    `json:"port,omitempty"`
	Host    string `json:"host,omitempty"`
	prefix  netip.Prefix
	resolve atomic.Pointer[entry]
}

// Resolve returns an upstream for this host, resolving Host to a raw IP. The
// resolved address is cached for ttl and refreshed by a single collapsed
// lookup; concurrent callers during an in-flight lookup wait on the entry's
// channel, or bail if their request context is cancelled.
//
// A fresh *reverseproxy.Upstream is built on every call rather than cached:
// reverse_proxy writes into the struct per request (Host, cb, healthCheckPolicy
// via provisionUpstream), so a shared pointer would be a data race. Only the
// address is cached — the expensive part.
func (u *Upstream) Resolve(ctx context.Context, ttl, timeout time.Duration, logger *zap.Logger) (*reverseproxy.Upstream, error) {
	e := u.resolve.Load()
	if e != nil {
		select {
		case <-e.ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if e.err != nil {
			// Negative cache: within the window, fail fast with the shared error
			// instead of each waiter launching its own serialized retry.
			if time.Since(e.time) <= dnsFailTTL {
				return nil, e.err
			}
		} else if time.Since(e.time) <= ttl {
			return &reverseproxy.Upstream{Dial: e.dial}, nil
		}
	}
	// Entry is missing or stale: claim the refresh slot. On a lost race another
	// caller is already refreshing, so re-observe from the top.
	next := &entry{ch: make(chan struct{})}
	if !u.resolve.CompareAndSwap(e, next) {
		return u.Resolve(ctx, ttl, timeout, logger)
	}
	// defer, not a plain close: if lookup ever panics, an open channel would
	// wedge every future caller waiting on it. The zero-value entry then reads
	// as stale and is retried.
	defer close(next.ch)
	next.dial, next.err = u.lookup(timeout, logger)
	next.time = time.Now()
	if next.err != nil {
		return nil, next.err
	}
	return &reverseproxy.Upstream{Dial: next.dial}, nil
}

func (u *Upstream) lookup(timeout time.Duration, logger *zap.Logger) (string, error) {
	// Detached context: the shared lookup has its own lifetime, independent of
	// whichever request happened to trigger it.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Resolve within the family of the configured pod_cidr, so a dual-stack
	// Service does not return the other family's address for the same pod.
	network := "ip4"
	if u.prefix.Addr().Is6() {
		network = "ip6"
	}
	ips, err := lookupIP(ctx, network, u.Host)
	if err != nil {
		logger.Warn("doors handler: dns resolution failed",
			zap.String("host", u.Host), zap.Error(err))
		return "", err
	}
	if len(ips) == 0 {
		return "", fmt.Errorf("no addresses for %q", u.Host)
	}
	if len(ips) > 1 {
		// Doors is single-instance per host; draining pods leave the Service
		// endpoints (readiness), so >1 means a transient rollout overlap where
		// all addresses are fresh. Any is safe; flag it for the operator.
		logger.Warn("doors handler: host resolved to multiple ready pods; rollout overlap",
			zap.String("host", u.Host), zap.Int("count", len(ips)))
	}
	return net.JoinHostPort(ips[0].Unmap().String(), strconv.Itoa(u.Port)), nil
}
