# Audit: doors-caddy

*Date: 2026-07-09. Scope: full plugin (`doors_handler`, `doors_upstreams`, `doors_geo`), README, and configuration paths. Method: 10 parallel dimension reviews (crypto, handler config/runtime, upstream/context plumbing, geo service/handler, web security, concurrency, Caddy API conformance, DNS/routing semantics, docs/tests), merged to 25 candidate findings, each independently verified by a 3-lens adversarial panel (code truth, reachability/impact, devil's advocate). 24 confirmed, 1 refuted. Claims cross-checked against caddy v2.11.4 source and the live ipverse/geo-ip-blocks repository. `go build`, `go vet`, and `go test ./...` all pass.*

---

## Crashers — whole Caddy process dies

### 1. `panic(err)` in background updater on invalid `tarball_url`

`modules/geo/service.go:179` — `tarball_url` is never validated at Provision. A malformed URL (space, control character, bad scheme) makes `http.NewRequestWithContext` return an error, which is passed to `panic` inside the updater goroutine. There is no `recover`, so the entire Caddy process crashes — and crash-loops on restart, since the config is persistent.

**Fix:** validate the URL in `Provision` (e.g. `url.ParseRequestURI`) and return an error from `update()` instead of panicking.

### 2. `jitter()` panics on tiny or negative `update_interval`

`modules/geo/service.go:333` — `rand.Int63n(n)` panics when `n <= 0`. `update_interval -1h` (or any duration under 5ns) passes Caddyfile parsing, then panics in the updater goroutine after the first successful download, killing the process.

**Fix:** validate `UpdateInterval > 0` in `Provision`, with a sane floor (e.g. 1 minute).

---

## Broken configuration — documented setups don't work

### 3. `cookie_name` Caddyfile subdirective does not exist

`modules/handler/module.go:113` — the `UnmarshalCaddyfile` switch handles only `secret` and `upstream`. The README's own Caddyfile example fails with `unknown subdirective "cookie_name"`. Since `Provision` requires `cookie_name` when there is more than one upstream, **multi-upstream is unconfigurable via Caddyfile at all**. No test covers Caddyfile parsing of `cookie_name`.

**Fix:** add a `cookie_name` case; add a parse test that runs the README example verbatim.

### 4. README JSON example uses the wrong reverse_proxy key

`README.md` (JSON config section) — uses `"upstreams": {"source": "doors_upstreams"}`. In caddy v2.11.4, `upstreams` is the static pool `[]*Upstream` (reverseproxy.go:119); the dynamic source key is `"dynamic_upstreams"` (reverseproxy.go:130). The documented JSON fails to load.

**Fix:** change the example to `"dynamic_upstreams": {"source": "doors_upstreams"}`.

### 5. `doors_geo` directive ordered too late

`modules/geo/register.go:17` — `RegisterDirectiveOrder(doors_geo, Before, "reverse_proxy")` places it after `redir`, `rewrite`, `handle`, `route`, `respond`, and `templates`. Any terminating directive earlier in the chain means the geo redirect silently never runs.

**Fix:** order it much earlier, e.g. `Before "redir"`.

### 6. Geo Caddyfile accepts empty/invalid config

`modules/geo/module.go:35` — zero domain blocks are accepted even though the README says at least one is required; inline arguments after the directive are silently discarded. The handler then no-ops silently.

**Fix:** error when no domain blocks are present; reject unexpected inline args.

### 7. `doors_upstreams` silently ignores a config block

`modules/upstream/module.go:19` — a `{ ... }` block after the directive is silently swallowed instead of producing a parse error.

**Fix:** error if a block is present.

### 8. Overlapping upstream CIDRs accepted

`modules/handler/module.go:70` — two upstreams with the same (or overlapping) CIDR provision fine; requests match the first, causing silent misrouting. The README requires non-overlapping CIDRs but nothing enforces it.

**Fix:** validate pairwise `prefix.Overlaps` in `Provision` and fail config load.

### 9. Duplicate Caddyfile subdirectives are last-one-wins

`modules/handler/module.go:117` — `secret` (etc.) specified twice is silently accepted, last value wins. Low severity; error on duplicates for defense against config typos.

---

## Runtime correctness

### 10. Per-request blocking DNS resolution

`modules/handler/module.go:86` — `net.LookupHost` runs per request, per upstream, serially, with no context, no timeout, no caching, and no singleflight. DNS degradation stalls every request site-wide (default resolver timeout ~5s × attempts). Every anonymous request triggers N lookups — a cheap unauthenticated DNS-amplification/DoS vector.

**Fix:** short-TTL cache + singleflight (or a background refresher goroutine); use `net.Resolver.LookupHost` with the request context so lookups are cancellable.

### 11. Only the first resolved IP is used

`modules/handler/module.go:95` — `ips[0]`; remaining pod IPs are discarded, so there is no failover. Go's resolver ordering is stable (RFC 6724), so with more than one fresh pod behind the headless service, all new sessions pin to a single pod.

### 12. DNS-failure fallback dials the hostname

`modules/handler/module.go:90` — on lookup failure the upstream falls back to `host:port`. This re-introduces the exact stale-connection-pool problem the README says raw IPs exist to avoid: during resolver blips, requests reuse pooled connections to drained pods.

**Fix:** consider failing the request (or serving from a cached last-known-good IP) instead of dialing the hostname.

### 13. No `Unmap()` after token decode — IPv4-mapped IPv6 never matches

`modules/handler/handler.go:52,108` — `netip.Prefix.Contains` returns false for an IPv4-mapped IPv6 address against an IPv4 CIDR. If the Doors app encodes `::ffff:10.0.0.x` (e.g. an IP taken from a socket address), every system request gets 410 → client reload loop; cookie affinity is dead.

**Fix:** `ip = ip.Unmap()` after `Decode` (one line, both call sites).

### 14. Geo host comparison ignores case and port

`modules/geo/handler.go:69,80` — `domain == r.Host` is case-sensitive and port-blind. `Host: US.example.com` bypasses the loop guard; sites on non-standard ports either redirect-loop or redirect to a target URL with the port dropped.

**Fix:** strip the port with `net.SplitHostPort` (when present) and compare with `strings.EqualFold`.

### 15. Redirect scheme derived solely from `r.TLS`

`modules/geo/handler.go:76` — behind a TLS-terminating load balancer, or with h2c, `r.TLS == nil`, so the 307 goes to `http://…` — an HTTPS→HTTP downgrade. The README promises `https://` redirects.

**Fix:** always redirect to `https://`, or honor `X-Forwarded-Proto` from trusted proxies.

### 16. Geo database dropped on every config reload; duplicated per site block

`modules/geo/module.go:128` — `Provision` creates a fresh `geoService` per instance. Every reload (and every site block using `doors_geo`) triggers a full re-download, an outage window where redirects silently pass through until the download completes, and N in-memory copies of the tables.

**Fix:** share the service via `caddy.UsagePool` keyed by tarball URL.

### 17. Gzip bomb — decompressed size unbounded

`modules/geo/service.go:267` — the 32 MiB cap applies to compressed bytes only; the tar/JSON decompression is unbounded (gzip allows ~1000:1, i.e. ~32 GiB) → OOM. The source URL is operator-configured (default: GitHub), so this is supply-chain-conditional rather than attacker-facing.

**Fix:** wrap the decompressed stream (`gz` or `tr`) in an `io.LimitReader` with an explicit budget.

### 18. Silent truncation at exactly 32 MiB

`modules/geo/service.go:222` — `io.LimitReader` truncates without error; the subsequent parse failure produces a misleading "parse error" and a permanent retry loop — geo updates stop forever if the database outgrows the cap. (Current tarball is 4.5 MB compressed — verified live — so there is headroom today.)

**Fix:** read `maxBodySize + 1` bytes and return an explicit "tarball exceeds size limit" error when the extra byte is present.

### 19. JSON-configured country codes not normalized to uppercase

`modules/geo/module.go:99-104` — the Caddyfile path uppercases codes; the JSON path does not. `"redirects": {"us.example.com": ["us"]}` builds a lookup keyed `"us"`, while the database stores `"US"` (verified live against ipverse: `"countryCode": "US"`), so redirects silently never fire.

**Fix:** `strings.ToUpper` in `Provision` when building `m.lookup`.

### 20. Warn-level logs on attacker-controlled hot paths

`modules/geo/handler.go:47,58`; `modules/handler/handler.go:92,119` — every unmatched IP, unknown country, or bad cookie emits a Warn line per request. An attacker (or normal traffic before the DB loads) floods logs at line rate.

**Fix:** demote routine per-request conditions to Debug.

---

## Design notes (informational)

- **Tokens have no expiry or binding** (`lib/token.go`): a leaked or stale token is valid forever. Pod IP recycling inside `pod_cidr` can route old sessions (with their cookies) to an unrelated new pod. SSRF blast radius is correctly bounded by the CIDR match — good design there.
- **Static AAD** (`doors-pod-ip-v1`): tokens are interchangeable across all sites/instances sharing a secret. Consider adding per-site context to the AAD if secrets are ever shared.
- **README drift**: the multi-upstream no-cookie path stores DNS-resolved raw IPs, not "hosts" as written.
- **Typo**: `"not provider by"` → `"not provided by"` in `modules/upstream/upstream.go:11`.

---

## Refuted during verification

- *"Empty-token system paths (`/~/`, `/~//x`) bypass the 410 contract and reach an arbitrary pod."* — Refuted: these paths fall through to normal routing (the fresh pod via common upstreams), not to an arbitrary pod, and legitimate clients never emit them (`Encode` never yields an empty token).

---

## What's solid

- **Crypto**: `cipher.NewGCMWithRandomNonce` used correctly (nil nonce to `Seal`/`Open`, nonce embedded in ciphertext), AAD applied consistently, decode errors wrapped and handled, standard-base64 key matches the documented `openssl rand -base64 32`.
- **Context plumbing**: handler → upstreams via `caddyhttp.SetVar`/`GetVar` is sound; fresh upstream slices per request; no data races found; misordered directives produce a clear error from `GetUpstreams`.
- **Geo tables**: atomic pointer swap is correct; lookups never block during updates; ETag/If-Modified-Since handled properly; backoff caps correctly at 1h.
- **ipverse integration**: tarball layout (`country/<cc>/<cc>.json`), field casing (`"countryCode": "US"`), and size (4.5 MB vs 32 MiB cap) all verified against the live repository — the parser matches reality.

---

## Priority

Fix first: **#1, #2** (process crashers), **#3, #5** (documented configs that cannot work), **#10** (site-wide stall / DoS vector).
