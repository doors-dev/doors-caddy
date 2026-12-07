# syntax=docker/dockerfile:1

# Build on the runner's native platform and cross-compile for the target,
# so multi-arch images do not need QEMU emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/caddy ./cmd/caddy

# Official Caddy image: /etc/caddy/Caddyfile, /data and /config volumes,
# CA certificates, default ports 80/443/2019.
FROM caddy:2.11-alpine
COPY --from=build /out/caddy /usr/bin/caddy
RUN caddy list-modules | grep -q doors_handler
