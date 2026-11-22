# syntax=docker/dockerfile:1

# Base images use floating "latest" tags (not version- or digest-pinned) so
# builds pick up upstream patches automatically; the trade-off
# (non-reproducible builds) is accepted. go.mod requires go >= 1.27.4, which
# any current golang:alpine satisfies.

FROM golang:alpine AS build
WORKDIR /src
# Copy go.sum explicitly (no glob) so a missing checksum file fails the build.
COPY go.mod go.sum ./
# Every dependency is a public module, fetched through the Go module proxy and
# checked against go.sum and the public checksum database.
ARG GOPROXY=https://proxy.golang.org,direct
RUN GOFLAGS=-mod=readonly go mod download && go mod verify
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY skills/ ./skills/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/kalip ./cmd/kalip

FROM alpine:latest
# APK_MIRROR optionally points apk at a package mirror during the build. The
# original repositories file is restored in the same RUN, so the image never
# ships the mirror address.
ARG APK_MIRROR=
RUN cp /etc/apk/repositories /tmp/apk-repositories \
    && if [ -n "$APK_MIRROR" ]; then sed -i "s#https\?://dl-cdn.alpinelinux.org/alpine#${APK_MIRROR%/}#" /etc/apk/repositories; fi \
    && apk add --no-cache ca-certificates git openssh-client sops age nss_wrapper \
    && mv /tmp/apk-repositories /etc/apk/repositories \
    && addgroup -S -g 10001 kalip \
    && adduser -S -D -H -u 10001 -G kalip kalip \
    && mkdir -p /etc/kalip /var/lib/kalip/repos \
    && chmod 0755 /etc/kalip \
    && chmod -R a+rX /usr /etc/ssl \
    # /var/lib/kalip is 1777 (world-writable + sticky) to support arbitrary
    # assigned UIDs under "docker run --user <uid>:<gid>" without a named volume.
    # The sticky bit prevents deletion of files owned by other UIDs but does NOT
    # prevent other UIDs from creating sibling files.
    #
    # This model assumes the container is SINGLE-TENANT
    # (one kalip process, no shared sidecars/exec-sessions with different UIDs).
    # For multi-process or exec-accessible containers, prefer a named volume or
    # tmpfs mounted at /var/lib/kalip owned by the runtime UID, which gives a
    # private writable root without world-write on the host filesystem layer.
    #
    # /var/lib/kalip/repos holds the Git checkouts (workDir: /var/lib/kalip)
    # and is the mountpoint for a named volume that keeps them across container
    # recreation, so Kalip can serve its last synced configuration while the
    # Git server is down. It exists in the image so Docker initializes a new
    # named volume with its 1777 mode; a volume over a missing path would be
    # root-owned 0755 and unwritable. Mount only this directory: the rest of
    # /var/lib/kalip holds the SSH private key written by the entrypoint.
    && chmod 1777 /var/lib/kalip /var/lib/kalip/repos
COPY --from=build /out/kalip /usr/local/bin/kalip
COPY docker-entrypoint.sh /usr/local/bin/kalip-entrypoint
RUN chmod 0755 /usr/local/bin/kalip /usr/local/bin/kalip-entrypoint
USER 10001:10001
EXPOSE 8080
# Health check using busybox wget (available on alpine).
# Assumes the default listen address 127.0.0.1:8080. If the port is changed
# via config (listenAddr), update this HEALTHCHECK or use a named volume
# sidecar approach. The /-/healthz endpoint requires no authentication.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget -q --spider http://127.0.0.1:8080/-/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/kalip-entrypoint"]
