# syntax=docker/dockerfile:1

# Base images pinned by digest for reproducible builds.
# Refresh digests deliberately when updating base images.
# Resolved 2026-07-02 via Docker Hub registry API (docker-content-digest header).
# (golang bumped to 1.24-alpine because go.mod requires go >= 1.24.0.)
#
# golang:1.24-alpine  -> sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191
# alpine:3.21         -> sha256:48b0309ca019d89d40f670aa1bc06e426dc0931948452e8491e3d65087abc07d

FROM golang:1.24-alpine@sha256:8bee1901f1e530bfb4a7850aa7a479d17ae3a18beb6e09064ed54cfd245b7191 AS build
WORKDIR /src
# Copy go.sum explicitly (no glob) so a missing checksum file fails the build.
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY cmd/ ./cmd/
COPY internal/ ./internal/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/kalip ./cmd/kalip

FROM alpine:3.21@sha256:48b0309ca019d89d40f670aa1bc06e426dc0931948452e8491e3d65087abc07d
RUN apk add --no-cache ca-certificates git openssh-client sops age nss_wrapper \
    && addgroup -S -g 10001 kalip \
    && adduser -S -D -H -u 10001 -G kalip kalip \
    && mkdir -p /etc/kalip /var/lib/kalip \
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
    && chmod 1777 /var/lib/kalip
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
