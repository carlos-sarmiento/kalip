# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/kalip ./cmd/kalip

FROM alpine:3.21
RUN apk add --no-cache ca-certificates git openssh-client sops age nss_wrapper \
    && addgroup -S -g 65532 kalip \
    && adduser -S -D -H -u 65532 -G kalip kalip \
    && mkdir -p /etc/kalip /var/lib/kalip \
    && chmod 0755 /etc/kalip \
    && chmod 1777 /var/lib/kalip
COPY --from=build /out/kalip /usr/local/bin/kalip
COPY docker-entrypoint.sh /usr/local/bin/kalip-entrypoint
RUN chmod 0755 /usr/local/bin/kalip /usr/local/bin/kalip-entrypoint
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/kalip-entrypoint"]
