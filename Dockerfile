# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags='-s -w' -o /out/kalip ./cmd/kalip

FROM alpine:3.21
RUN apk add --no-cache ca-certificates git openssh-client sops \
    && addgroup -S -g 65532 kalip \
    && adduser -S -D -H -u 65532 -G kalip kalip \
    && mkdir -p /var/lib/kalip \
    && chown -R kalip:kalip /var/lib/kalip
COPY --from=build /out/kalip /usr/local/bin/kalip
USER 65532:65532
ENV KALIP_ADDR=:8080 \
    KALIP_WORKDIR=/var/lib/kalip
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/kalip"]
