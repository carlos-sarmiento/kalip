package kalipinit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

const (
	// kalipHeader marks every response Kalip itself produces. A non-2xx
	// response without it came from something in front of Kalip, such as a
	// reverse proxy with no route because that instance is down, so another
	// instance may still succeed.
	kalipHeader = "X-Kalip"
	// dialTimeout bounds connecting to one address so an unreachable host
	// does not consume the whole attempt budget.
	dialTimeout = 5 * time.Second
)

// fetcher downloads a rendered file from whichever Kalip instance can serve
// it. Kalip runs as several interchangeable instances behind one DNS name, so
// fetcher tries each resolved address in random order (which also spreads
// load) until one returns a fresh response.
type fetcher struct {
	// attemptTimeout bounds one request to one address.
	attemptTimeout time.Duration
	// resolve returns the host:port endpoints to try for u, or a single ""
	// endpoint meaning "dial normally" (e.g. when a proxy is configured).
	resolve func(ctx context.Context, u *url.URL) ([]string, error)
	shuffle func([]string)
	// warnings, when set, receives a line for each address that fails.
	warnings io.Writer
}

func newFetcher(warnings io.Writer) fetcher {
	return fetcher{
		attemptTimeout: requestTimeout,
		resolve:        resolveEndpoints,
		shuffle: func(endpoints []string) {
			rand.Shuffle(len(endpoints), func(i, j int) { endpoints[i], endpoints[j] = endpoints[j], endpoints[i] })
		},
		warnings: warnings,
	}
}

// attemptError is a failure from one address. retry reports whether another
// instance could answer differently.
type attemptError struct {
	msg   string
	retry bool
}

func (e *attemptError) Error() string { return e.msg }

// download returns the body of source and whether it came from a stale
// checkout. Failures that every instance would return identically (an
// answer from Kalip itself such as 401 or 404) end the search at once; other
// failures move on to the next address. A stale response is kept only as a
// fallback while the remaining addresses are tried for a fresh one.
func (f fetcher) download(ctx context.Context, source, token string) ([]byte, bool, error) {
	parsed, err := url.Parse(source)
	if err != nil {
		return nil, false, errors.New("invalid URL")
	}
	endpoints, err := f.resolve(ctx, parsed)
	if err != nil {
		return nil, false, errors.New("host could not be resolved")
	}
	f.shuffle(endpoints)

	var staleBody []byte
	var lastErr error
	for index, endpoint := range endpoints {
		body, stale, err := f.attempt(ctx, endpoint, source, token)
		if err != nil {
			var failed *attemptError
			if !errors.As(err, &failed) || !failed.retry {
				return nil, false, err
			}
			lastErr = err
			if f.warnings != nil && index < len(endpoints)-1 {
				_, _ = fmt.Fprintf(f.warnings, "kalip-init: warning: %s via %s failed: %v; trying another Kalip address\n", source, endpoint, err)
			}
			continue
		}
		if !stale {
			return body, false, nil
		}
		if staleBody == nil {
			staleBody = body
		}
	}
	if staleBody != nil {
		return staleBody, true, nil
	}
	if len(endpoints) > 1 {
		return nil, false, fmt.Errorf("all %d Kalip addresses failed; last: %w", len(endpoints), lastErr)
	}
	return nil, false, lastErr
}

func (f fetcher) attempt(ctx context.Context, endpoint, source, token string) ([]byte, bool, error) {
	attemptCtx, cancel := context.WithTimeout(ctx, f.attemptTimeout)
	defer cancel()

	request, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, source, nil)
	if err != nil {
		return nil, false, errors.New("request could not be created")
	}
	request.Header.Set("Accept", "application/yaml, text/yaml, application/json, text/plain")
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("User-Agent", "kalip-init/1")

	response, err := f.client(endpoint).Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, errors.New("request timed out or was canceled")
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, false, &attemptError{msg: "request timed out", retry: true}
		}
		return nil, false, &attemptError{msg: "request failed", retry: true}
	}
	defer response.Body.Close()

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		fromKalip := response.Header.Get(kalipHeader) != ""
		return nil, false, &attemptError{
			msg:   fmt.Sprintf("HTTP %d", response.StatusCode),
			retry: !fromKalip || response.StatusCode >= 500,
		}
	}
	if response.ContentLength > maxRenderedBytes {
		return nil, false, errors.New("response exceeds the 1 MiB limit")
	}

	var body bytes.Buffer
	written, err := io.Copy(&body, io.LimitReader(response.Body, maxRenderedBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, errors.New("request timed out or was canceled")
		}
		return nil, false, &attemptError{msg: "response could not be read", retry: true}
	}
	if written == 0 {
		return nil, false, errors.New("response is empty")
	}
	if written > maxRenderedBytes {
		return nil, false, errors.New("response exceeds the 1 MiB limit")
	}
	return body.Bytes(), response.Header.Get(staleHeader) == "true", nil
}

// client returns an HTTP client that connects to endpoint while keeping the
// URL's host for TLS verification and the Host header. Redirects are never
// followed so the bearer token cannot be forwarded elsewhere.
func (f fetcher) client(endpoint string) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if endpoint != "" {
		dialer := &net.Dialer{Timeout: dialTimeout}
		transport.Proxy = nil
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, endpoint)
		}
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// resolveEndpoints returns every address of u's host joined with its port.
// With a proxy configured for u, it returns a single "" endpoint so the
// request goes through the proxy unchanged.
func resolveEndpoints(ctx context.Context, u *url.URL) ([]string, error) {
	if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); err != nil || proxy != nil {
		return []string{""}, nil
	}
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil {
		return []string{net.JoinHostPort(addr.String(), port)}, nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(addrs))
	endpoints := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		endpoint := net.JoinHostPort(addr.Unmap().String(), port)
		if !seen[endpoint] {
			seen[endpoint] = true
			endpoints = append(endpoints, endpoint)
		}
	}
	if len(endpoints) == 0 {
		return nil, errors.New("no addresses")
	}
	return endpoints, nil
}
