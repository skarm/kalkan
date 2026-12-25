package javakalkan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/skarm/kalkan/internal/httpinput"
)

var (
	errInvalidURL = fmt.Errorf("%w: invalid URL", errEndpoint)
	errEndpoint   = errors.New("endpoint rejected")
	errHTTPStatus = errors.New("HTTP response is not successful")
)

// The schema grants capabilities to each operation. Only session revocation
// and validation can request evidence. A timestamp also verifies the TSA chain.
type callbackPolicy struct {
	sessionRevocation, timestamp bool
	mode                         RevocationMode
	local                        bool
}

func (p callbackPolicy) permits(cfg Config, f wireFetch) bool {
	if f.URL == "" {
		return false
	}

	if f.Method == "TSP" {
		return p.timestamp && len(f.Body) > 0
	}

	if p.sessionRevocation || p.timestamp {
		p.mode = cfg.RevocationMode
		if p.mode == "" {
			p.mode = RevocationModeOCSP
		}

		p.local = cfg.RevocationSource.Path != ""
	}

	if p.local {
		return false
	}

	switch f.Method {
	case http.MethodGet:
		return p.mode == RevocationModeCRL && len(f.Body) == 0
	case http.MethodPost:
		return p.mode == RevocationModeOCSP && len(f.Body) > 0
	default:
		return false
	}
}

func fetchReply(body []byte, err error) wireFetchReply {
	switch {
	case err == nil:
		return wireFetchReply{Status: FetchStatusOK, Body: body}
	case errors.Is(err, context.Canceled):
		return wireFetchReply{Status: FetchStatusCanceled}
	case errors.Is(err, context.DeadlineExceeded):
		return wireFetchReply{Status: FetchStatusTimeout}
	case errors.Is(err, errInvalidURL):
		return wireFetchReply{Status: FetchStatusInvalidURL}
	case errors.Is(err, errEndpoint):
		return wireFetchReply{Status: FetchStatusPolicy}
	case errors.Is(err, errEvidenceSize):
		return wireFetchReply{Status: FetchStatusLimit}
	case errors.Is(err, errHTTPStatus):
		return wireFetchReply{Status: FetchStatusHTTP}
	default:
		return wireFetchReply{Status: FetchStatusNetwork}
	}
}

// Parse the exact same URL syntax for configured and certificate-derived
// endpoints. Apply the destination policy only when making a request.
func parseEndpoint(raw string) (string, *url.URL, error) {
	value, u, err := httpinput.Parse("endpoint", raw)
	if err != nil || !utf8.ValidString(value) || u.User != nil || strings.Contains(value, "#") || len(value) > wireMaxText {
		return "", nil, errInvalidURL
	}

	return value, u, nil
}

func NormalizeEndpoint(raw string) (string, error) {
	value, _, err := parseEndpoint(raw)
	return value, err
}

func (c *Operation) validationURL(raw string) (string, error) {
	value, u, err := parseEndpoint(raw)
	if err != nil {
		return "", err
	}

	if c.cfg.ValidateURL != nil && c.cfg.ValidateURL(u) != nil {
		return "", errEndpoint
	}

	return value, nil
}

// Network access stays in Go so operation cancellation and the caller's URL
// policy also apply to endpoints extracted from untrusted certificates. Each
// request has a 15-second deadline and a bounded decoded response. Redirects
// are rejected; ambient HTTP proxy environment variables are not used.
func (c *Operation) fetch(method, rawURL string, body []byte) ([]byte, error) {
	timestamp := method == "TSP"
	if timestamp {
		method = http.MethodPost
	}

	if (method != http.MethodGet && method != http.MethodPost) || (method == http.MethodGet && len(body) != 0) {
		return nil, errEndpoint
	}

	endpoint, err := c.validationURL(rawURL)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(c.ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errInvalidURL
	}

	switch {
	case timestamp:
		req.Header.Set("Content-Type", "application/timestamp-query")
		req.Header.Set("Accept", "application/timestamp-reply")
	case method == http.MethodPost:
		req.Header.Set("Content-Type", "application/ocsp-request")
		req.Header.Set("Accept", "application/ocsp-response")
	default:
		req.Header.Set("Accept", "application/pkix-crl, application/x-pkcs7-crl, */*")
	}

	transport := &http.Transport{
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  10 * time.Second,
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true,
	}
	if c.proxyURL != nil {
		transport.Proxy = http.ProxyURL(c.proxyURL)
	}
	defer transport.CloseIdleConnections()

	httpClient := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errEndpoint },
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, errHTTPStatus
	}

	limit := c.evidenceLimit()

	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}

	if int64(len(data)) > limit {
		return nil, errEvidenceSize
	}

	return data, nil
}
