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
	"strconv"
	"strings"
	"time"
)

var (
	errEndpoint   = errors.New("endpoint rejected")
	errHTTPStatus = errors.New("HTTP response is not successful")
)

func safeFetchError(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, errEndpoint):
		return "endpoint rejected by URL policy (redirects are disabled)"
	case errors.Is(err, errEvidenceSize):
		return "input exceeds size limit"
	case errors.Is(err, errHTTPStatus):
		return errHTTPStatus.Error()
	default:
		return "network failure"
	}
}

func (c *Operation) validationURL(raw string) (string, error) {
	if c.cfg.ValidateURL != nil {
		var err error

		raw, err = c.cfg.ValidateURL(raw)
		if err != nil {
			return "", errors.Join(errEndpoint, err)
		}
	}

	return parseHTTPURL(raw)
}

func parseHTTPURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return "", errEndpoint
	}

	return raw, nil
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
		return nil, errEndpoint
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

type Proxy struct {
	Enabled                       bool
	Address, Port, User, Password string
}

func (c *Operation) configureProxy(req Proxy) error {
	if !req.Enabled {
		c.proxyURL = nil
		return nil
	}

	port, err := strconv.Atoi(req.Port)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%w: proxy port", ErrInvalidInput)
	}

	if req.Address == "" || strings.ContainsAny(req.Address, "/@?# \t\r\n") {
		return fmt.Errorf("%w: proxy address", ErrInvalidInput)
	}

	proxy := &url.URL{Scheme: "http", Host: net.JoinHostPort(strings.Trim(req.Address, "[]"), req.Port)}
	if req.User != "" || req.Password != "" {
		proxy.User = url.UserPassword(req.User, req.Password)
	}

	c.proxyURL = proxy

	return nil
}
