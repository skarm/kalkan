package javakalkan

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNetworkCallbackAndRecovery(t *testing.T) {
	var reject atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/ocsp-request" {
			t.Error("unexpected OCSP request headers")
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != "OCSP request" {
			t.Errorf("request body = %q", body)
		}
		if reject.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("0123456789abcdef0123456789abcdef"))
	}))
	defer server.Close()
	t.Setenv("KALKAN_JAVA_TEST_URL", server.URL)
	c := testClient(t, "network")
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	for _, failure := range []bool{false, true, false} {
		reject.Store(failure)
		result, err := c.HashData(SHA256, Input{})
		if failure {
			var remote *Error
			if !errors.As(err, &remote) || remote.Code != 3 || errors.Is(err, ErrWorkerFailed) {
				t.Fatalf("HTTP failure = %v; want recoverable validation failure", err)
			}
		} else if err != nil || string(result) != "0123456789abcdef0123456789abcdef" {
			t.Fatalf("callback response = %q, %v", result, err)
		}
	}
}

func TestNetworkCallbackCancellation(t *testing.T) {
	started := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	t.Setenv("KALKAN_JAVA_TEST_URL", server.URL)
	c := testClient(t, "network")
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c = c.WithContext(ctx)
	done := make(chan error, 1)
	go func() { _, err := c.HashData(SHA256, Input{}); done <- err }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancellation = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("network cancellation left the worker call blocked")
	}
}

func TestValidationFetchBoundaries(t *testing.T) {
	var reached atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		_, _ = w.Write([]byte("unwanted"))
	}))
	defer destination.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	c := New(Config{MaxInputSize: 10}).WithContext(t.Context())
	if _, err := c.fetch(http.MethodGet, redirect.URL, nil); !errors.Is(err, errEndpoint) {
		t.Fatalf("redirect error = %v", err)
	}
	if reached.Load() != 0 {
		t.Fatal("redirect destination was contacted")
	}
	c.cfg.ValidateURL = func(string) (string, error) { return "", errors.New("forbidden") }
	if _, err := c.fetch(http.MethodGet, destination.URL, nil); !errors.Is(err, errEndpoint) || reached.Load() != 0 {
		t.Fatalf("endpoint policy error = %v, requests = %d", err, reached.Load())
	}
	c.cfg.ValidateURL = nil
	for _, endpoint := range []string{"file:///tmp/list.crl", "http://user:secret@example.com", "https://example.com/#fragment"} {
		if _, err := c.fetch(http.MethodGet, endpoint, nil); !errors.Is(err, errEndpoint) {
			t.Fatalf("unsafe endpoint accepted: %v", err)
		}
	}
	compressed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		writer := gzip.NewWriter(w)
		_, _ = writer.Write(bytes.Repeat([]byte("large response"), 1000))
		_ = writer.Close()
	}))
	defer compressed.Close()
	if _, err := c.fetch(http.MethodGet, compressed.URL, nil); !errors.Is(err, errEvidenceSize) {
		t.Fatalf("decompressed response limit = %v", err)
	}
}

func TestExplicitProxyRoutingAndPolicy(t *testing.T) {
	var requests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.String() != "http://responder.invalid/status" {
			t.Errorf("unexpected destination %s", r.URL)
		}
		if r.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
			t.Error("proxy authentication missing")
		}
		if r.Header.Get("Content-Type") != "application/timestamp-query" {
			t.Error("TSP request headers missing")
		}
		_, _ = w.Write([]byte("timestamp response"))
	}))
	defer proxy.Close()
	host, port, err := net.SplitHostPort(strings.TrimPrefix(proxy.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	c := New(Config{}).WithContext(t.Context())
	if err := c.configureProxy(Proxy{Enabled: true, Address: host, Port: port, User: "user", Password: "pass"}); err != nil {
		t.Fatal(err)
	}
	body, err := c.fetch("TSP", "http://responder.invalid/status", []byte("request"))
	if err != nil || string(body) != "timestamp response" || requests.Load() != 1 {
		t.Fatalf("proxy request: %q, %v, calls=%d", body, err, requests.Load())
	}
	c.cfg.ValidateURL = func(string) (string, error) { return "", errors.New("forbidden") }
	if _, err := c.fetch("TSP", "http://responder.invalid/status", nil); !errors.Is(err, errEndpoint) || requests.Load() != 1 {
		t.Fatal("proxy bypassed URL policy")
	}
	if err := c.configureProxy(Proxy{}); err != nil || c.proxyURL != nil {
		t.Fatalf("proxy disable: %v", err)
	}
}
