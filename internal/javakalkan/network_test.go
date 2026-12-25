package javakalkan

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		result, err := (wireValidateCertificate{Mode: RevocationModeOCSP}).call(c)
		if failure {
			var remote *Error
			if !errors.As(err, &remote) || remote.Code != 3 || errors.Is(err, ErrWorkerFailed) {
				t.Fatalf("HTTP failure = %v; want recoverable validation failure", err)
			}
		} else if err != nil || result.Info != "0123456789abcdef0123456789abcdef" {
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
	go func() { _, err := (wireValidateCertificate{Mode: RevocationModeOCSP}).call(c); done <- err }()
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
	c.cfg.ValidateURL = func(*url.URL) error { return errors.New("forbidden") }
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
	endpoint, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := New(Config{}).WithContext(t.Context())
	endpoint.User = url.UserPassword("user", "pass")
	if err := c.SetProxy(endpoint); err != nil {
		t.Fatal(err)
	}
	body, err := c.fetch("TSP", "http://responder.invalid/status", []byte("request"))
	if err != nil || string(body) != "timestamp response" || requests.Load() != 1 {
		t.Fatalf("proxy request: %q, %v, calls=%d", body, err, requests.Load())
	}
	c.cfg.ValidateURL = func(*url.URL) error { return errors.New("forbidden") }
	if _, err := c.fetch("TSP", "http://responder.invalid/status", nil); !errors.Is(err, errEndpoint) || requests.Load() != 1 {
		t.Fatal("proxy bypassed URL policy")
	}
	if err := c.SetProxy(nil); err != nil || c.proxyURL != nil {
		t.Fatalf("proxy disable: %v", err)
	}
}

func TestFetchReplyFailureIsTypedAndRedacted(t *testing.T) {
	secret := []byte("http://user:password@private.invalid/?key=secret")
	for _, tc := range []struct {
		err  error
		want FetchStatus
	}{
		{errInvalidURL, FetchStatusInvalidURL},
		{errEndpoint, FetchStatusPolicy},
		{errHTTPStatus, FetchStatusHTTP},
		{errEvidenceSize, FetchStatusLimit},
		{context.DeadlineExceeded, FetchStatusTimeout},
		{context.Canceled, FetchStatusCanceled},
		{io.ErrUnexpectedEOF, FetchStatusNetwork},
	} {
		reply := fetchReply(secret, errors.Join(tc.err, errors.New(string(secret))))
		frame := reply.encode()
		if reply.Status != tc.want || len(frame) != 2 || string(frame[0]) != string(tc.want) || len(frame[1]) != 0 {
			t.Errorf("%v: unexpected callback status or leaked diagnostic", tc.want)
		}
	}
}

func TestInvalidCallbackTerminatesBeforeHTTP(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer server.Close()
	t.Setenv("KALKAN_JAVA_TEST_URL", server.URL)
	for _, tc := range []struct {
		name, worker string
		request      request
	}{
		{"hash", "network", wireHash{}.request()},
		{"sign without append or timestamp", "network", wireSignCMS{}.request()},
		{"wrong mode", "network", wireValidateCertificate{Mode: RevocationModeNone}.request()},
		{"GET body", "bad-get", wireValidateCertificate{Mode: RevocationModeCRL}.request()},
		{"unknown method", "bad-method", wireVerifyCMS{}.request()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(t, tc.worker)
			if err := c.Init(); err != nil {
				t.Fatal(err)
			}
			if _, err := c.call(tc.request); !errors.Is(err, ErrWorkerFailed) {
				t.Fatalf("invalid callback: %v", err)
			}
			if _, err := c.HashData(SHA256, Input{}); !errors.Is(err, ErrWorkerFailed) {
				t.Fatalf("reuse: %v", err)
			}
			if calls.Load() != 0 {
				t.Fatal("network reached")
			}
		})
	}
}

func TestCallbackPermissions(t *testing.T) {
	get := wireFetch{Method: "GET", URL: "http://example.invalid"}
	post := wireFetch{Method: "POST", URL: get.URL, Body: []byte{1}}
	tsp := wireFetch{Method: "TSP", URL: get.URL, Body: post.Body}
	offline := []request{
		wireInit{}.request(), wireHash{}.request(), wireLoadKeyStore{}.request(),
		wireLoadTrustedCertificate{}.request(), wireConfigureRevocation{}.request(),
		wireSignCMS{}.request(), wireSignHash{}.request(), wireGetCertFromCMS{}.request(),
		wireExportCertificate{}.request(), wireSetTSAURL{}.request(), wireSignXML{}.request(),
		wireSignWSSE{}.request(), wireGetCertFromXML{}.request(), wireGetSigAlgFromXML{}.request(),
	}
	crl := Config{RevocationMode: RevocationModeCRL}
	local := Config{RevocationMode: RevocationModeCRL, RevocationSource: RevocationSource{Path: "local"}}
	disabled := Config{RevocationMode: RevocationModeNone}
	for _, req := range offline {
		for _, f := range []wireFetch{get, post, tsp} {
			if req.network.permits(crl, f) || req.network.permits(Config{}, f) {
				t.Errorf("%s allowed %s", req.name, f.Method)
			}
		}
	}
	session := []request{
		wireVerifyCMS{}.request(), wireVerifyXML{}.request(),
		wireGetTimeFromSig{}.request(), wireSignCMS{Existing: []byte{1}}.request(),
	}
	for _, req := range session {
		p := req.network
		if !p.permits(Config{}, post) || !p.permits(crl, get) || p.permits(local, get) || p.permits(Config{}, tsp) || p.permits(disabled, post) {
			t.Errorf("invalid policy for %s", req.name)
		}
	}
	for _, req := range []request{wireSignCMS{Timestamp: true}.request(), wireSignHash{Timestamp: true}.request()} {
		if !req.network.permits(disabled, tsp) || !req.network.permits(crl, get) || req.network.permits(disabled, post) {
			t.Errorf("invalid timestamp policy for %s", req.name)
		}
	}
	validation := wireValidateCertificate{Mode: RevocationModeCRL}
	if !validation.request().network.permits(disabled, get) {
		t.Fatal("request mode must override session")
	}
	validation.LocalCRLs = []byte{1}
	if validation.request().network.permits(crl, get) {
		t.Fatal("local CRLs allowed network")
	}
}
