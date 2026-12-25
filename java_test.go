package kalkan

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestJavaConfigurationRejectsClasspathSeparator(t *testing.T) {
	jar := filepath.Join(t.TempDir(), "provider"+string(filepath.ListSeparator)+"extra.jar")
	_, err := openWithBackendFactory(t.Context(), []Option{WithJavaProvider(jar)}, func(config) (backend, error) {
		t.Error("ambiguous provider classpath reached library factory")
		return newNativeBackend(&fakeSDK{}), nil
	})
	if err == nil {
		t.Fatal("ambiguous provider classpath accepted")
	}
}

func TestJavaConfigurationRejectsAmbiguousBackend(t *testing.T) {
	jar := filepath.Join(t.TempDir(), "provider.jar")
	for name, options := range map[string][]Option{
		"two backends":                    {WithLibraryPath(testLibraryPath()), WithJavaProvider(jar)},
		"empty Java with native":          {WithLibraryPath(testLibraryPath()), WithJavaProvider("")},
		"empty native with Java":          {WithJavaProvider(jar), WithLibraryPath("")},
		"Go OCSP with Java":               {WithJavaProvider(jar), WithCustomOCSP()},
		"XML without provider":            {WithLibraryPath(testLibraryPath()), WithJavaXMLLibraries(jar)},
		"invalid provider UTF-8":          {WithJavaProvider(jar + "\xff")},
		"invalid XML JAR UTF-8":           {WithJavaProvider(jar), WithJavaXMLLibraries(jar + "\xff")},
		"relative XML JAR":                {WithJavaProvider(jar), WithJavaXMLLibraries("adapter.jar")},
		"NUL XML JAR":                     {WithJavaProvider(jar), WithJavaXMLLibraries(jar + "\x00other")},
		"relative JAR":                    {WithJavaProvider("provider.jar")},
		"NUL launcher":                    {WithJavaProvider(jar), WithJavaExecutable("java\x00other")},
		"launcher without provider":       {WithLibraryPath(testLibraryPath()), WithJavaExecutable("java")},
		"revocation without provider":     {WithLibraryPath(testLibraryPath()), WithJavaRevocation(CertificateValidationNone, "")},
		"unspecified revocation mode":     {WithJavaProvider(jar), WithJavaRevocation(CertificateValidationUnspecified, "")},
		"unknown revocation mode":         {WithJavaProvider(jar), WithJavaRevocation(CertificateValidationMode(99), "")},
		"source with disabled revocation": {WithJavaProvider(jar), WithJavaRevocation(CertificateValidationNone, "https://example.com")},
		"unsupported URL scheme":          {WithJavaProvider(jar), WithJavaRevocation(CertificateValidationOCSP, "file:///tmp/ocsp")},
	} {
		t.Run(name, func(t *testing.T) {
			called := false
			_, err := openWithBackendFactory(context.Background(), options, func(config) (backend, error) {
				called = true
				return newNativeBackend(&fakeSDK{}), nil
			})
			if !errors.Is(err, ErrInvalidInput) || called {
				t.Fatalf("Open = %v, factory called = %t", err, called)
			}
		})
	}
}

func TestJavaRejectsInvalidEndpointsBeforeFactory(t *testing.T) {
	for _, raw := range []string{"https://example.test/\xff", "https://example.test/" + strings.Repeat("a", 8192), "http://user:secret@host.test", "http://host.test/#frag", "http://host.test/#", "http://host.test/%zz"} {
		for _, opt := range []Option{WithTSAURL(raw), WithOCSPURL(raw), WithJavaRevocation(CertificateValidationOCSP, raw), WithJavaRevocation(CertificateValidationCRL, raw)} {
			_, err := openWithBackendFactory(t.Context(), []Option{WithJavaProvider(filepath.Join(t.TempDir(), "provider.jar")), opt}, func(config) (backend, error) {
				t.Error("invalid endpoint reached backend factory")
				return nil, ErrInvalidInput
			})
			if !errors.Is(err, ErrInvalidInput) {
				t.Errorf("%q: %v", raw, err)
			}
		}
	}
}

func TestJavaEndpointNormalization(t *testing.T) {
	const raw = " \thttps://example.test/pa%2Fth?q=1+2&q=%2f\n"
	const want = "https://example.test/pa%2Fth?q=1+2&q=%2f"
	for _, revocation := range []Option{nil, WithJavaRevocation(CertificateValidationOCSP, ""), WithJavaRevocation(CertificateValidationOCSP, raw), WithJavaRevocation(CertificateValidationCRL, raw)} {
		cfg := defaultOpenConfig()
		WithJavaProvider(filepath.Join(t.TempDir(), "provider.jar"))(&cfg)
		WithOCSPURL(raw)(&cfg)
		WithTSAURL(raw)(&cfg)
		if revocation != nil {
			revocation(&cfg)
		}
		if err := cfg.validate(); err != nil {
			t.Fatal(err)
		}
		if cfg.tsaURL != want || cfg.ocspURL != want || cfg.java.source.Endpoint != want || cfg.java.source.Path != "" {
			t.Errorf("inconsistent endpoints: %q %q %+v", cfg.tsaURL, cfg.ocspURL, cfg.java.source)
		}
	}
	const path = " list.crl "
	source, err := javaSource(CertificateValidationCRL, path)
	if err != nil || source.Path != path || source.Endpoint != "" {
		t.Fatalf("local CRL source: %+v %v", source, err)
	}
}

func TestJavaTrustInputBeforeLaunch(t *testing.T) {
	dir := t.TempDir()
	for _, cert := range []TrustedCertificate{
		{},
		{Data: []byte("not DER")},
		{Data: []byte{48, 0}},
		{Data: []byte("bad"), Format: CertificatePEM},
		{Data: []byte("!"), Format: CertificateBase64},
		{Path: dir},
	} {
		_, err := Open(t.Context(), WithJavaProvider(filepath.Join(dir, "missing.jar")), WithJavaExecutable(filepath.Join(dir, "missing-java")), WithTrustedCertificate(cert))
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected trust input rejection before launcher lookup: %v", err)
		}
	}
}
