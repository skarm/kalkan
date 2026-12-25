package javakalkan_test

import (
	"bytes"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"strings"
	"testing"

	"github.com/skarm/kalkan"
	"github.com/skarm/kalkan/internal/javakalkan"
)

func TestJavaCertificateDecodePreservesSession(t *testing.T) {
	requireJavaValidationProvider(t)
	ctx := t.Context()
	pki := newJavaValidationPKI(t, "http://unused.invalid")
	c := openJavaIntegrationClient(t, append(pki.trust(t), kalkan.WithOCSPURL("https://blocked.invalid/test"), kalkan.WithEndpointPolicy(kalkan.EndpointPolicy{AllowedHosts: []string{"allowed.invalid"}}))...)
	if err := c.LoadKeyStore(ctx, kalkan.KeyStore{Path: javaValidationKeyStore(t, pki.leaf), Password: "test-password"}); err != nil {
		t.Fatal(err)
	}
	// The provider accepts a DER certificate containing a five-byte IP SAN.
	// Go rejects the extension while interpreting the same certificate.
	tmpl := *pki.leaf.cert
	tmpl.ExtraExtensions = []pkix.Extension{{Id: []int{2, 5, 29, 17}, Value: []byte{48, 7, 135, 5, 1, 2, 3, 4, 5}}}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, pki.intermediate.cert, tmpl.PublicKey, pki.intermediate.key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(der); err == nil {
		t.Fatal("fixture accepted by Go")
	}
	payload := []byte("example")
	envelope := javaValidationCMS(t, pki.leaf, javaOIDData, payload, nil)
	envelope.Content.Certificates.Bytes = der
	certs, err := c.GetCertFromCMS(ctx, kalkan.DER(javaValidationASN1(t, envelope)))
	if certs != nil || !errors.Is(err, kalkan.ErrInvalidInput) || errors.Is(err, kalkan.ErrJavaWorkerFailed) {
		t.Errorf("certificates=%d error=%v", len(certs), err)
	}
	if key, e := c.X509ExportCertificateFromStore(ctx); e != nil || !key.Equal(pki.leaf.cert) {
		t.Fatalf("key lost: %v", e)
	}
	signed, err := c.SignCMS(ctx, kalkan.SignCMSRequest{Data: kalkan.Bytes(payload), IncludeCertificate: true})
	if err != nil {
		t.Fatal(err)
	}
	javaIntegrationVerify(t, c, kalkan.VerifyCMSRequest{Signature: kalkan.DER(signed.Data), SignerID: 1}, payload)
	if _, err := c.ValidateCertificate(ctx, kalkan.ValidateCertificateRequest{Mode: kalkan.CertificateValidationOCSP, Certificate: kalkan.DER(pki.leaf.cert.Raw)}); !errors.Is(err, kalkan.ErrInvalidInput) {
		t.Fatalf("endpoint policy lost: %v", err)
	}
}

func TestJavaXMLInputBoundaries(t *testing.T) {
	c := javaXMLIntegrationClient(t, true)
	ctx := t.Context()
	for _, doc := range []string{`<x Id="root">café</x>`, `<x Id="root" name="café">ok</x>`} {
		signed, err := c.SignXML(ctx, kalkan.SignXMLRequest{XML: kalkan.Bytes([]byte(doc)), CertificateTimeCheck: kalkan.SkipCertificateTimeCheck})
		if err != nil {
			t.Fatal(err)
		}
		xml := signed.XML
		t.Run(doc, func(t *testing.T) {
			latin := bytes.ReplaceAll(bytes.ReplaceAll(xml, []byte("UTF-8"), []byte("ISO-8859-1")), []byte("é"), []byte{233})
			javaXMLVerify(t, c, latin, "")
		})
		for _, attr := range []string{"Id", "ID", "id", "xml:id", `xmlns:wsu="` + xmlnsWSU + `" wsu:Id`} {
			dup := bytes.Replace(xml, []byte("<ds:Signature "), []byte(`<ds:Signature `+attr+`="root" `), 1)
			certs, err := c.GetCertFromXML(ctx, kalkan.Bytes(dup))
			if certs != nil || !errors.Is(err, kalkan.ErrInvalidInput) {
				t.Errorf("%s: %d certificates, %v", attr, len(certs), err)
			}
		}
		if certs, err := c.GetCertFromXML(ctx, kalkan.Bytes(xml)); err != nil || len(certs) != 1 {
			t.Fatalf("original: %v", err)
		}
	}
}

func TestJavaPolicyErrorSources(t *testing.T) {
	requireJavaValidationProvider(t)
	ctx := t.Context()
	const endpoint = "http://blocked.invalid/test?private=confidential"
	policy := kalkan.WithEndpointPolicy(kalkan.EndpointPolicy{AllowedHosts: []string{"allowed.invalid"}})
	pki := newJavaValidationPKI(t, "http://blocked.invalid")
	for name, opt := range map[string]kalkan.Option{
		"default":      kalkan.WithOCSPURL(" " + endpoint + " "),
		"explicit":     kalkan.WithJavaRevocation(kalkan.CertificateValidationOCSP, " "+endpoint+" "),
		"crl":          kalkan.WithJavaRevocation(kalkan.CertificateValidationCRL, " "+endpoint+" "),
		"distribution": kalkan.WithJavaRevocation(kalkan.CertificateValidationCRL, ""),
	} {
		t.Run(name, func(t *testing.T) {
			c := openJavaClientWithOptions(t, append(pki.trust(t), policy, kalkan.WithOCSPURL(endpoint), opt)...)
			check := func(err error) {
				t.Helper()
				if !errors.Is(err, kalkan.ErrInvalidInput) || errors.Is(err, kalkan.ErrJavaWorkerFailed) || strings.Contains(err.Error(), "confidential") {
					t.Errorf("policy rejection: %v", err)
				}
			}
			for _, src := range []string{"", endpoint} {
				_, err := c.ValidateCertificate(ctx, kalkan.ValidateCertificateRequest{Certificate: kalkan.DER(pki.leaf.cert.Raw), Mode: kalkan.CertificateValidationOCSP, RevocationSource: src})
				check(err)
			}
			_, err := c.VerifyCMS(ctx, kalkan.VerifyCMSRequest{Signature: kalkan.DER(pki.cms(t, []byte("ok"), "none"))})
			check(err)
			if _, err := c.Hash(ctx, kalkan.HashRequest{Algorithm: kalkan.SHA256, Data: kalkan.Bytes([]byte("ok"))}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestJavaAnchorPolicyIndependentOfSource(t *testing.T) {
	requireJavaValidationProvider(t)
	const url = "http://blocked.invalid/test"
	pki := newJavaValidationPKI(t, url)
	c := openJavaClientWithOptions(t, append(pki.trust(t), kalkan.WithEndpointPolicy(kalkan.EndpointPolicy{AllowedHosts: []string{"allowed.invalid"}}), kalkan.WithOCSPURL(url))...)
	req := kalkan.ValidateCertificateRequest{Mode: kalkan.CertificateValidationOCSP, Certificate: kalkan.DER(pki.root.cert.Raw)}
	for _, source := range []string{"", url} {
		req.RevocationSource = source
		if v, err := c.ValidateCertificate(t.Context(), req); err != nil || v == nil || len(v.OCSPResponse) != 0 {
			t.Errorf("anchor %q: %v %v", source, v, err)
		}
	}
	req.RevocationSource = "http://user:password@example.invalid:bad/path?private=confidential"
	if _, err := c.ValidateCertificate(t.Context(), req); !errors.Is(err, kalkan.ErrInvalidInput) || strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "confidential") {
		t.Error("expected redacted invalid endpoint error")
	}
}

func TestJavaInvalidHostCallbackReply(t *testing.T) {
	requireJavaValidationProvider(t)
	p := newJavaValidationPKI(t, "http://unused.invalid")
	javakalkan.CheckCallbackReplies(t, p.root.cert.Raw, p.intermediate.cert.Raw, p.leaf.cert.Raw)
}
