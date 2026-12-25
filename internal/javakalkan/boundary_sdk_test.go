package javakalkan_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/skarm/kalkan"
)

func TestJavaIncompleteXMLFailsDuringOpen(t *testing.T) {
	requireJavaValidationProvider(t)
	libs := filepath.SplitList(os.Getenv("KALKANCRYPT_JAVA_XML_LIBRARIES"))
	if len(libs) == 0 {
		t.Skip("requires XML integration libraries")
	}
	// Supply the adapter alone. Missing Santuario must be reported before a session is returned.
	client, err := kalkan.Open(t.Context(), kalkan.WithJavaProvider(os.Getenv("KALKANCRYPT_JAVA_PROVIDER")),
		kalkan.WithJavaExecutable(os.Getenv("KALKANCRYPT_JAVA_EXECUTABLE")), kalkan.WithJavaXMLLibraries(libs[0]))
	if client != nil {
		_ = client.Close()
		t.Fatal("Open accepted incomplete XML dependencies")
	}
	if !errors.Is(err, kalkan.ErrInvalidInput) || !strings.Contains(err.Error(), "XML") {
		t.Fatalf("expected XML initialization error, got %v", err)
	}
}

func TestJavaStrictTextAndNetworkLimits(t *testing.T) {
	requireJavaValidationProvider(t)
	pki := newJavaValidationPKI(t, "http://unused.invalid")
	store := javaValidationKeyStore(t, pki.leaf)
	oversized := "http://127.0.0.1:1/" + strings.Repeat("a", 8192)
	invalid, err := kalkan.Open(t.Context(), kalkan.WithJavaProvider(os.Getenv("KALKANCRYPT_JAVA_PROVIDER")), kalkan.WithTSAURL(oversized))
	if invalid != nil {
		invalid.Close()
		t.Fatal("oversized TSA URL accepted")
	}
	if !errors.Is(err, kalkan.ErrInvalidInput) {
		t.Fatalf("oversized startup URL: %v", err)
	}
	client := openJavaIntegrationClient(t, pki.trust(t)...)
	dir := t.TempDir()
	valid := filepath.Join(dir, "key\ufffd.p12")
	if err := os.Rename(store, valid); err != nil {
		t.Fatal(err)
	}
	for _, req := range []kalkan.KeyStore{
		{Path: filepath.Join(dir, "key\xff.p12"), Password: "test-password"},
		{Path: valid, Password: "test-password", Alias: "bad\xff"},
		{Path: valid, Password: "bad\xff"},
	} {
		if err := client.LoadKeyStore(t.Context(), req); !errors.Is(err, kalkan.ErrInvalidInput) {
			t.Fatalf("invalid text accepted or sent to provider: %v", err)
		}
	}
	if err := client.LoadKeyStore(t.Context(), kalkan.KeyStore{Path: valid, Password: "test-password"}); err != nil {
		t.Fatal(err)
	}
	_, err = client.ValidateCertificate(t.Context(), kalkan.ValidateCertificateRequest{Mode: kalkan.CertificateValidationOCSP, Certificate: kalkan.DER(pki.leaf.cert.Raw), RevocationSource: oversized})
	if !errors.Is(err, kalkan.ErrInvalidInput) || errors.Is(err, kalkan.ErrJavaWorkerFailed) {
		t.Fatalf("oversized per-request URL: %v", err)
	}
	if _, err := client.Hash(t.Context(), kalkan.HashRequest{Data: kalkan.Bytes([]byte{0xff})}); err != nil {
		t.Fatalf("binary hash after rejected callback: %v", err)
	}
}

func TestJavaCertificateLimitUsesDER(t *testing.T) {
	requireJavaValidationProvider(t)
	pki := newJavaValidationPKI(t, "http://unused.invalid")
	cert := pki.leaf.cert
	limit := max(len(cert.Raw), len(pki.root.cert.Raw), len(pki.intermediate.cert.Raw))
	client := openJavaIntegrationClient(t, append(pki.trust(t), kalkan.WithMaxInputSize(int64(limit)))...)
	info, err := client.X509CertificateGetInfoFields(t.Context(), cert, kalkan.CertificateInfoSerialNumber)
	if err != nil || info.SerialNumber == "" {
		t.Fatalf("DER metadata: %v %v", info, err)
	}
	for _, source := range []kalkan.Source{kalkan.Bytes(cert.Raw), kalkan.DER(cert.Raw)} {
		_, err := client.ValidateCertificate(t.Context(), kalkan.ValidateCertificateRequest{Mode: kalkan.CertificateValidationNone, Certificate: source, CheckTime: pki.now})
		if err != nil {
			t.Fatalf("encoding %v: %v", source.Describe().Encoding, err)
		}
	}
}

func TestJavaZIPAmbiguousPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("pipe is not a Windows file name character")
	}
	client := openJavaIntegrationClient(t)
	dir := t.TempDir()
	input := filepath.Join(dir, "data")
	for _, name := range []string{input, input + "|"} {
		if err := os.WriteFile(name, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(dir, "out.zip")
	_, err := client.SignZIP(t.Context(), kalkan.SignZIPRequest{InputPath: input + "|", OutputPath: output})
	if !errors.Is(err, kalkan.ErrInvalidInput) || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous path: %v", err)
	}
	if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected output: %v", err)
	}
}

func TestJavaKeyStoreUsesCallDirectory(t *testing.T) {
	requireJavaValidationProvider(t)
	p := newJavaValidationPKI(t, "http://unused.invalid")
	a, b := t.TempDir(), t.TempDir()
	for dir, identity := range map[string]javaValidationIdentity{a: p.leaf, b: p.responder} {
		if err := os.Rename(javaValidationKeyStore(t, identity), filepath.Join(dir, "key.p12")); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(a)
	client := openJavaIntegrationClient(t)
	t.Chdir(b)
	if err := client.LoadKeyStore(t.Context(), kalkan.KeyStore{Path: "key.p12", Password: "test-password"}); err != nil {
		t.Fatal(err)
	}
	cert, err := client.X509ExportCertificateFromStore(t.Context())
	if err != nil || !bytes.Equal(cert.Raw, p.responder.cert.Raw) {
		t.Fatalf("expected key from call directory, err=%v", err)
	}
}

func TestJavaExplicitCertificateEncoding(t *testing.T) {
	requireJavaValidationProvider(t)
	p := newJavaValidationPKI(t, "http://unused.invalid")
	client := openJavaIntegrationClient(t, p.trust(t)...)
	armor := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.cert.Raw})
	for _, data := range [][]byte{armor, append(bytes.Clone(p.leaf.cert.Raw), 0)} {
		for _, source := range []kalkan.Source{kalkan.DER(data), kalkan.Base64([]byte(base64.StdEncoding.EncodeToString(data))), kalkan.PEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: data}))} {
			_, err := client.ValidateCertificate(t.Context(), kalkan.ValidateCertificateRequest{Mode: kalkan.CertificateValidationNone, Certificate: source})
			if !errors.Is(err, kalkan.ErrInvalidInput) {
				t.Errorf("validation with %v: %v", source.Describe().Encoding, err)
			}
		}
		if err := client.LoadTrustedCertificate(t.Context(), kalkan.TrustedCertificate{Data: data, Format: kalkan.CertificateDER}); !errors.Is(err, kalkan.ErrInvalidInput) {
			t.Errorf("trusted DER: %v", err)
		}
	}
	if _, err := client.ValidateCertificate(t.Context(), kalkan.ValidateCertificateRequest{Mode: kalkan.CertificateValidationNone, Certificate: kalkan.Bytes(armor)}); err != nil {
		t.Fatal(err)
	}
}

func TestJavaCMSAppendLimit(t *testing.T) {
	requireJavaValidationProvider(t)
	p := newJavaValidationPKI(t, "http://unused.invalid")
	client := openJavaIntegrationClient(t, p.trust(t)...)
	if err := client.LoadKeyStore(t.Context(), kalkan.KeyStore{Path: javaValidationKeyStore(t, p.leaf), Password: "test-password"}); err != nil {
		t.Fatal(err)
	}
	req := kalkan.SignCMSRequest{Data: kalkan.Bytes([]byte("payload")), IncludeCertificate: true}
	for i := 1; i <= 64; i++ {
		v, err := client.SignCMS(t.Context(), req)
		if err != nil {
			t.Fatalf("signer %d: %v", i, err)
		}
		req.ExistingSignature = kalkan.DER(v.Data)
	}
	list, err := client.GetCertFromCMS(t.Context(), req.ExistingSignature)
	if err != nil || len(list) != 64 {
		t.Fatalf("extracted %d, err=%v", len(list), err)
	}
	if _, err := client.SignCMS(t.Context(), req); !errors.Is(err, kalkan.ErrInvalidInput) {
		t.Fatalf("65th signer: %v", err)
	}
}

func TestJavaZIPInputLimitClassification(t *testing.T) {
	client := openJavaIntegrationClient(t, kalkan.WithMaxInputSize(1000))
	z := javaZIPFile(t, map[string][]byte{"data.txt": bytes.Repeat([]byte{1}, 1500)})
	if _, err := client.VerifyZIP(t.Context(), kalkan.VerifyZIPRequest{Path: z}); !errors.Is(err, kalkan.ErrInvalidInput) {
		t.Fatalf("archive limit: %v", err)
	}
}

func TestJavaCertificateBase64Whitespace(t *testing.T) {
	requireJavaValidationProvider(t)
	p := newJavaValidationPKI(t, "http://unused.invalid")
	c := openJavaIntegrationClient(t)
	data := []byte(" \t" + base64.StdEncoding.EncodeToString(p.root.cert.Raw) + "\r\n ")
	if err := c.LoadTrustedCertificate(t.Context(), kalkan.TrustedCertificate{Format: kalkan.CertificateBase64, Data: data}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ValidateCertificate(t.Context(), kalkan.ValidateCertificateRequest{Mode: kalkan.CertificateValidationNone, Certificate: kalkan.Base64(data)}); err != nil {
		t.Fatal(err)
	}
}

func TestJavaZIPNamePolicyAndSignerObservation(t *testing.T) {
	requireJavaValidationProvider(t)
	p := newJavaValidationPKI(t, "http://unused.invalid")
	var events []string
	observer := kalkan.WithObserver(func(_ context.Context, o kalkan.OperationObservation) {
		if o.Operation == "ExtractZIPSignerCertificate" {
			events = append(events, o.ErrorClass)
		}
	})
	client := openJavaIntegrationClient(t, append(p.trust(t), observer)...)
	if err := client.LoadKeyStore(t.Context(), kalkan.KeyStore{Path: javaValidationKeyStore(t, p.leaf), Password: "test-password"}); err != nil {
		t.Fatal(err)
	}
	for _, names := range [][2]string{{"Σ.txt", "ς.txt"}, {"META-İNF", "file"}, {"META-İNF/NCAManifest.xml", "file"}, {"café", "cafe\u0301"}, {"Straße", "STRASSE/file"}} {
		input := javaZIPFile(t, map[string][]byte{names[0]: []byte("a"), names[1]: []byte("b")})
		output := filepath.Join(t.TempDir(), "signed.zip")
		if _, err := client.SignZIP(t.Context(), kalkan.SignZIPRequest{InputPath: input, OutputPath: output}); !errors.Is(err, kalkan.ErrInvalidInput) {
			t.Errorf("%q sign: %v", names, err)
		}
		if _, err := os.Stat(output); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%q output present: %v", names, err)
		}
	}
	input := javaZIPFile(t, map[string][]byte{"cafe\u0301": []byte("a")})
	output := filepath.Join(t.TempDir(), "signed.zip")
	if _, err := client.SignZIP(t.Context(), kalkan.SignZIPRequest{InputPath: input, OutputPath: output}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ExtractZIPSignerCertificate(t.Context(), kalkan.ExtractZIPSignerCertificateRequest{Path: output, SignerID: 2}); !errors.Is(err, kalkan.ErrInvalidInput) || len(events) != 1 || events[0] != "invalid_input" {
		t.Fatalf("missing signer: %v, events %v", err, events)
	}
	if _, err := client.VerifyZIP(t.Context(), kalkan.VerifyZIPRequest{Path: output}); err != nil {
		t.Fatal(err)
	}
}

func TestJavaUnknownAliasLeavesLoadedKeyIntact(t *testing.T) {
	requireJavaValidationProvider(t)
	p := newJavaValidationPKI(t, "http://unused.invalid")
	c := openJavaIntegrationClient(t, p.trust(t)...)
	ctx := t.Context()
	store := kalkan.KeyStore{Path: javaValidationKeyStore(t, p.leaf), Password: "test-password", Alias: "test"}
	if err := c.LoadKeyStore(ctx, store); err != nil {
		t.Fatal(err)
	}
	store.Path = javaValidationKeyStore(t, p.responder)
	store.Alias = "absent-alias"
	if err := c.LoadKeyStore(ctx, store); !errors.Is(err, kalkan.ErrInvalidInput) {
		t.Fatalf("missing alias: %v", err)
	}
	if _, err := c.SignCMS(ctx, kalkan.SignCMSRequest{Data: kalkan.Bytes([]byte("payload")), Alias: store.Alias}); !errors.Is(err, kalkan.ErrInvalidInput) {
		t.Fatalf("sign with missing alias: %v", err)
	}
	cert, err := c.X509ExportCertificateFromStore(ctx)
	if err != nil || !bytes.Equal(cert.Raw, p.leaf.cert.Raw) {
		t.Fatalf("default key changed after failed load: %v", err)
	}
}

func TestJavaMalformedCertificateIsInvalidInput(t *testing.T) {
	c := openJavaIntegrationClient(t)
	for _, raw := range [][]byte{{1}, {0x30, 0}, {0x30, 2, 5, 0}} {
		_, err := c.ValidateCertificate(t.Context(), kalkan.ValidateCertificateRequest{Certificate: kalkan.DER(raw), Mode: kalkan.CertificateValidationNone})
		if !errors.Is(err, kalkan.ErrInvalidInput) {
			t.Errorf("certificate %x: %v", raw, err)
		}
	}
}
