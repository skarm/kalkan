package kalkan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/skarm/kalkan/ckalkan"
)

func TestNativeValidationRejectsExplicitUnixSecondZero(t *testing.T) {
	client := &Client{session: newNativeBackend(&fakeSDK{})}
	for _, at := range []time.Time{time.Unix(0, 0), time.Unix(0, 999999999)} {
		_, err := client.ValidateCertificate(t.Context(), ValidateCertificateRequest{
			Certificate: Bytes([]byte("cert")), Mode: CertificateValidationNone, CheckTime: at,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("CheckTime %v = %v, want ErrInvalidInput", at, err)
		}
	}
}

func TestValidateCertificateMapsOCSPRequest(t *testing.T) {
	checkTime := time.Unix(1_700_000_000, 0).UTC()
	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			if string(req.Certificate) != "cert-pem" {
				t.Fatalf("certificate = %q, want cert-pem", req.Certificate)
			}
			if req.ValidationType != ckalkan.UseOCSP {
				t.Fatalf("validation type = %#x, want UseOCSP", req.ValidationType)
			}
			if req.ValidationPath != "http://ocsp.example.test" {
				t.Fatalf("revocation source = %q", req.ValidationPath)
			}
			if req.CheckTimeUnix != checkTime.Unix() {
				t.Fatalf("check time = %d, want %d", req.CheckTimeUnix, checkTime.Unix())
			}
			wantFlags := ckalkan.GetOCSPResponse | ckalkan.NoCheckCertTime
			if req.Flags != wantFlags {
				t.Fatalf("flags = %#x, want %#x", req.Flags, wantFlags)
			}
			return ckalkan.ValidateCertificateResult{
				Info:         "certificate ok",
				OCSPResponse: []byte("ocsp-response"),
			}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	validation, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate:          Bytes([]byte("cert-pem")),
		Mode:                 CertificateValidationOCSP,
		RevocationSource:     "http://ocsp.example.test",
		CheckTime:            checkTime,
		ReturnOCSPResponse:   true,
		CertificateTimeCheck: SkipCertificateTimeCheck,
	})
	if err != nil {
		t.Fatalf("ValidateCertificate returned error: %v", err)
	}
	if validation.Info != "certificate ok" {
		t.Fatalf("validation info = %q", validation.Info)
	}
	if string(validation.OCSPResponse) != "ocsp-response" {
		t.Fatalf("OCSP response = %q", validation.OCSPResponse)
	}
}

func TestValidateCertificateDoesNotCopyOCSPResponse(t *testing.T) {
	nativeOCSP := []byte("ocsp-response")
	client := &Client{session: newNativeBackend(&fakeSDK{
		validateCertificateFunc: func(ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			return ckalkan.ValidateCertificateResult{
				Info:         "certificate ok",
				OCSPResponse: nativeOCSP,
			}, nil
		},
	})}

	validation, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate:        DER([]byte("cert")),
		Mode:               CertificateValidationOCSP,
		ReturnOCSPResponse: true,
	})
	if err != nil {
		t.Fatalf("ValidateCertificate returned error: %v", err)
	}
	if !sameByteSliceBacking(validation.OCSPResponse, nativeOCSP) {
		t.Fatal("ValidateCertificate cloned native OCSP response")
	}
}

func TestValidateCertificateTrimsOCSPRevocationSource(t *testing.T) {
	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			if req.ValidationPath != "http://ocsp.example.test/path" {
				t.Fatalf("revocation source = %q, want trimmed OCSP URL", req.ValidationPath)
			}
			return ckalkan.ValidateCertificateResult{Info: "ok"}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate:      Bytes([]byte("cert-pem")),
		Mode:             CertificateValidationOCSP,
		RevocationSource: " \thttp://ocsp.example.test/path\n",
	})
	if err != nil {
		t.Fatalf("ValidateCertificate returned error: %v", err)
	}
}

func TestValidateCertificateUsesConfiguredOCSPURL(t *testing.T) {
	const configuredOCSPURL = "http://ocsp.example.test/"

	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			if req.ValidationPath != configuredOCSPURL {
				t.Fatalf("revocation source = %q, want configured OCSP URL", req.ValidationPath)
			}
			return ckalkan.ValidateCertificateResult{Info: "ok"}, nil
		},
	}
	client := &Client{session: newNativeBackend(native), config: runtimeConfig{ocspURL: configuredOCSPURL}}

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate: Bytes([]byte("cert-pem")),
		Mode:        CertificateValidationOCSP,
	})
	if err != nil {
		t.Fatalf("ValidateCertificate returned error: %v", err)
	}
}

func TestValidateCertificateDoesNotReloadDefaults(t *testing.T) {
	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			if req.ValidationPath != "" {
				t.Fatalf("revocation source = %q, want existing runtime value without default reapply", req.ValidationPath)
			}

			return ckalkan.ValidateCertificateResult{Info: "ok"}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate: DER([]byte("cert")),
		Mode:        CertificateValidationOCSP,
	})
	if err != nil {
		t.Fatalf("ValidateCertificate returned error: %v", err)
	}
}

func TestValidateCertificateRejectsUnusedRevocationSource(t *testing.T) {
	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			t.Error("ValidateCertificate called native with RevocationSource and CertificateValidationNone")
			return ckalkan.ValidateCertificateResult{}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate:      Bytes([]byte("cert")),
		Mode:             CertificateValidationNone,
		RevocationSource: "/tmp/crl",
	})
	if err == nil || !strings.Contains(err.Error(), "RevocationSource") {
		t.Fatalf("ValidateCertificate error = %v, want RevocationSource rejection", err)
	}
}

func TestValidateCertificateRejectsInvalidOCSPURL(t *testing.T) {
	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			t.Error("ValidateCertificate called native with invalid OCSP RevocationSource")
			return ckalkan.ValidateCertificateResult{}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	tests := []struct {
		name             string
		revocationSource string
		want             string
	}{
		{name: "unsupported scheme", revocationSource: "ftp://ocsp.example.test", want: "http or https"},
		{name: "internal whitespace", revocationSource: "http://ocsp.example.test/bad path", want: "whitespace"},
		{name: "malformed URL", revocationSource: "http://[::1", want: "invalid"},
		{name: "incomplete query escape", revocationSource: "https://ocsp.example.test/?a=%", want: "invalid percent-encoding"},
		{name: "missing host", revocationSource: "http:///ocsp", want: "host is empty"},
		{name: "port without host", revocationSource: "http://:80/ocsp", want: "host is empty"},
		{name: "port overflow", revocationSource: "https://ocsp.example.test:65536/ocsp", want: "port"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
				Certificate:      Bytes([]byte("cert")),
				Mode:             CertificateValidationOCSP,
				RevocationSource: test.revocationSource,
			})
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateCertificate error = %v, want %q", err, test.want)
			}
		})
	}
}

func TestValidateCertificateRequiresOCSPModeForResponse(t *testing.T) {
	tests := []struct {
		name string
		req  ValidateCertificateRequest
	}{
		{
			name: "none",
			req: ValidateCertificateRequest{
				Certificate:        Bytes([]byte("cert")),
				Mode:               CertificateValidationNone,
				ReturnOCSPResponse: true,
			},
		},
		{
			name: "crl",
			req: ValidateCertificateRequest{
				Certificate:        Bytes([]byte("cert")),
				Mode:               CertificateValidationCRL,
				RevocationSource:   "/tmp/cert.crl",
				ReturnOCSPResponse: true,
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			native := &fakeSDK{
				validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
					t.Error("ValidateCertificate called native with ReturnOCSPResponse outside OCSP mode")
					return ckalkan.ValidateCertificateResult{}, nil
				},
			}
			client := &Client{session: newNativeBackend(native)}

			_, err := client.ValidateCertificate(context.Background(), test.req)
			if err == nil || !strings.Contains(err.Error(), "ReturnOCSPResponse requires OCSP certificate validation mode") {
				t.Fatalf("ValidateCertificate error = %v, want ReturnOCSPResponse mode rejection", err)
			}
		})
	}
}

func TestValidateCertificateCRLPath(t *testing.T) {
	t.Run("preserve CRL path whitespace", func(t *testing.T) {
		crlPath := writeTestFile(t, t.TempDir(), "cert.crl", []byte("crl"))
		crlPathWithWhitespace := " \t" + crlPath + "\n"
		native := &fakeSDK{
			validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
				if req.ValidationPath != crlPathWithWhitespace {
					t.Fatalf("revocation source = %q, want preserved path %q", req.ValidationPath, crlPathWithWhitespace)
				}
				return ckalkan.ValidateCertificateResult{Info: "ok"}, nil
			},
		}
		client := &Client{session: newNativeBackend(native)}

		_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
			Certificate:      Bytes([]byte("cert")),
			Mode:             CertificateValidationCRL,
			RevocationSource: crlPathWithWhitespace,
		})
		if err != nil {
			t.Fatalf("ValidateCertificate returned error: %v", err)
		}
	})

	t.Run("reject NUL", func(t *testing.T) {
		native := &fakeSDK{
			validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
				t.Error("ValidateCertificate called native with embedded NUL RevocationSource")
				return ckalkan.ValidateCertificateResult{}, nil
			},
		}
		client := &Client{session: newNativeBackend(native)}

		_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
			Certificate:      Bytes([]byte("cert")),
			Mode:             CertificateValidationCRL,
			RevocationSource: "/tmp/cert\x00.crl",
		})
		if err == nil || !strings.Contains(err.Error(), "NUL") {
			t.Fatalf("ValidateCertificate error = %v, want embedded NUL error", err)
		}
	})
}

func TestValidateCertificateDoesNotStatCRLPath(t *testing.T) {
	dir := t.TempDir()
	target := writeTestFile(t, dir, "target.crl", []byte("crl"))
	link := target + ".link"
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink is unavailable: %v", err)
	}

	tests := []struct {
		name string
		path string
	}{
		{name: "file", path: writeTestFile(t, t.TempDir(), "cert.crl", []byte("crl"))},
		{name: "directory", path: t.TempDir()},
		{name: "symlink", path: link},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			native := &fakeSDK{
				validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
					if req.ValidationPath != test.path {
						t.Fatalf("RevocationSource = %q, want %q", req.ValidationPath, test.path)
					}

					return ckalkan.ValidateCertificateResult{Info: "ok"}, nil
				},
			}
			client := &Client{session: newNativeBackend(native)}

			_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
				Certificate:      Bytes([]byte("cert")),
				Mode:             CertificateValidationCRL,
				RevocationSource: test.path,
			})
			if err != nil {
				t.Fatalf("ValidateCertificate returned error: %v", err)
			}
		})
	}
}

func TestValidateCertificateOnNilClient(t *testing.T) {
	var client *Client

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate: Bytes([]byte("cert")),
		Mode:        CertificateValidationOCSP,
	})
	if err == nil || !strings.Contains(err.Error(), "client is closed") {
		t.Fatalf("ValidateCertificate nil client error = %v, want closed client error", err)
	}
}

func TestValidateCertificateRequiresMode(t *testing.T) {
	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			t.Error("ValidateCertificate called native X509ValidateCertificate for unspecified validation mode")
			return ckalkan.ValidateCertificateResult{}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate: Bytes([]byte("cert-pem")),
	})
	if err == nil || !strings.Contains(err.Error(), "certificate validation mode is required") {
		t.Fatalf("ValidateCertificate error = %v, want required mode error", err)
	}
}

func TestValidateCertificateRejectsEmptyCertificate(t *testing.T) {
	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			t.Error("ValidateCertificate called native X509ValidateCertificate for empty certificate")
			return ckalkan.ValidateCertificateResult{}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate: Bytes(nil),
		Mode:        CertificateValidationNone,
	})
	if err == nil || !strings.Contains(err.Error(), "certificate is empty") {
		t.Fatalf("ValidateCertificate error = %v, want empty certificate error", err)
	}
}

func TestValidateCertificateRejectsInvalidPEM(t *testing.T) {
	validCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("cert-der")})

	tests := []struct {
		name string
		pem  []byte
		want string
	}{
		{
			name: "non-certificate block",
			pem:  pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("cert-der")}),
			want: "CERTIFICATE",
		},
		{
			name: "trailing non-whitespace",
			pem:  append(append([]byte{}, validCert...), []byte("trailing")...),
			want: "trailing data",
		},
		{
			name: "leading non-whitespace",
			pem:  append([]byte("leading\n"), validCert...),
			want: "leading data",
		},
		{
			name: "second PEM block",
			pem:  append(append([]byte{}, validCert...), validCert...),
			want: "multiple PEM blocks",
		},
		{
			name: "malformed first PEM block",
			pem:  append([]byte("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"), validCert...),
			want: "invalid PEM",
		},
		{
			name: "unterminated first PEM block",
			pem:  append([]byte("-----BEGIN CERTIFICATE-----\nY2VydA==\n"), validCert...),
			want: "invalid PEM",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			native := &fakeSDK{
				validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
					t.Error("ValidateCertificate called native with invalid PEM")
					return ckalkan.ValidateCertificateResult{}, nil
				},
			}
			client := &Client{session: newNativeBackend(native)}

			_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
				Certificate: PEM(test.pem),
				Mode:        CertificateValidationNone,
			})
			if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("ValidateCertificate error = %v, want ErrInvalidInput containing %q", err, test.want)
			}
		})
	}
}

func TestCertificateInputRejectsEmptyDER(t *testing.T) {
	tests := []struct {
		name   string
		source Source
	}{
		{
			name:   "PEM",
			source: PEM([]byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----")),
		},
		{
			name:   "base64",
			source: Base64([]byte(" \n\t")),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := certificateValidationInput(test.source, 0)
			if !errors.Is(err, ErrInvalidInput) || !strings.Contains(err.Error(), "decodes to empty DER") {
				t.Fatalf("certificateValidationInput error = %v, want empty decoded DER rejection", err)
			}
		})
	}
}

func TestValidateCertificateAcceptsNoRevocation(t *testing.T) {
	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			if req.ValidationType != ckalkan.UseNothing {
				t.Fatalf("validation type = %#x, want UseNothing", req.ValidationType)
			}
			return ckalkan.ValidateCertificateResult{Info: "ok"}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate: Bytes([]byte("cert-pem")),
		Mode:        CertificateValidationNone,
	})
	if err != nil {
		t.Fatalf("ValidateCertificate returned error: %v", err)
	}
}

func TestValidationErrorsWrapErrInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		run  func() error
	}{
		{
			name: "empty file source path",
			run: func() error {
				_, err := validateNativePathString("file source path", "")
				return err
			},
		},
		{
			name: "unknown encoding",
			run: func() error {
				return validateEncoding(Encoding(99))
			},
		},
		{
			name: "missing hash input",
			run: func() error {
				_, err := (*Client)(nil).Hash(context.Background(), HashRequest{})
				return err
			},
		},
		{
			name: "empty digest input",
			run: func() error {
				_, err := (*Client)(nil).SignHash(context.Background(), SignHashRequest{})
				return err
			},
		},
		{
			name: "unknown hash algorithm",
			run: func() error {
				_, err := HashAlgorithm(99).native()
				return err
			},
		},
		{
			name: "missing CMS input",
			run: func() error {
				_, err := (*Client)(nil).SignCMS(context.Background(), SignCMSRequest{})
				return err
			},
		},
		{
			name: "detached CMS data without detached mode",
			run: func() error {
				_, err := (*Client)(nil).VerifyCMS(context.Background(), VerifyCMSRequest{Data: Bytes([]byte("data"))})
				return err
			},
		},
		{
			name: "missing CMS signature",
			run: func() error {
				_, _, err := cmsSignatureInput(Source{}, EncodingAuto, 0)
				return err
			},
		},
		{
			name: "unsupported detached CMS data encoding",
			run: func() error {
				err := validateCMSData(DER([]byte("data")), 0)
				return err
			},
		},
		{
			name: "unknown CMS output format",
			run: func() error {
				return validateSigningOptions(CMSOutputFormat(99), DefaultCertificateTimeCheck)
			},
		},
		{
			name: "unknown certificate time check",
			run: func() error {
				return validateTimeCheck(CertificateTimeCheck(99))
			},
		},
		{
			name: "invalid WSSE body ID",
			run: func() error {
				return validateSOAPBodyID("")
			},
		},
		{
			name: "invalid WSSE payload",
			run: func() error {
				return validateSingleXMLElement(nil)
			},
		},
		{
			name: "missing XML source",
			run: func() error {
				_, err := xmlInput(Source{}, 0)
				return err
			},
		},
		{
			name: "unsupported XML source encoding",
			run: func() error {
				_, err := xmlInput(PEM([]byte("<root/>")), 0)
				return err
			},
		},
		{
			name: "unknown XML canonicalization",
			run: func() error {
				return validateXMLSettings(XMLCanonicalization(99), DefaultCertificateTimeCheck)
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.run(); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("error = %v, want ErrInvalidInput", err)
			}
		})
	}
}

func TestValidateCertificateNormalizesExplicitEncodingsToPEM(t *testing.T) {
	der := testCertificateDER(t, "certificate-validation")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for _, tc := range []struct {
		name   string
		source Source
	}{
		{"DER", DER(der)},
		{"PEM CR", PEM(bytes.ReplaceAll(encoded, []byte("\n"), []byte("\r")))},
		{"PEM", PEM(encoded)},
		{"base64", Base64([]byte(base64.StdEncoding.EncodeToString(der)))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &Client{config: runtimeConfig{maxInputSize: int64(len(encoded))}, session: newNativeBackend(&fakeSDK{validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
				calls++
				block, rest := pem.Decode(req.Certificate)
				if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || !bytes.Equal(block.Bytes, der) {
					t.Fatalf("native certificate = %q, want one PEM block containing original DER", req.Certificate)
				}
				return ckalkan.ValidateCertificateResult{Info: "certificate valid"}, nil
			}})}
			result, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{Certificate: tc.source, Mode: CertificateValidationNone})
			if err != nil || result == nil || result.Info != "certificate valid" || calls != 1 {
				t.Fatalf("ValidateCertificate = %#v, %v, calls=%d", result, err, calls)
			}
		})
	}
}

func TestPEMLineBoundaries(t *testing.T) {
	const block = "-----BEGIN CERTIFICATE-----\rAQID\r-----END CERTIFICATE-----\r"
	for _, input := range []string{block, strings.ReplaceAll(block, "\r", "\r\n"), strings.Replace(block, "\r", "\n", 1)} {
		data := []byte(input)
		if got, err := parseCertificatePEM(data); err != nil || !bytes.Equal(got, []byte{1, 2, 3}) || string(data) != input {
			t.Fatalf("decoded %x, err %v, input unchanged %v", got, err, string(data) == input)
		}
	}
	for _, input := range []string{block + block, "-----BEGIN CERTIFICATE-----\r!\r" + block} {
		if _, err := parseCertificatePEM([]byte(input)); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("expected invalid first block or multiple blocks, got %v", err)
		}
	}
}

func TestCertificateValidationRawAndAutoRemainUnchanged(t *testing.T) {
	value := []byte("native certificate representation")
	for _, encoding := range []Encoding{EncodingRaw, EncodingAuto} {
		result, err := certificateValidationInput(Bytes(value).WithEncoding(encoding), int64(len(value)))
		if err != nil || !sameByteSliceBacking(result, value) {
			t.Fatalf("encoding %v: result=%q, error=%v, want borrowed input", encoding, result, err)
		}
	}
}

func TestValidateCertificateChecksExpandedPEMLimit(t *testing.T) {
	der := testCertificateDER(t, "validation PEM size boundary")
	encoded := []byte(base64.StdEncoding.EncodeToString(der))
	expectedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	compactPEM := []byte("-----BEGIN CERTIFICATE-----\n" + string(encoded) + "\n-----END CERTIFICATE-----\n")
	for _, test := range []struct {
		name   string
		source Source
	}{
		{"DER", DER(der)},
		{"base64", Base64(encoded)},
		{"compact PEM", PEM(compactPEM)},
	} {
		t.Run(test.name, func(t *testing.T) {
			limit := int64(len(expectedPEM) - 1)
			if int64(len(test.source.data)) > limit {
				t.Fatal("test input must fit the limit before PEM conversion")
			}
			calls := 0
			client := &Client{
				config: runtimeConfig{maxInputSize: limit},
				session: newNativeBackend(&fakeSDK{validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
					calls++
					if !bytes.Equal(req.Certificate, expectedPEM) {
						t.Fatal("native input differs from standard PEM encoding")
					}
					return ckalkan.ValidateCertificateResult{}, nil
				}}),
			}
			req := ValidateCertificateRequest{Certificate: test.source, Mode: CertificateValidationNone}
			if _, err := client.ValidateCertificate(context.Background(), req); !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("expanded PEM above limit = %v, want ErrInvalidInput", err)
			}
			if calls != 0 {
				t.Fatal("oversized PEM reached the native library")
			}
			client.config.maxInputSize = int64(len(expectedPEM))
			if _, err := client.ValidateCertificate(context.Background(), req); err != nil {
				t.Fatalf("PEM exactly at limit: %v", err)
			}
			if calls != 1 {
				t.Fatalf("native calls = %d, want 1", calls)
			}
		})
	}
}
