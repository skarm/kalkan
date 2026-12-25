package kalkan

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"
)

// A backend owns one serialized session. Contexts live for one call only.
type backend interface {
	Close() error
	Err() error
	NormalizeError(error) error
	Init(context.Context) error
	SetTSAURL(context.Context, string) error
	SetProxy(context.Context, Proxy) error
	LoadKeyStore(context.Context, KeyStore) error
	LoadTrustedCertificate(context.Context, trustedCertificate) error
	ValidateCertificate(context.Context, validationInput) (*CertificateValidation, error)
	ExportCertificate(context.Context) ([]byte, error)
	CertificateInfo(context.Context, certificateQuery) (*CertificateInfo, error)
	Hash(context.Context, HashRequest) ([]byte, error)
	SignHash(context.Context, SignHashRequest) ([]byte, error)
	cmsBackend
	xmlBackend
	zipBackend
}

type cmsBackend interface {
	SignCMS(context.Context, preparedCMS) ([]byte, error)
	VerifyCMS(context.Context, VerifyCMSRequest) (*Verification, error)
	CMSCertificates(context.Context, Source) ([]*x509.Certificate, error)
	CMSTimestamp(context.Context, Source) (time.Time, error)
}

type xmlBackend interface {
	SignXML(context.Context, SignXMLRequest) ([]byte, error)
	VerifyXML(context.Context, VerifyXMLRequest) (string, error)
	SignWSSE(context.Context, SignWSSERequest) ([]byte, error)
	XMLCertificates(context.Context, []byte) ([]*x509.Certificate, error)
	XMLAlgorithm(context.Context, []byte) (string, error)
}

type zipBackend interface {
	SignZIP(context.Context, zipSigningInput) error
	VerifyZIP(context.Context, VerifyZIPRequest) (string, error)
	ZIPCertificate(context.Context, ExtractZIPSignerCertificateRequest) ([]byte, error)
}

type trustedCertificate struct {
	data     []byte
	path     string
	certType CertificateType
	format   CertificateFormat
}

type backendFactory func(config) (backend, error)

func openBackend(cfg config) (backend, error) {
	if cfg.java.providerPath != "" {
		return newJavaBackend(cfg), nil
	}

	return openNativeBackend(cfg)
}

func (c *config) validateBackend() error {
	if c.java.providerPath != "" {
		if c.libraryPath != "" {
			return fmt.Errorf("%w: choose either WithLibraryPath or WithJavaProvider", ErrInvalidInput)
		}

		if c.customOCSP {
			return fmt.Errorf("%w: WithCustomOCSP requires the native backend; Java uses its own OCSP implementation", ErrInvalidInput)
		}

		return c.java.validate(c.maxOutputBufferSize)
	}

	if err := c.java.requireProvider(); err != nil {
		return err
	}

	return c.validateLibraryPath()
}

func (c *config) startupEndpointPolicy() *EndpointPolicy {
	if c.java.providerPath != "" {
		// Java validates each actual request, including certificate-derived URLs.
		return nil
	}

	return c.endpointPolicy
}
