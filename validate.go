package kalkan

import (
	"context"
	"fmt"
	"time"
)

// CertificateValidationMode selects the revocation check for certificate validation.
type CertificateValidationMode int

const (
	// CertificateValidationUnspecified is invalid for [Client.ValidateCertificate].
	CertificateValidationUnspecified CertificateValidationMode = iota
	// CertificateValidationNone disables external CRL/OCSP validation.
	CertificateValidationNone
	// CertificateValidationCRL validates against a CRL file or directory path.
	CertificateValidationCRL
	// CertificateValidationOCSP validates through an OCSP responder.
	CertificateValidationOCSP
)

func (m CertificateValidationMode) validate() error {
	switch m {
	case CertificateValidationUnspecified:
		return fmt.Errorf("%w: certificate validation mode is required", ErrInvalidInput)
	case CertificateValidationNone, CertificateValidationCRL, CertificateValidationOCSP:
		return nil
	default:
		return fmt.Errorf("%w: unknown certificate validation mode %d", ErrInvalidInput, m)
	}
}

// ValidateCertificateRequest describes certificate validation input.
type ValidateCertificateRequest struct {
	// Certificate is the certificate to validate.
	// The client rejects file sources.
	// It converts explicit DER, PEM, and base64 sources to PEM for the native
	// validator.
	// It passes raw and automatic sources unchanged.
	Certificate Source
	// Issuer optionally supplies the immediate issuer for Go OCSP verification.
	// Without Issuer, the client searches certificates from
	// LoadTrustedCertificate or WithTrustedCertificate.
	// Issuer does not add trust.
	// KalkanCrypt validates the certificate chain against its own store.
	//
	// Issuer requires [WithCustomOCSP] and OCSP mode.
	// The client rejects file sources.
	Issuer Source
	// Mode selects the revocation check. The zero value is invalid.
	Mode CertificateValidationMode
	// RevocationSource is a CRL path or OCSP URL. An empty OCSP source uses the
	// configured OCSP URL.
	RevocationSource string
	// CheckTime is the validation time. Zero lets KalkanCrypt use its own
	// default behavior. The native SDK reserves Unix second zero for its
	// default, so explicit times in that second return ErrInvalidInput.
	CheckTime time.Time
	// ReturnOCSPResponse requests the raw OCSP response from the selected
	// implementation.
	// WithCustomOCSP verifies the response before it returns it.
	// This field is valid only when Mode is CertificateValidationOCSP.
	ReturnOCSPResponse bool
	// CertificateTimeCheck controls KalkanCrypt certificate-time validation.
	CertificateTimeCheck CertificateTimeCheck
}

// CertificateValidation contains backend diagnostics and optional OCSP
// response from a successful [Client.ValidateCertificate] call.
type CertificateValidation struct {
	// Info is KalkanCrypt's backend validation information string.
	Info string
	// OCSPResponse contains the raw OCSP response when ReturnOCSPResponse is true.
	// WithCustomOCSP verifies this response in Go before it returns it.
	OCSPResponse []byte
}

// Preserve the distinction between an omitted time and the Unix epoch until
// the adapter chooses the SDK representation.
type validationInput struct {
	certificate []byte
	explicitDER bool
	maxSize     int64
	mode        CertificateValidationMode
	source      string
	policy      *EndpointPolicy
	checkTime   time.Time
	check       CertificateTimeCheck
	returnOCSP  bool
}

// ValidateCertificate validates a certificate chain through KalkanCrypt.
// Java uses its own OCSP implementation and rejects explicit OCSP check times.
// The native backend uses SDK OCSP unless [WithCustomOCSP] is enabled.
// WithCustomOCSP checks the supplied certificate's status in Go after native chain validation.
// The Go check verifies signatures and limits HTTP requests through the
// context and [WithOCSPTimeout].
//
// For Go OCSP, CheckTime applies to native chain validation only.
// OCSP responses must be fresh at the current time, even for historical checks.
// Neither the context nor WithOCSPTimeout can interrupt native calls.
func (c *Client) ValidateCertificate(ctx context.Context, req ValidateCertificateRequest) (*CertificateValidation, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cert, err := certificateValidationInput(req.Certificate, c.configuredMaxInputSize())
	if err != nil {
		return nil, err
	}

	err = req.Mode.validate()
	if err != nil {
		return nil, err
	}

	if req.ReturnOCSPResponse && req.Mode != CertificateValidationOCSP {
		return nil, fmt.Errorf("%w: ReturnOCSPResponse requires OCSP certificate validation mode", ErrInvalidInput)
	}

	customOCSP := c != nil && c.config.customOCSP
	if !req.Issuer.isZero() && (req.Mode != CertificateValidationOCSP || !customOCSP) {
		return nil, fmt.Errorf("%w: Issuer requires WithCustomOCSP and OCSP certificate validation mode", ErrInvalidInput)
	}

	revocationSource, err := c.revocationSource(req)
	if err != nil {
		return nil, err
	}

	if err := validateTimeCheck(req.CertificateTimeCheck); err != nil {
		return nil, err
	}

	if req.Mode == CertificateValidationOCSP && customOCSP {
		return c.validateCertificateOCSP(ctx, req, cert, revocationSource)
	}

	return withBackendResult(c, ctx, "ValidateCertificate", func(session backend) (*CertificateValidation, error) {
		return session.ValidateCertificate(ctx, validationInput{
			certificate: cert,
			explicitDER: req.Certificate.encoding != EncodingRaw && req.Certificate.encoding != EncodingAuto,
			maxSize:     c.configuredMaxInputSize(),
			mode:        req.Mode,
			source:      revocationSource,
			policy:      c.config.endpointPolicy,
			checkTime:   req.CheckTime,
			check:       req.CertificateTimeCheck,
			returnOCSP:  req.ReturnOCSPResponse,
		})
	})
}

func (c *Client) revocationSource(req ValidateCertificateRequest) (string, error) {
	path := req.RevocationSource
	if path != "" {
		if req.Mode == CertificateValidationNone {
			return "", fmt.Errorf("%w: RevocationSource cannot be set when certificate validation mode is none", ErrInvalidInput)
		}

		if req.Mode == CertificateValidationOCSP {
			return path, nil
		}

		return validateNativePathString("certificate revocation source", path)
	}

	switch req.Mode {
	case CertificateValidationUnspecified:
		return "", fmt.Errorf("%w: certificate validation mode is required", ErrInvalidInput)
	case CertificateValidationNone:
		return "", nil
	case CertificateValidationCRL:
		return "", fmt.Errorf("%w: CRL revocation source is empty", ErrInvalidInput)
	case CertificateValidationOCSP:
		if c == nil {
			return "", ErrClosed
		}

		return c.config.ocspURL, nil
	default:
		return "", fmt.Errorf("%w: unknown certificate validation mode %d", ErrInvalidInput, req.Mode)
	}
}

func certificateValidationInput(source Source, maxInputSize int64) ([]byte, error) {
	if source.isZero() {
		return nil, fmt.Errorf("%w: certificate is required", ErrInvalidInput)
	}

	if source.file {
		return nil, fmt.Errorf("%w: certificate file sources are not supported", ErrInvalidInput)
	}

	if err := validateEncoding(source.encoding); err != nil {
		return nil, err
	}

	if err := validateMemorySourceSize(source, "certificate", maxInputSize); err != nil {
		return nil, err
	}

	cert, err := source.bytesOrPath()
	if err != nil {
		return nil, err
	}

	if len(cert) == 0 {
		return nil, fmt.Errorf("%w: certificate is empty", ErrInvalidInput)
	}

	return decodeCertificate(cert, source.encoding)
}
