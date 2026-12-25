package kalkan

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/skarm/kalkan/ckalkan"
	"github.com/skarm/kalkan/internal/certsig"
	"github.com/skarm/kalkan/internal/fileinput"
)

// OCSPRevokedError reports an authenticated revoked status.
type OCSPRevokedError struct {
	// Endpoint is the OCSP responder URL that returned the verified status.
	Endpoint string
	// RevokedAt is the revocation time from the signed OCSP response.
	RevokedAt time.Time
}

// Error returns the revocation message with the revocation time.
func (e *OCSPRevokedError) Error() string {
	return "kalkan: OCSP certificate revoked at " + e.RevokedAt.Format(time.RFC3339)
}

// Unwrap returns a [ckalkan.KalkanError] with code
// [ckalkan.ErrorCertStatusRevoked].
func (e *OCSPRevokedError) Unwrap() error {
	return &ckalkan.KalkanError{Code: ckalkan.ErrorCertStatusRevoked}
}

// ocspTrustProvider supplies issuer candidates under the client's call gate.
type ocspTrustProvider interface {
	trustSnapshot() []trustedCertificate
}

func (c *Client) validateCertificateOCSP(ctx context.Context, req ValidateCertificateRequest, input []byte, endpoint string) (*CertificateValidation, error) {
	endpoint, err := nativeOCSPEndpoint(endpoint, c.config.endpointPolicy)
	if err != nil {
		return nil, err
	}

	certificate, err := parseOCSPCertificate(input)
	if err != nil {
		return nil, fmt.Errorf("%w: parse OCSP certificate: %w", ErrInvalidInput, err)
	}

	var issuer *x509.Certificate

	if !req.Issuer.isZero() {
		issuerInput, err := certificateValidationInput(req.Issuer, c.configuredMaxInputSize())
		if err != nil {
			return nil, fmt.Errorf("kalkan: OCSP issuer: %w", err)
		}

		// Custom OCSP follows the native client's expanded input policy.
		if req.Issuer.encoding != EncodingRaw && req.Issuer.encoding != EncodingAuto {
			if err := validateCertificatePEMInputSize(len(issuerInput), c.configuredMaxInputSize()); err != nil {
				return nil, fmt.Errorf("kalkan: OCSP issuer: %w", err)
			}
		}

		issuer, err = parseOCSPCertificate(issuerInput)
		if err != nil {
			return nil, fmt.Errorf("%w: parse OCSP issuer: %w", ErrInvalidInput, err)
		}

		if err := checkOCSPIssuer(certificate, issuer); err != nil {
			return nil, fmt.Errorf("%w: OCSP issuer: %w", ErrInvalidInput, err)
		}
	}

	var trusted []trustedCertificate

	// Validate the chain without invoking the vendor's OCSP transport.
	result, err := withBackendResult(c, ctx, "ValidateCertificate", func(session backend) (*CertificateValidation, error) {
		validator, ok := session.(ocspTrustProvider)
		if !ok {
			return nil, unsupportedOperation("Go OCSP")
		}

		if issuer == nil {
			trusted = validator.trustSnapshot()
		}

		return session.ValidateCertificate(ctx, validationInput{
			certificate: input, explicitDER: req.Certificate.encoding != EncodingRaw && req.Certificate.encoding != EncodingAuto, maxSize: c.configuredMaxInputSize(), mode: CertificateValidationNone,
			checkTime: req.CheckTime, check: req.CertificateTimeCheck,
		})
	})
	if err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if issuer == nil {
		issuer, err = findOCSPIssuer(ctx, certificate, trusted, c.configuredMaxInputSize())
		if err != nil {
			return nil, err
		}
	}

	id, err := kalkanOCSPCertID(certificate.SerialNumber, issuer)
	if err != nil {
		return nil, fmt.Errorf("kalkan: build OCSP certificate ID: %w", err)
	}

	request, err := kalkanOCSPRequest(id)
	if err != nil {
		return nil, fmt.Errorf("kalkan: encode OCSP request: %w", err)
	}

	answer, err := c.fetchOCSP(ctx, endpoint, request)
	if err != nil {
		return nil, err
	}

	revokedAt, revoked, err := kalkanOCSPStatus(answer, id, issuer, time.Now())
	if err != nil {
		return nil, fmt.Errorf("kalkan: verify OCSP response: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if revoked {
		return nil, &OCSPRevokedError{Endpoint: endpoint, RevokedAt: revokedAt}
	}

	validation := &CertificateValidation{Info: result.Info}
	if req.ReturnOCSPResponse {
		validation.OCSPResponse = answer
	}

	return validation, nil
}

func checkOCSPIssuer(certificate, issuer *x509.Certificate) error {
	if !bytes.Equal(certificate.RawIssuer, issuer.RawSubject) ||
		len(certificate.AuthorityKeyId) > 0 && len(issuer.SubjectKeyId) > 0 && !bytes.Equal(certificate.AuthorityKeyId, issuer.SubjectKeyId) {
		return errors.New("certificate is issued by another CA")
	}

	return certsig.CheckCertificateSignature(certificate, issuer)
}

func findOCSPIssuer(ctx context.Context, certificate *x509.Certificate, trusted []trustedCertificate, limit int64) (*x509.Certificate, error) {
	if limit <= 0 || limit > kalkanOCSPMaxResponseBytes {
		limit = kalkanOCSPMaxResponseBytes
	}

	for _, candidate := range trusted {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		data := candidate.data
		if candidate.path != "" {
			// Bound issuer files independently of the native trust store.
			var err error

			data, err = fileinput.File(ctx, nil, candidate.path, limit, true)
			if err != nil {
				continue
			}
		}

		issuer, err := parseOCSPCertificate(data)
		if err == nil && checkOCSPIssuer(certificate, issuer) == nil {
			return issuer, nil
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return nil, fmt.Errorf("%w: OCSP issuer not found in loaded certificates; supply Issuer", ErrInvalidInput)
}

func parseOCSPCertificate(data []byte) (*x509.Certificate, error) {
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN")) {
		der, err := parseCertificatePEM(data)
		if err != nil {
			return nil, err
		}

		return parseOCSPDERCertificate(der)
	}

	certificate, err := parseOCSPDERCertificate(data)
	if err == nil {
		return certificate, nil
	}

	der, decodeErr := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(data)))
	if decodeErr != nil {
		return nil, err
	}

	return parseOCSPDERCertificate(der)
}

func (c *Client) fetchOCSP(ctx context.Context, endpoint string, body []byte) ([]byte, error) {
	timeout := c.config.ocspTimeout
	if timeout == 0 {
		timeout = DefaultOCSPTimeout
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	transport := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout}).DialContext,
		TLSHandshakeTimeout: timeout, ResponseHeaderTimeout: timeout,
		MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	c.mu.Lock()
	proxy := c.config.proxy
	c.mu.Unlock()

	address, err := proxy.httpURL()
	if err != nil {
		return nil, err
	}

	if address != nil {
		transport.Proxy = http.ProxyURL(address)
	}

	client := &http.Client{
		Transport: transport,
		// Redirects can change POST into GET or escape the endpoint policy.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("kalkan: create OCSP request: %w", err)
	}

	request.Header.Set("Content-Type", "application/ocsp-request")
	request.Header.Set("Accept", "application/ocsp-response")

	response, err := client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("kalkan: request OCSP response: %w", err)
	}
	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("kalkan: OCSP HTTP status %d", response.StatusCode)
	}

	answer, err := io.ReadAll(io.LimitReader(response.Body, kalkanOCSPMaxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("kalkan: read OCSP response: %w", err)
	}

	if len(answer) > kalkanOCSPMaxResponseBytes {
		return nil, fmt.Errorf("kalkan: OCSP response exceeds %d bytes", kalkanOCSPMaxResponseBytes)
	}

	return answer, nil
}
