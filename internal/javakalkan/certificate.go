package javakalkan

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
)

func (c *Operation) ReadTrustFile(path string) ([]byte, error) {
	data, err := c.readFile(path)
	if err != nil {
		return nil, err
	}

	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN")) {
		data, err = decodePEMBlock(data, "CERTIFICATE")
		if err != nil {
			return nil, err
		}
	}

	return data, nil
}

func (c *Operation) LoadTrustedDER(der []byte, role TrustRole) error {
	_, err := wireLoadTrustedCertificate{Certificate: der, Role: role}.call(c)
	return err
}

func (c *Operation) ExportCertificate() (*x509.Certificate, error) {
	fields, err := (wireExportCertificate{}).call(c)
	if err != nil {
		return nil, err
	}

	certs, err := c.certificates(fields.Certificate)
	if err != nil {
		return nil, err
	}

	return certs[0], nil
}

type ValidationResult struct {
	Info         string
	OCSPResponse []byte
}

type ValidationRequest struct {
	Certificate []byte
	ExplicitDER bool
	Mode        RevocationMode
	Source      RevocationSource
	CheckTime   time.Time
	SkipTime    bool
	ReturnOCSP  bool
}

func (c *Operation) ValidateCertificate(req ValidationRequest) (ValidationResult, error) {
	var result ValidationResult
	if !req.CheckTime.IsZero() && req.Mode == RevocationModeOCSP {
		return result, unsupported("historical OCSP validation requires archived evidence")
	}

	if req.ExplicitDER {
		if err := CheckCertificateDER(req.Certificate); err != nil {
			return result, err
		}
	}

	mode := req.Mode

	local, err := c.localCRLs(req.Source.Path)
	if err != nil {
		return result, err
	}

	cert := req.Certificate
	if !req.ExplicitDER && bytes.HasPrefix(bytes.TrimSpace(cert), []byte("-----BEGIN")) {
		cert, err = decodePEMBlock(cert, "CERTIFICATE")
		if err != nil {
			return result, err
		}
	}

	// Empty means "use current time". The string "0" explicitly selects the epoch.
	var checkTime *int64

	if !req.CheckTime.IsZero() {
		millis := req.CheckTime.UnixMilli()
		if time.UnixMilli(millis).Unix() != req.CheckTime.Unix() {
			return result, fmt.Errorf("%w: validation time outside Java Date range", ErrInvalidInput)
		}

		checkTime = &millis
	}

	fields, err := wireValidateCertificate{
		Certificate: cert,
		Mode:        mode,
		Source:      req.Source.Endpoint,
		LocalCRLs:   local,
		SkipTime:    req.SkipTime,
		CheckTime:   checkTime,
		ReturnOCSP:  req.ReturnOCSP,
	}.call(c)
	if err != nil {
		return result, err
	}

	if !validOCSPReply(fields.OCSPResponse, req) {
		return result, c.fail(errors.New("invalid OCSP reply"))
	}

	result.Info, result.OCSPResponse = fields.Info, fields.OCSPResponse

	return result, nil
}

// CheckCertificateDER checks only the envelope. Interpretation of names,
// extensions and algorithms belongs to the certificate decoder.
func CheckCertificateDER(data []byte) error {
	var value asn1.RawValue

	rest, err := asn1.Unmarshal(data, &value)
	if err != nil || len(rest) != 0 || value.Class != asn1.ClassUniversal || value.Tag != asn1.TagSequence || !value.IsCompound {
		return fmt.Errorf("%w: expected one DER certificate", ErrInvalidInput)
	}

	body := value.Bytes
	for _, tag := range []byte{0x30, 0x30, 0x03} {
		if len(body) == 0 || body[0] != tag {
			return fmt.Errorf("%w: invalid certificate envelope", ErrInvalidInput)
		}

		body, err = asn1.Unmarshal(body, &value)
		if err != nil || len(value.Bytes) == 0 {
			return fmt.Errorf("%w: incomplete certificate field", ErrInvalidInput)
		}
	}

	if len(body) != 0 {
		return fmt.Errorf("%w: trailing certificate field", ErrInvalidInput)
	}

	return nil
}
