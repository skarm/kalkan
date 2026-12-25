package javakalkan

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"
)

func (c *Operation) X509LoadCertificateFromFile(path string, role TrustRole) error {
	data, err := c.readFile(path)
	if err != nil {
		return err
	}

	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN")) {
		data, err = decodePEMBlock(data, "CERTIFICATE")
		if err != nil {
			return err
		}
	}

	_, err = wireLoadTrustedCertificate{
		Certificate: data,
		Role:        role,
	}.call(c)

	return err
}

func (c *Operation) LoadTrustedDER(der []byte) error {
	if err := checkCertificateDER(der); err != nil {
		return err
	}

	_, err := wireLoadTrustedCertificate{
		Certificate: der,
		Role:        TrustRoleAuto,
	}.call(c)

	return err
}

func (c *Operation) ExportCertificate() ([]byte, error) {
	fields, err := wireExportCertificate{
		Alias: "",
	}.call(c)
	if err != nil {
		return nil, err
	}

	if err := c.checkCertificates(fields.Certificate); err != nil {
		return nil, err
	}

	return fields.Certificate, nil
}

type ValidationResult struct {
	Info         string
	OCSPResponse []byte
}

type ValidationRequest struct {
	Certificate []byte
	ExplicitDER bool
	Mode        RevocationMode
	Source      string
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
		if err := checkCertificateDER(req.Certificate); err != nil {
			return result, err
		}
	}

	mode := req.Mode

	source, local, err := c.revocationSource(mode, req.Source)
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
		Source:      source,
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

// CertificateFactory accepts PEM as well. Explicit encodings must decode
// to one DER sequence before the provider parses the certificate itself.
func checkCertificateDER(data []byte) error {
	var value asn1.RawValue

	rest, err := asn1.Unmarshal(data, &value)
	if err != nil || len(rest) != 0 || value.Class != asn1.ClassUniversal || value.Tag != asn1.TagSequence || !value.IsCompound {
		return fmt.Errorf("%w: expected one DER certificate", ErrInvalidInput)
	}

	return nil
}
