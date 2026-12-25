package javakalkan

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
)

// Decode provider results before they leave the session. A malformed success
// response is a protocol failure, not a recoverable input error.
func (c *Operation) checkCertificates(certs ...[]byte) error {
	if len(certs) == 0 {
		return c.fail(errors.New("empty certificate reply"))
	}

	for _, der := range certs {
		if _, err := x509.ParseCertificate(der); err != nil {
			return c.fail(errors.New("invalid certificate reply"))
		}
	}

	return nil
}

func validOCSPReply(data []byte, req ValidationRequest) bool {
	if !req.ReturnOCSP {
		return len(data) == 0
	}

	if req.Mode != RevocationModeOCSP {
		return false
	}

	var response struct {
		Status asn1.Enumerated
		Bytes  struct {
			Type     asn1.ObjectIdentifier
			Response []byte
		} `asn1:"explicit,tag:0"`
	}

	rest, err := asn1.Unmarshal(data, &response)

	return err == nil && len(rest) == 0 && response.Status == 0 &&
		response.Bytes.Type.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}) &&
		len(response.Bytes.Response) > 0
}
