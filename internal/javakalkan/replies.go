package javakalkan

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
)

// A broken envelope violates the wire contract. A provider certificate
// whose extensions Go cannot interpret is a recoverable document error.
func (c *Operation) decodeCertificates(encoded [][]byte, parse func([]byte) (*x509.Certificate, error)) ([]*x509.Certificate, error) {
	if len(encoded) == 0 || len(encoded) > wireMaxCertificates {
		return nil, c.fail(errors.New("invalid certificate count"))
	}

	result := make([]*x509.Certificate, len(encoded))
	for i, der := range encoded {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}

		cert, err := parse(der)
		if err != nil {
			if CheckCertificateDER(der) != nil {
				return nil, c.fail(errors.New("invalid certificate reply"))
			}

			return nil, fmt.Errorf("%w: cannot decode certificate %d: %w", ErrInvalidInput, i+1, err)
		}

		result[i] = cert
	}

	return result, nil
}

func (c *Operation) certificates(encoded ...[]byte) ([]*x509.Certificate, error) {
	return c.decodeCertificates(encoded, x509.ParseCertificate)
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
