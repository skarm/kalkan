package kalkan

import (
	"bytes"
	"encoding/base64"
	"fmt"

	"github.com/skarm/kalkan/internal/peminput"
)

func parseCertificatePEM(data []byte) ([]byte, error) {
	der, err := peminput.Decode(data, "CERTIFICATE")
	if err != nil {
		return nil, fmt.Errorf("%w: certificate %w", ErrInvalidInput, err)
	}

	if len(der) == 0 {
		return nil, fmt.Errorf("%w: certificate PEM input decodes to empty DER", ErrInvalidInput)
	}

	return der, nil
}

// Decode explicit certificate encodings identically for validation and Java
// trust loading. Raw inputs remain available for backend format detection.
func decodeCertificate(cert []byte, encoding Encoding) ([]byte, error) {
	switch encoding {
	case EncodingPEM:
		return parseCertificatePEM(cert)
	case EncodingBase64:
		der, err := base64.StdEncoding.AppendDecode(nil, bytes.TrimSpace(cert))
		if err != nil {
			return nil, fmt.Errorf("%w: certificate base64 input is invalid: %w", ErrInvalidInput, err)
		}

		if len(der) == 0 {
			return nil, fmt.Errorf("%w: certificate base64 input decodes to empty DER", ErrInvalidInput)
		}

		cert = der
	case EncodingDER:
		// Already decoded.
	case EncodingAuto, EncodingRaw:
		return cert, nil
	default:
		return nil, fmt.Errorf("%w: unknown certificate encoding %d", ErrInvalidInput, encoding)
	}

	return cert, nil
}
