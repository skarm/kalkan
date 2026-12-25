package kalkan

import (
	"context"
	"fmt"
)

// HashAlgorithm selects the digest algorithm used by Hash.
type HashAlgorithm int

const (
	// SHA256 selects the SHA-256 digest algorithm.
	SHA256 HashAlgorithm = iota
	// GOST95 selects the GOST R 34.11-95 digest algorithm.
	GOST95
	// GOST2015_256 selects the GOST R 34.11-2015 256-bit digest algorithm.
	GOST2015_256
	// GOST2015_512 selects the GOST R 34.11-2015 512-bit digest algorithm.
	GOST2015_512
)

// HashRequest describes data to hash.
type HashRequest struct {
	// Algorithm selects the digest algorithm. The zero value is SHA256.
	Algorithm HashAlgorithm
	// Data is the input data. File sources are passed to KalkanCrypt as file
	// paths when the native library supports KC_IN_FILE for HashData.
	Data Source
}

// Digest contains a raw cryptographic hash and the algorithm that produced
// it. It is returned by [Client.Hash].
type Digest struct {
	// Algorithm is the algorithm used to calculate Data.
	Algorithm HashAlgorithm
	// Data contains the raw digest bytes.
	Data []byte
}

// SignHashRequest describes a request to sign a precomputed digest.
type SignHashRequest struct {
	// Alias selects a loaded key alias. Empty alias lets KalkanCrypt use its
	// default loaded key when the native library supports that behavior.
	Alias string
	// Digest contains the precomputed raw digest bytes to sign, not the original
	// payload.
	Digest []byte
	// DigestAlgorithm identifies the algorithm that produced Digest.
	// The zero value is SHA256.
	// The wrapper validates the algorithm and digest length.
	// This field does not select the native signature algorithm.
	// Digest must match the loaded key's required algorithm.
	// Digest length alone cannot identify that algorithm.
	DigestAlgorithm HashAlgorithm
	// Timestamp requests a TSA timestamp token.
	Timestamp bool
	// IncludeCertificate asks KalkanCrypt to embed the signing certificate in
	// the CMS container.
	IncludeCertificate bool
	// OutputFormat selects the CMS output representation. The zero value
	// returns raw DER CMS bytes.
	OutputFormat CMSOutputFormat
	// CertificateTimeCheck controls native certificate-time validation for the
	// digest signature.
	CertificateTimeCheck CertificateTimeCheck
}

// Hash returns the raw digest of req.Data with req.Algorithm.
// An absent source is invalid.
// Bytes(nil) supplies an explicit empty input.
func (c *Client) Hash(ctx context.Context, req HashRequest) (*Digest, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if !req.Data.isSet() {
		return nil, fmt.Errorf("%w: hash data is required", ErrInvalidInput)
	}

	_, _, err := digestInfo(req.Algorithm)
	if err != nil {
		return nil, err
	}

	if err := validateEncoding(req.Data.encoding); err != nil {
		return nil, err
	}

	if err := validateMemorySourceSize(req.Data, "hash data", c.configuredMaxInputSize()); err != nil {
		return nil, err
	}

	_, err = req.Data.bytesOrPath()
	if err != nil {
		return nil, err
	}

	digest, err := withBackendResult(c, ctx, "Hash", func(ops backend) ([]byte, error) {
		return ops.Hash(ctx, req)
	})
	if err != nil {
		return nil, err
	}

	return &Digest{Algorithm: req.Algorithm, Data: digest}, nil
}

// SignHash signs req.Digest and returns a [CMS] container.
// The default output format is raw DER CMS.
// The digest algorithm must match the loaded key's required algorithm.
// req.DigestAlgorithm controls wrapper validation only.
// Verify the returned CMS against the original payload to validate the complete
// signature.
func (c *Client) SignHash(ctx context.Context, req SignHashRequest) (*CMS, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if err := rejectEmbeddedNUL("alias", req.Alias); err != nil {
		return nil, err
	}

	if len(req.Digest) == 0 {
		return nil, fmt.Errorf("%w: digest is empty", ErrInvalidInput)
	}

	if err := validateBytesSize(req.Digest, "digest", c.configuredMaxInputSize()); err != nil {
		return nil, err
	}

	if err := validateDigestLength(req.DigestAlgorithm, req.Digest); err != nil {
		return nil, err
	}

	if err := validateSigningOptions(req.OutputFormat, req.CertificateTimeCheck); err != nil {
		return nil, err
	}

	out, err := withBackendResult(c, ctx, "SignHash", func(ops backend) ([]byte, error) {
		return ops.SignHash(ctx, req)
	})
	if err != nil {
		return nil, err
	}

	return &CMS{Data: out}, nil
}

func validateDigestLength(algorithm HashAlgorithm, digest []byte) error {
	name, want, err := digestInfo(algorithm)
	if err != nil {
		return err
	}

	if len(digest) != want {
		return fmt.Errorf("%w: digest length for %s must be %d bytes, got %d", ErrInvalidInput, name, want, len(digest))
	}

	return nil
}

func digestInfo(algorithm HashAlgorithm) (string, int, error) {
	switch algorithm {
	case SHA256:
		return "sha256", 32, nil
	case GOST95:
		return "Gost34311_95", 32, nil
	case GOST2015_256:
		return "GostR3411_2015_256", 32, nil
	case GOST2015_512:
		return "GostR3411_2015_512", 64, nil
	default:
		return "", 0, fmt.Errorf("%w: unknown hash algorithm %d", ErrInvalidInput, algorithm)
	}
}
