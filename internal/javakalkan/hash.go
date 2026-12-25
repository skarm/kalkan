package javakalkan

import "errors"

const (
	SHA256       = "sha256"
	GOST95       = "Gost34311_95"
	GOST2015_256 = "GostR3411_2015_256"
	GOST2015_512 = "GostR3411_2015_512"
)

func (c *Operation) HashData(algorithm string, source Input) ([]byte, error) {
	// The native SDK hashes PEM armor literally; only base64 payloads are decoded.
	input, err := c.inputBytes(source, false)
	if err != nil {
		return nil, err
	}

	fields, err := wireHash{
		Algorithm: algorithm,
		Data:      input,
	}.call(c)
	if err != nil {
		return nil, err
	}

	size := 32
	if algorithm == GOST2015_512 {
		size = 64
	}

	if len(fields.Digest) != size {
		return nil, c.fail(errors.New("invalid worker digest length"))
	}

	return fields.Digest, nil
}
