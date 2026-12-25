package javakalkan

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"

	"github.com/skarm/kalkan/internal/fileinput"
	"github.com/skarm/kalkan/internal/peminput"
)

// HTTP responses, local CRL bundles and ZIP archives share this hard cap.
const maxEvidenceSize int64 = 64 << 20

var errEvidenceSize = fmt.Errorf("%w: input exceeds size limit", ErrInvalidInput)

func (c *Operation) evidenceLimit() int64 {
	if c.cfg.MaxInputSize > 0 {
		return min(c.cfg.MaxInputSize, maxEvidenceSize)
	}

	return maxEvidenceSize
}

type Encoding uint8

const (
	Raw Encoding = iota
	DER
	Base64
	PEM
)

type Input struct {
	Data     []byte
	Path     string
	Encoding Encoding
}

func (c *Operation) inputBytes(source Input, decodePEM bool) ([]byte, error) {
	var err error

	data := source.Data
	if source.Path != "" {
		data, err = c.readFile(source.Path)
		if err != nil {
			return nil, err
		}
	}

	if source.Encoding == Base64 {
		data, err = base64.StdEncoding.DecodeString(string(data))
		if err != nil {
			return nil, fmt.Errorf("%w: input base64: %w", ErrInvalidInput, err)
		}
	} else if source.Encoding == PEM && decodePEM {
		data, err = decodeSinglePEM(data)
		if err != nil {
			return nil, err
		}
	}

	return data, nil
}

func decodeSinglePEM(data []byte) ([]byte, error) { return decodePEMBlock(data, "") }
func decodePEMBlock(data []byte, kind string) ([]byte, error) {
	result, err := peminput.Decode(data, kind)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}

	return result, nil
}

func (c *Operation) readFile(path string) ([]byte, error) {
	return c.readRegularFile(nil, path, fileinput.FieldLimit(c.cfg.MaxInputSize))
}

func (c *Operation) readEvidenceFile(path string) ([]byte, error) {
	return c.readRegularFile(nil, path, c.evidenceLimit())
}

func (c *Operation) readRegularFile(root *os.Root, path string, limit int64) ([]byte, error) {
	data, err := fileinput.File(c.ctx, root, path, limit, true)
	if errors.Is(err, fileinput.ErrInvalid) {
		return nil, errors.Join(ErrInvalidInput, err)
	}

	return data, err
}
