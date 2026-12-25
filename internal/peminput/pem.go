// Package peminput decodes exactly one PEM block without skipping invalid data.
package peminput

import (
	"bytes"
	"encoding/pem"
	"errors"
	"fmt"
)

// Decode accepts any block type when requiredType is empty.
func Decode(data []byte, requiredType string) ([]byte, error) {
	data = bytes.TrimSpace(data)
	if !bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		if block, _ := pem.Decode(data); block != nil {
			return nil, errors.New("PEM contains leading data")
		}

		return nil, errors.New("contains invalid PEM")
	}

	// RFC 7468 sections 2 and 3 allow bare CR. Normalize before checking
	// block boundaries so a malformed first block cannot be skipped.
	if bytes.IndexByte(data, '\r') >= 0 {
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		data = bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
	}

	first := data
	if next := bytes.Index(data, []byte("\n-----BEGIN ")); next >= 0 {
		first = data[:next]
	}

	block, rest := pem.Decode(first)
	if block == nil {
		return nil, errors.New("contains invalid PEM")
	}

	if requiredType != "" && block.Type != requiredType {
		return nil, fmt.Errorf("PEM block type must be %s, got %q", requiredType, block.Type)
	}

	// Restore the complete remainder, including any later BEGIN delimiter
	// excluded from the decoder's view of the first block.
	rest = bytes.TrimSpace(data[len(first)-len(rest):])
	if len(rest) != 0 {
		if next, _ := pem.Decode(rest); next != nil {
			return nil, errors.New("PEM contains multiple PEM blocks")
		}

		return nil, errors.New("PEM contains trailing data")
	}

	return block.Bytes, nil
}
