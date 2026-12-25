package javakalkan

import (
	"bytes"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/skarm/kalkan/internal/peminput"
)

func (c *Operation) revocationSource(mode RevocationMode, source string) (string, []byte, error) {
	if source == "" || mode == RevocationModeNone {
		return source, nil, nil
	}

	if mode == RevocationModeOCSP || strings.Contains(source, "://") {
		// Only syntax is checked when configuring the backend. The destination
		// policy is enforced by fetch, when an operation actually uses the URL.
		endpoint, err := parseHTTPURL(source)
		return endpoint, nil, err
	}

	info, err := os.Stat(source)
	if err != nil {
		return "", nil, fmt.Errorf("CRL source: %w", err)
	}

	var root *os.Root

	paths := []string{source}
	if info.IsDir() {
		root, err = os.OpenRoot(source)
		if err != nil {
			return "", nil, err
		}
		defer root.Close()

		entries, err := fs.ReadDir(root.FS(), ".")
		if err != nil {
			return "", nil, err
		}

		paths = nil

		for _, entry := range entries {
			if !entry.IsDir() {
				ext := strings.ToLower(filepath.Ext(entry.Name()))
				if ext == ".crl" || ext == ".pem" || ext == ".der" {
					paths = append(paths, entry.Name())
				}
			}
		}
	}

	if len(paths) == 0 || len(paths) > 256 {
		return "", nil, fmt.Errorf("%w: CRL source requires 1..256 CRL files", ErrInvalidInput)
	}

	limit := c.evidenceLimit()

	var bundle []byte

	for _, path := range paths {
		data, err := c.readRegularFile(root, path, limit)
		if err != nil {
			return "", nil, err
		}

		bundle, err = appendCRLFile(bundle, data, limit)
		if err != nil {
			return "", nil, err
		}
	}

	return "", bundle, nil
}

// Each PEM block must describe exactly one CRL. A binary file may contain
// consecutive DER sequences. Never trim binary data or skip malformed blocks.
func appendCRLFile(bundle, data []byte, limit int64) ([]byte, error) {
	armored := bytes.HasPrefix(bytes.TrimSpace(data), []byte("-----BEGIN"))
	if armored {
		data = bytes.TrimSpace(data)
		data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		data = bytes.ReplaceAll(data, []byte("\r"), []byte("\n"))
	}

	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty CRL file", ErrInvalidInput)
	}

	for len(data) > 0 {
		der := data
		if armored {
			end := len(data)
			if next := bytes.Index(data, []byte("\n-----BEGIN ")); next >= 0 {
				end = next
			}

			decoded, err := peminput.Decode(data[:end], "X509 CRL")
			if err != nil {
				return nil, fmt.Errorf("%w: CRL PEM: %w", ErrInvalidInput, err)
			}

			der = decoded
			data = bytes.TrimSpace(data[end:])
		}

		var seq asn1.RawValue

		rest, err := asn1.Unmarshal(der, &seq)
		if err != nil || seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound || len(seq.Bytes) == 0 || armored && len(rest) != 0 {
			return nil, fmt.Errorf("%w: expected complete DER CRL sequences", ErrInvalidInput)
		}

		if !armored {
			data = rest
		}

		block := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: seq.FullBytes})
		if int64(len(bundle))+int64(len(block)) > limit {
			return nil, errEvidenceSize
		}

		bundle = append(bundle, block...)
	}

	return bundle, nil
}
