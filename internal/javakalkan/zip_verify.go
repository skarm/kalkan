package javakalkan

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
)

func (c *Operation) checkZIPPayloads(entries map[string][]byte) (*ncaManifest, error) {
	manifest, err := parseNCAManifest(entries)
	if err != nil {
		return nil, err
	}

	seen := map[string]bool{zipManifestPath: true, manifest.Signatures[0].URI: true}
	for _, object := range manifest.Objects {
		data, exists := entries[object.URI]
		if !safeZIPName(object.URI) || seen[object.URI] || !exists {
			return nil, fmt.Errorf("%w: missing or duplicated ZIP payload reference", ErrInvalidInput)
		}

		seen[object.URI] = true

		var algorithm string

		switch object.Method.Algorithm {
		case "http://www.w3.org/2001/04/xmlenc#sha256":
			algorithm = SHA256
		case "http://www.w3.org/2001/04/xmldsig-more#gost34311":
			algorithm = GOST95
		case "urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34112015-512":
			algorithm = GOST2015_512
		default:
			return nil, unsupported("ZIP digest algorithm")
		}

		expected, err := base64.StdEncoding.DecodeString(strings.TrimSpace(object.Digest))
		if err != nil {
			return nil, fmt.Errorf("%w: ZIP digest encoding", ErrInvalidInput)
		}

		actual, err := c.HashData(algorithm, Input{Data: data})
		if err != nil {
			return nil, err
		}

		if subtle.ConstantTimeCompare(actual, expected) != 1 {
			return nil, &Error{Operation: "VerifyZIP", Code: wireCryptoError, Message: "ZIP payload digest mismatch"}
		}
	}

	if len(seen) != len(entries) {
		return nil, fmt.Errorf("%w: ZIP contains unsigned extra files", ErrInvalidInput)
	}

	return manifest, nil
}

func (c *Operation) verifyZIPEntries(entries map[string][]byte, skipTime bool) (string, error) {
	manifest, err := c.checkZIPPayloads(entries)
	if err != nil {
		return "", err
	}

	result, err := c.VerifyCMS(VerifyRequest{Signature: Input{Data: entries[manifest.Signatures[0].URI]}, Data: Input{Data: entries[zipManifestPath]}, Detached: true, SkipTime: skipTime})
	if err != nil {
		return "", err
	}

	info := "ZIP payload digests=OK; " + result.Info
	if err := c.CheckOutputSize("VerifyZIP", len(info)); err != nil {
		return "", err
	}

	return info, nil
}
