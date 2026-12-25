package javakalkan

import (
	"fmt"
	"math"
	"slices"
)

func (c *Operation) VerifyZIP(filename string, skipTime bool) (string, error) {
	entries, err := c.zipEntries(filename)
	if err != nil {
		return "", err
	}

	return c.verifyZIPEntries(entries.files, skipTime)
}

func (c *Operation) GetCertFromZipFile(filename string, signerID int) ([]byte, error) {
	entries, err := c.zipEntries(filename)
	if err != nil {
		return nil, err
	}

	manifest, err := parseNCAManifest(entries.files)
	if err != nil {
		return nil, err
	}

	if signerID < 1 || signerID > math.MaxInt32 {
		return nil, fmt.Errorf("%w: ZIP signer index", ErrInvalidInput)
	}

	certs, err := c.cmsCertificates(Input{Data: entries.files[manifest.Signatures[0].URI]}, signerID)
	if err != nil {
		return nil, err
	}

	return certs[0].Raw, nil
}

func (c *Operation) SignZIP(path, destination, alias string, skipTime bool) error {
	entries, err := c.zipSigningInputs(path)
	if err != nil {
		return err
	}

	var (
		manifestBytes, existing []byte
		signaturePath           string
	)

	if entries.files[zipManifestPath] != nil {
		// SignCMS authenticates the existing CMS and its revocation evidence once.
		manifest, err := c.checkZIPPayloads(entries.files)
		if err != nil {
			return err
		}

		manifestBytes, signaturePath = entries.files[zipManifestPath], manifest.Signatures[0].URI
		existing = entries.files[signaturePath]
	} else {
		manifestBytes, signaturePath, err = c.newZIPManifest(entries)
		if err != nil {
			return err
		}
	}

	signature, err := c.SignCMS(SignRequest{SignOptions: SignOptions{Alias: alias, IncludeCertificate: true, SkipTime: skipTime}, Data: Input{Data: manifestBytes}, Existing: existing, Detached: true})
	if err != nil {
		return err
	}

	out, err := entries.signed(manifestBytes, signaturePath, signature)
	if err != nil {
		return err
	}

	return c.writeZIP(destination, out.files)
}

func sortedZIPNames(entries map[string][]byte) []string {
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}

	slices.Sort(names)

	return names
}
