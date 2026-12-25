// Package certinfo reads certificate metadata from parsed DER.
package certinfo

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
)

var ErrInvalidInput = errors.New("invalid certificate metadata")

// Identifier matches a whole attribute. Punctuation inside an RDN value is data.
func Identifier(names []pkix.AttributeTypeAndValue, oid, prefix string) string {
	for _, attr := range names {
		if attr.Type.String() != oid {
			continue
		}

		value, ok := attr.Value.(string)
		if !ok {
			continue
		}

		if id, ok := strings.CutPrefix(strings.TrimSpace(value), prefix); ok {
			return strings.TrimSpace(id)
		}
	}

	return ""
}

func SignatureAlgorithm(cert *x509.Certificate) (string, error) {
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.Raw, &outer); err != nil {
		return "", err
	}

	oid := outer.Algorithm.Algorithm.String()
	if name := certificateSignatureName(oid); name != "" {
		return "signatureAlgorithm=" + name + "(" + oid + ")", nil
	}

	return oid, nil
}

func KeyUsages(cert *x509.Certificate) []string {
	names := []string{"Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment", "Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only"}

	var usages []string

	for i, name := range names {
		if cert.KeyUsage&(1<<i) != 0 {
			usages = append(usages, name)
		}
	}

	return usages
}

// Label returns the SDK representation of a populated certificate property.
// Absent properties have no output, including no label.
func Label(name, value string) string {
	if value == "" {
		return ""
	}

	return name + "=" + value
}

func DeltaCRL(cert *x509.Certificate) (string, error) {
	for _, ext := range cert.Extensions {
		if ext.Id.String() == "2.5.29.46" {
			values, err := certificateURIs(ext.Value, 0)
			return Label("freshestCRL", strings.Join(values, ", ")), err
		}
	}

	return "", nil
}

// Attribute returns the display value and the byte size of the original
// labelled SDK property, including separators and surrounding whitespace.
func Attribute(cert *x509.Certificate, oid, label string) (string, int) {
	var (
		size   int
		values []string
	)

	for _, attr := range cert.Subject.Names {
		if attr.Type.String() == oid {
			raw := fmt.Sprint(attr.Value)

			if len(values) != 0 {
				size++ // newline
			}

			size += len(label) + 1 + len(raw)
			values = append(values, strings.TrimSpace(raw))
		}
	}

	return strings.Join(values, "\n"+label+"="), size
}

// Names match OBJ_nid2ln in the native KalkanCrypt 2.0.13 SDK. In particular,
// RSA-PSS identifies the algorithm, not its hash parameters. Keep unknown OIDs
// intact so newer algorithms remain readable without a provider dependency.
func certificateSignatureName(oid string) string {
	switch oid {
	case "1.2.840.113549.1.1.2":
		return "md2WithRSAEncryption"
	case "1.2.840.113549.1.1.4":
		return "md5WithRSAEncryption"
	case "1.2.840.113549.1.1.5":
		return "sha1WithRSAEncryption"
	case "1.2.840.113549.1.1.10":
		return "rsassaPss"
	case "1.2.840.113549.1.1.11":
		return "sha256WithRSAEncryption"
	case "1.2.840.113549.1.1.12":
		return "sha384WithRSAEncryption"
	case "1.2.840.113549.1.1.13":
		return "sha512WithRSAEncryption"
	case "1.2.840.10040.4.3":
		return "dsaWithSHA1"
	case "2.16.840.1.101.3.4.3.2":
		return "dsa_with_SHA256"
	case "1.2.840.10045.4.1":
		return "ecdsa-with-SHA1"
	case "1.2.840.10045.4.3.2":
		return "ecdsa-with-SHA256"
	case "1.2.840.10045.4.3.3":
		return "ecdsa-with-SHA384"
	case "1.2.840.10045.4.3.4":
		return "ecdsa-with-SHA512"
	case "1.3.101.112":
		return "ED25519"
	case "1.2.398.3.10.1.1.1.1":
		return "GOST 34.310-2004"
	case "1.2.398.3.10.1.1.1.2":
		return "GOST 34.311-95 with GOST 34.310-2004"
	case "1.2.398.3.10.1.1.2.1":
		return "GOST R 34.10-2015 with 256 bit modulus"
	case "1.2.398.3.10.1.1.2.2":
		return "GOST R 34.10-2015 with 512 bit modulus"
	case "1.2.398.3.10.1.1.2.3.1":
		return "GOST R 34.10-2015 with GOST R 34.11-2015 (256 bit)"
	case "1.2.398.3.10.1.1.2.3.2":
		return "GOST R 34.10-2015 with GOST R 34.11-2015 (512 bit)"
	case "1.3.6.1.4.1.6801.1.2.2":
		return "GOST Old 34.311-95 with GOST Old 34.310-2004"
	case "1.2.643.2.2.3":
		return "GOST R 34.11-94 with GOST R 34.10-2001"
	case "1.2.643.2.2.4":
		return "GOST R 34.11-94 with GOST R 34.10-94"
	case "1.2.643.7.1.1.3.2":
		return "GOST R 34.10-2012 with GOST R 34.11-2012 (256 bit)"
	case "1.2.643.7.1.1.3.3":
		return "GOST R 34.10-2012 with GOST R 34.11-2012 (512 bit)"
	default:
		return ""
	}
}

func ExtendedKeyUsages(cert *x509.Certificate) ([]string, error) {
	for _, ext := range cert.Extensions {
		if ext.Id.String() != "2.5.29.37" {
			continue
		}

		var oids []asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(ext.Value, &oids); err != nil {
			return nil, err
		}

		values := make([]string, len(oids))
		for i, value := range oids {
			values[i] = value.String()
		}

		return values, nil
	}

	return nil, nil
}

func certificateURIs(encoded []byte, depth int) ([]string, error) {
	if depth > 16 {
		return nil, fmt.Errorf("%w: certificate extension nesting", ErrInvalidInput)
	}

	var values []string

	for len(encoded) > 0 {
		var value asn1.RawValue

		rest, err := asn1.Unmarshal(encoded, &value)
		if err != nil {
			return nil, err
		}

		encoded = rest

		if value.Class == asn1.ClassContextSpecific && value.Tag == 6 && !value.IsCompound {
			values = append(values, string(value.Bytes))
		}

		if value.IsCompound {
			nested, err := certificateURIs(value.Bytes, depth+1)
			if err != nil {
				return nil, err
			}

			values = append(values, nested...)
		}
	}

	return values, nil
}
