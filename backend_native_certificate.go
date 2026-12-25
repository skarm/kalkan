package kalkan

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/skarm/kalkan/ckalkan"
	"github.com/skarm/kalkan/internal/nativebytes"
)

const (
	certificatePEMHeader    = "-----BEGIN CERTIFICATE-----\n"
	certificatePEMFooter    = "-----END CERTIFICATE-----\n"
	certificatePEMLineWidth = 64
)

type certificateInfoProperty struct {
	field    CertificateInfoField
	prop     ckalkan.CertProp
	optional bool
}

//nolint:gochecknoglobals // immutable operation metadata avoids rebuilding closure tables per call.
var certificateInfoProperties = [...]certificateInfoProperty{
	{field: CertificateInfoSubject, prop: ckalkan.CertPropSubjectDN},
	{field: CertificateInfoSerialNumber, prop: ckalkan.CertPropCertSN},
	{field: CertificateInfoValidFrom, prop: ckalkan.CertPropNotBefore},
	{field: CertificateInfoValidUntil, prop: ckalkan.CertPropNotAfter},
	{field: CertificateInfoIssuer, prop: ckalkan.CertPropIssuerDN},
	{field: CertificateInfoPolicy, prop: ckalkan.CertPropPoliciesID},
	{field: CertificateInfoSubjectCountry, prop: ckalkan.CertPropSubjectCountryName, optional: true},
	{field: CertificateInfoSubjectSerialNumber, prop: ckalkan.CertPropSubjectSerialNumber, optional: true},
	{field: CertificateInfoSubjectOrganization, prop: ckalkan.CertPropSubjectOrgName, optional: true},
	{field: CertificateInfoSubjectOrganizationalUnit, prop: ckalkan.CertPropSubjectOrgUnitName, optional: true},
	{field: CertificateInfoKeyUsage, prop: ckalkan.CertPropKeyUsage},
	{field: CertificateInfoExtKeyUsage, prop: ckalkan.CertPropExtKeyUsage},
	{field: CertificateInfoAuthKeyID, prop: ckalkan.CertPropAuthKeyID},
	{field: CertificateInfoSubjKeyID, prop: ckalkan.CertPropSubjKeyID},
	{field: CertificateInfoSignatureAlgorithm, prop: ckalkan.CertPropSignatureAlg},
	{field: CertificateInfoPublicKey, prop: ckalkan.CertPropPubKey},
	{field: CertificateInfoOCSPURL, prop: ckalkan.CertPropOCSP, optional: true},
	{field: CertificateInfoCRLURL, prop: ckalkan.CertPropGetCRL, optional: true},
	{field: CertificateInfoDeltaCRLURL, prop: ckalkan.CertPropGetDeltaCRL, optional: true},
}

func (b *nativeBackend) CertificateInfo(ctx context.Context, query certificateQuery) (*CertificateInfo, error) {
	if err := validateCertificatePEMInputSize(len(query.der), query.limit); err != nil {
		return nil, err
	}

	pem := b.certificatePEM(query.der)
	info := &CertificateInfo{}

	for _, item := range certificateInfoProperties {
		if query.fields&item.field == 0 {
			continue
		}

		var expectedCode ckalkan.ErrorCode
		if item.optional {
			expectedCode = ckalkan.ErrorGetCertProp
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}

		value, err := b.batch.read(expectedCode, func() ([]byte, error) { return b.sdk.X509CertificateGetInfo(pem, item.prop) })
		if err != nil {
			if item.optional && isKalkanErrorCode(err, ckalkan.ErrorGetCertProp) {
				continue
			}

			return nil, fmt.Errorf("kalkan: get certificate property %v: %w", item.prop, err)
		}

		if err := applyCertificateInfoProperty(info, item.field, string(nativebytes.BeforeNUL(value))); err != nil {
			return nil, err
		}
	}

	var subject pkix.Name

	if info.SubjectSerialNumber != "" || info.SubjectOrganizationalUnit != "" {
		parsed, err := x509.ParseCertificate(query.der)
		if err != nil {
			return nil, fmt.Errorf("%w: certificate subject: %w", ErrInvalidInput, err)
		}

		subject = parsed.Subject
	}

	info.applySubjectDetails(subject)

	return info, nil
}

type pemCacheEntry struct {
	der []byte
	pem []byte
}

// validateCertificatePEMInputSize checks raw and expanded input sizes before
// PEM conversion or cache storage.
// The native C int bound also protects size arithmetic on 32-bit builds.
func validateCertificatePEMInputSize(derSize int, maxSize int64) error {
	limit := int64(math.MaxInt32)
	if maxSize > 0 {
		limit = min(limit, maxSize)
	}

	if err := validateInputSize(int64(derSize), "certificate", limit); err != nil {
		return err
	}

	return validateInputSize(certificatePEMSize(derSize), "certificate", limit)
}

// certificatePEMSize excludes the reserved NUL terminator. Use int64 arithmetic
// so inputs in the native C int range remain safe on 32-bit Go builds.
func certificatePEMSize(derSize int) int64 {
	encoded := (int64(derSize) + 2) / 3 * 4
	lines := (encoded + certificatePEMLineWidth - 1) / certificatePEMLineWidth

	return int64(len(certificatePEMHeader)+len(certificatePEMFooter)) + encoded + lines
}

func (c *nativeBackend) certificatePEM(der []byte) []byte {
	if cached := c.cachedPEMForCertificate(der); cached != nil {
		return cached
	}

	return c.encodeAndCacheCertificatePEM(der)
}

func (c *nativeBackend) cachedPEMForCertificate(der []byte) []byte {
	if cached := c.pemCache.Load(); cached != nil && bytes.Equal(cached.der, der) {
		return cached.pem
	}

	return nil
}

func (c *nativeBackend) encodeAndCacheCertificatePEM(der []byte) []byte {
	encoded := encodeCertificatePEM(der)
	c.pemCache.Store(&pemCacheEntry{
		der: slices.Clone(der),
		pem: encoded,
	})

	return encoded
}

// encodeCertificatePEM returns PEM with 64-column Base64 lines and a trailing
// NUL byte outside the logical slice for native C-string consumers.
func encodeCertificatePEM(der []byte) []byte {
	const rawChunkSize = certificatePEMLineWidth / 4 * 3

	logicalLen := certificatePEMSize(len(der))
	out := make([]byte, logicalLen+1)
	offset := copy(out, certificatePEMHeader)

	for len(der) > 0 {
		chunkLen := min(len(der), rawChunkSize)
		chunkEncodedLen := base64.StdEncoding.EncodedLen(chunkLen)
		base64.StdEncoding.Encode(out[offset:offset+chunkEncodedLen], der[:chunkLen])
		offset += chunkEncodedLen
		out[offset] = '\n'
		offset++
		der = der[chunkLen:]
	}

	copy(out[offset:], certificatePEMFooter)

	// Keep a trailing zero outside the logical slice. The Linux native adapter
	// can pass this internal buffer directly to KalkanCrypt without another
	// full PEM copy.
	return out[:logicalLen]
}

func applyCertificateInfoProperty(info *CertificateInfo, field CertificateInfoField, value string) error {
	switch field {
	case CertificateInfoSubject:
		info.Subject = value
	case CertificateInfoSerialNumber:
		info.SerialNumber = value
	case CertificateInfoValidFrom:
		parsed, err := parseNativeCertificateTime("notBefore", value)
		if err != nil {
			return err
		}

		info.ValidFrom = parsed
	case CertificateInfoValidUntil:
		parsed, err := parseNativeCertificateTime("notAfter", value)
		if err != nil {
			return err
		}

		info.ValidUntil = parsed
	case CertificateInfoIssuer:
		info.Issuer = value
	case CertificateInfoPolicy:
		info.Policy = value
		info.Policies = splitNativePropertyValues(value)
	case CertificateInfoSubjectCountry:
		info.SubjectCountry = nativePropertyValue(value)
	case CertificateInfoSubjectSerialNumber:
		info.SubjectSerialNumber = nativeSubjectAttributes(value)
	case CertificateInfoSubjectOrganization:
		info.SubjectOrganization = nativePropertyValue(value)
	case CertificateInfoSubjectOrganizationalUnit:
		info.SubjectOrganizationalUnit = nativeSubjectAttributes(value)
	case CertificateInfoKeyUsage:
		info.KeyUsage = value
		info.KeyUsages = splitNativePropertyValues(value)
	case CertificateInfoExtKeyUsage:
		info.ExtKeyUsage = value
		info.ExtKeyUsages = splitNativePropertyValues(value)
	case CertificateInfoAuthKeyID:
		info.AuthKeyID = value
	case CertificateInfoSubjKeyID:
		info.SubjKeyID = value
	case CertificateInfoSignatureAlgorithm:
		info.SignatureAlgorithm = value
		info.AlgorithmSignCert = value
	case CertificateInfoPublicKey:
		info.PublicKey = value
	case CertificateInfoOCSPURL:
		info.OCSPURL = value
	case CertificateInfoCRLURL:
		info.CRLURL = value
	case CertificateInfoDeltaCRLURL:
		info.DeltaCRLURL = value
	}

	return nil
}

func (b *nativeBackend) CMSCertificates(ctx context.Context, source Source) ([]*x509.Certificate, error) {
	flags := inputFlag(source.encoding) | ckalkan.SignCMS | ckalkan.OutBase64

	return collectSignerCertificates(ctx, b.batch, ckalkan.ErrorCertNotFound, func(index int) ([]byte, error) {
		return b.sdk.GetCertFromCMS(source.data, index+1, flags)
	})
}

func (b *nativeBackend) ExportCertificate(context.Context) (*x509.Certificate, error) {
	out, err := b.sdk.X509ExportCertificateFromStore("", ckalkan.CertDER)
	if err != nil {
		return nil, err
	}

	cert, err := parseNativeCertificate(out)
	if err != nil {
		return nil, fmt.Errorf("kalkan: parse exported certificate: %w", err)
	}

	return cert, nil
}

func (b *nativeBackend) XMLCertificates(ctx context.Context, doc []byte) ([]*x509.Certificate, error) {
	doc = xmlCertificateInput(doc)

	return collectSignerCertificates(ctx, b.batch, ckalkan.ErrorIDAttrNotFound, func(index int) ([]byte, error) {
		return b.sdk.GetCertFromXML(doc, index+1)
	})
}

func collectSignerCertificates(ctx context.Context, batch *callBatch, endCode ckalkan.ErrorCode, fetch func(signID int) ([]byte, error)) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate

	for signID := 0; ; signID++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		// Only a lookup after a successful read can end the list normally.
		var expected ckalkan.ErrorCode
		if len(certs) > 0 {
			expected = endCode
		}

		out, err := batch.read(expected, func() ([]byte, error) { return fetch(signID) })
		if err != nil {
			if expected != 0 && isKalkanErrorCode(err, expected) {
				return certs, nil
			}

			return nil, err
		}

		if isEmptyNativeCertificate(out) {
			if len(certs) == 0 {
				return nil, fmt.Errorf("%w: signer certificate output is empty", ErrInvalidInput)
			}

			return certs, nil
		}

		// The extra lookup at the limit distinguishes exactly the supported
		// number of certificates from a truncated result.
		if signID == maxExtractedSignerCertificates {
			return nil, fmt.Errorf("%w: signer certificate count exceeds %d", ErrInvalidInput, maxExtractedSignerCertificates)
		}

		cert, err := parseNativeCertificate(out)
		if err != nil {
			return nil, fmt.Errorf("kalkan: parse signer certificate %d: %w", signID, err)
		}

		certs = append(certs, cert)
	}
}

func parseNativeCertificateTime(field, value string) (time.Time, error) {
	raw := nativePropertyValue(value)
	if raw == "" {
		return time.Time{}, nil
	}

	layouts := []string{
		"02.01.2006 15:04:05 MST",
		"02.01.2006 15:04:05 -0700",
		time.RFC3339,
	}

	for _, layout := range layouts {
		parsed, err := time.Parse(layout, raw)
		if err == nil {
			return parsed, nil
		}
	}

	return time.Time{}, fmt.Errorf("%w: certificate %s time %q is not supported", ErrInvalidInput, field, raw)
}

func splitNativePropertyValues(value string) []string {
	value = nativePropertyValue(value)
	if value == "" {
		return nil
	}

	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r'
	})

	values := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			values = append(values, part)
		}
	}

	return values
}

// nativeSubjectAttributes removes only the first attribute's optional label.
// Later labels belong to separate values and must not consume the first one.
func nativeSubjectAttributes(value string) string {
	value = strings.TrimSpace(value)
	if i := strings.IndexAny(value, "=,;\n\r"); i >= 0 && value[i] == '=' {
		return strings.TrimSpace(value[i+1:])
	}

	return value
}

func nativePropertyValue(value string) string {
	value = strings.TrimSpace(value)

	if _, after, ok := strings.Cut(value, "="); ok {
		return strings.TrimSpace(after)
	}

	return value
}

func isKalkanErrorCode(err error, code ckalkan.ErrorCode) bool {
	got, ok := ckalkan.ErrorCodeOf(err)

	return ok && got == code
}
