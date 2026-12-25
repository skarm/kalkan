package kalkan

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/skarm/kalkan/internal/certinfo"
	"github.com/skarm/kalkan/internal/nativebytes"
)

const maxExtractedSignerCertificates = 64

// CertificateInfo contains selected KalkanCrypt certificate properties.
// Fields retain their zero values if the caller did not request them.
// Optional properties can also be empty if the certificate does not contain them.
// [Client.X509CertificateGetInfoFields] selects the properties that supply
// parsed fields and inferred subject details.
type CertificateInfo struct {
	// Subject is the subject distinguished name.
	Subject string
	// SerialNumber is the certificate serial number.
	SerialNumber string
	// ValidFrom is the parsed notBefore value.
	ValidFrom time.Time
	// ValidUntil is the parsed notAfter value.
	ValidUntil time.Time
	// Issuer is the issuer distinguished name.
	Issuer string
	// Policy is the certificate policies string.
	Policy string
	// KeyUsage is the key usage string.
	KeyUsage string
	// ExtKeyUsage is the extended key usage string.
	ExtKeyUsage string
	// AuthKeyID is the authority key identifier.
	AuthKeyID string
	// SubjKeyID is the subject key identifier.
	SubjKeyID string
	// SignatureAlgorithm describes the certificate signature algorithm as
	// "signatureAlgorithm=<name>(<OID>)". The Java backend uses native SDK names
	// for known algorithms and returns the OID alone for unknown algorithms.
	SignatureAlgorithm string
	// AlgorithmSignCert contains the same value as SignatureAlgorithm.
	//
	// Deprecated: Use SignatureAlgorithm.
	AlgorithmSignCert string
	// PublicKey is the public key string.
	PublicKey string
	// OCSPURL is the OCSP responder string.
	OCSPURL string
	// CRLURL is the CRL distribution point string.
	CRLURL string
	// DeltaCRLURL is the delta CRL distribution point string.
	DeltaCRLURL string
	// SubjectCountry is the subject country value.
	SubjectCountry string
	// SubjectSerialNumber is the subject serialNumber value.
	SubjectSerialNumber string
	// SubjectOrganization is the subject organization value.
	SubjectOrganization string
	// SubjectOrganizationalUnit is the subject organizational unit value.
	SubjectOrganizationalUnit string
	// Policies contains parsed values from Policy.
	Policies []string
	// KeyUsages contains parsed values from KeyUsage.
	KeyUsages []string
	// ExtKeyUsages contains parsed values from ExtKeyUsage.
	ExtKeyUsages []string
	// IIN is parsed from Kazakhstan subject serialNumber values prefixed with "IIN".
	IIN string
	// BIN is parsed from Kazakhstan subject OU values prefixed with "BIN".
	BIN string
	// SubjectType is inferred from known Kazakhstan NCA policy OIDs or IIN/BIN.
	SubjectType CertificateSubjectType
	// Roles contains recognized Kazakhstan NCA role policy OIDs.
	Roles []CertificateRole
}

// CertificateSubjectType identifies known Kazakhstan NCA subject type policy OIDs.
type CertificateSubjectType string

const (
	// CertificateSubjectUnknown means that the client cannot infer the subject type.
	CertificateSubjectUnknown CertificateSubjectType = ""
	// CertificateSubjectPerson identifies policy OID 1.2.398.3.3.4.1.1.
	CertificateSubjectPerson CertificateSubjectType = kzPolicyPerson
	// CertificateSubjectLegalEntity identifies policy OID 1.2.398.3.3.4.1.2.
	CertificateSubjectLegalEntity CertificateSubjectType = kzPolicyLegalEntity
)

// CertificateRole identifies known Kazakhstan NCA role policy OIDs.
type CertificateRole string

const (
	// CertificateRolePersonSystem identifies policy OID 1.2.398.3.3.4.1.1.1.
	CertificateRolePersonSystem CertificateRole = kzPolicyPersonSystem
	// CertificateRoleFirstHead identifies policy OID 1.2.398.3.3.4.1.2.1.
	CertificateRoleFirstHead CertificateRole = kzPolicyFirstHead
	// CertificateRoleSigner identifies policy OID 1.2.398.3.3.4.1.2.2.
	CertificateRoleSigner CertificateRole = kzPolicySigner
	// CertificateRoleFinancialSigner identifies policy OID 1.2.398.3.3.4.1.2.3.
	CertificateRoleFinancialSigner CertificateRole = kzPolicyFinancialSigner
	// CertificateRoleHR identifies policy OID 1.2.398.3.3.4.1.2.4.
	CertificateRoleHR CertificateRole = kzPolicyHR
	// CertificateRoleEmployee identifies policy OID 1.2.398.3.3.4.1.2.5.
	CertificateRoleEmployee CertificateRole = kzPolicyEmployee
	// CertificateRoleLegalEntitySystem identifies policy OID 1.2.398.3.3.4.1.2.6.
	CertificateRoleLegalEntitySystem CertificateRole = kzPolicyLegalEntitySystem
)

const (
	kzIINPrefix = "IIN"
	kzBINPrefix = "BIN"

	kzPolicyPerson               = "1.2.398.3.3.4.1.1"
	kzPolicyPersonSystem         = "1.2.398.3.3.4.1.1.1"
	kzPolicyLegalEntity          = "1.2.398.3.3.4.1.2"
	kzPolicyFirstHead            = "1.2.398.3.3.4.1.2.1"
	kzPolicySigner               = "1.2.398.3.3.4.1.2.2"
	kzPolicyFinancialSigner      = "1.2.398.3.3.4.1.2.3"
	kzPolicyHR                   = "1.2.398.3.3.4.1.2.4"
	kzPolicyEmployee             = "1.2.398.3.3.4.1.2.5"
	kzPolicyLegalEntitySystem    = "1.2.398.3.3.4.1.2.6"
	kzPolicyLegalEntitySystemPfx = kzPolicyLegalEntitySystem + "."
)

// CertificateInfoField selects certificate properties requested from
// KalkanCrypt. Combine fields with bitwise OR. [Client.X509CertificateGetInfo]
// requests [CertificateInfoAllFields].
type CertificateInfoField uint64

const (
	// CertificateInfoSubject requests the native subject distinguished name.
	CertificateInfoSubject CertificateInfoField = 1 << iota
	// CertificateInfoSerialNumber requests the native serial number.
	CertificateInfoSerialNumber
	// CertificateInfoValidFrom requests the native notBefore value.
	CertificateInfoValidFrom
	// CertificateInfoValidUntil requests the native notAfter value.
	CertificateInfoValidUntil
	// CertificateInfoIssuer requests the native issuer distinguished name.
	CertificateInfoIssuer
	// CertificateInfoPolicy requests native certificate policy values.
	CertificateInfoPolicy
	// CertificateInfoKeyUsage requests native key usage values.
	CertificateInfoKeyUsage
	// CertificateInfoExtKeyUsage requests native extended key usage values.
	CertificateInfoExtKeyUsage
	// CertificateInfoAuthKeyID requests the authority key identifier.
	CertificateInfoAuthKeyID
	// CertificateInfoSubjKeyID requests the subject key identifier.
	CertificateInfoSubjKeyID
	// CertificateInfoSignatureAlgorithm requests the signature algorithm.
	CertificateInfoSignatureAlgorithm
	// CertificateInfoPublicKey requests the native public key string.
	CertificateInfoPublicKey
	// CertificateInfoOCSPURL requests the OCSP responder URL.
	CertificateInfoOCSPURL
	// CertificateInfoCRLURL requests the CRL distribution point URL.
	CertificateInfoCRLURL
	// CertificateInfoDeltaCRLURL requests the delta CRL distribution point URL.
	CertificateInfoDeltaCRLURL
	// CertificateInfoSubjectCountry requests the subject country value.
	CertificateInfoSubjectCountry
	// CertificateInfoSubjectSerialNumber requests the subject serialNumber value.
	CertificateInfoSubjectSerialNumber
	// CertificateInfoSubjectOrganization requests the subject organization value.
	CertificateInfoSubjectOrganization
	// CertificateInfoSubjectOrganizationalUnit requests the subject organizational unit value.
	CertificateInfoSubjectOrganizationalUnit
)

// CertificateInfoAlgorithmSignCert requests the certificate signature algorithm.
//
// Deprecated: Use CertificateInfoSignatureAlgorithm.
const CertificateInfoAlgorithmSignCert = CertificateInfoSignatureAlgorithm

// CertificateInfoAllFields requests the same properties as X509CertificateGetInfo.
const CertificateInfoAllFields = CertificateInfoSubject |
	CertificateInfoSerialNumber |
	CertificateInfoValidFrom |
	CertificateInfoValidUntil |
	CertificateInfoIssuer |
	CertificateInfoPolicy |
	CertificateInfoKeyUsage |
	CertificateInfoExtKeyUsage |
	CertificateInfoAuthKeyID |
	CertificateInfoSubjKeyID |
	CertificateInfoSignatureAlgorithm |
	CertificateInfoPublicKey |
	CertificateInfoOCSPURL |
	CertificateInfoCRLURL |
	CertificateInfoDeltaCRLURL |
	CertificateInfoSubjectCountry |
	CertificateInfoSubjectSerialNumber |
	CertificateInfoSubjectOrganization |
	CertificateInfoSubjectOrganizationalUnit

// X509ExportCertificateFromStore exports the default certificate from
// the session's key store and parses it as an x509 certificate.
func (c *Client) X509ExportCertificateFromStore(ctx context.Context) (*x509.Certificate, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return withBackendResult(c, ctx, "X509ExportCertificateFromStore", func(ops backend) (*x509.Certificate, error) {
		out, err := ops.ExportCertificate(ctx)
		if err != nil {
			return nil, err
		}

		cert, err := parseNativeCertificate(out)
		if err != nil {
			return nil, fmt.Errorf("kalkan: parse exported certificate: %w", err)
		}

		return cert, nil
	})
}

// X509CertificateGetInfo returns the properties selected by
// [CertificateInfoAllFields]. It uses the same certificate requirements as
// [Client.X509CertificateGetInfoFields].
func (c *Client) X509CertificateGetInfo(ctx context.Context, cert *x509.Certificate) (*CertificateInfo, error) {
	return c.X509CertificateGetInfoFields(ctx, cert, CertificateInfoAllFields)
}

// X509CertificateGetInfoFields returns the properties of cert selected by
// fields.
// The bitmask must be nonzero and contain only [CertificateInfoAllFields] bits.
// cert must be non-nil with nonempty Raw DER.
// The method does not use other cert fields.
func (c *Client) X509CertificateGetInfoFields(ctx context.Context, cert *x509.Certificate, fields CertificateInfoField) (*CertificateInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if c == nil {
		return nil, ErrClosed
	}

	if cert == nil {
		return nil, fmt.Errorf("%w: certificate is nil", ErrInvalidInput)
	}

	if len(cert.Raw) == 0 {
		return nil, fmt.Errorf("%w: certificate raw DER is empty", ErrInvalidInput)
	}

	if fields == 0 {
		return nil, fmt.Errorf("%w: certificate info fields are required", ErrInvalidInput)
	}

	if unknown := fields &^ CertificateInfoAllFields; unknown != 0 {
		return nil, fmt.Errorf("%w: unknown certificate info fields %#x", ErrInvalidInput, uint64(unknown))
	}

	limit := c.configuredMaxInputSize()
	if err := validateBytesSize(cert.Raw, "certificate", limit); err != nil {
		return nil, err
	}

	query := certificateQuery{der: cert.Raw, fields: fields, limit: limit}

	return withBackendResult(c, ctx, "X509CertificateGetInfo", func(b backend) (*CertificateInfo, error) {
		return b.CertificateInfo(ctx, query)
	})
}

type certificateQuery struct {
	der    []byte
	fields CertificateInfoField
	limit  int64
}

// GetCertFromCMS returns signer certificates from cms.
// It does not verify signatures or establish certificate trust.
// Go reads file sources into memory under the [WithMaxInputSize] limit.
func (c *Client) GetCertFromCMS(ctx context.Context, cms Source) ([]*x509.Certificate, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	input, err := cmsExtractionInput(ctx, cms, c.configuredMaxInputSize())
	if err != nil {
		return nil, err
	}

	return withBackendResult(c, ctx, "GetCertFromCMS", func(b backend) ([]*x509.Certificate, error) {
		return b.CMSCertificates(ctx, input)
	})
}

// GetTimeFromSig returns the timestamp for signer 0, the first signer in
// signature.
// Extraction does not authenticate the CMS or TSA signature.
// Verify the CMS with [Client.VerifyCMS] before you trust the returned time.
//
// The low-level [ckalkan.Client.GetTimeFromSig] method accepts a signer index.
// Go reads file sources into memory under the [WithMaxInputSize] limit.
func (c *Client) GetTimeFromSig(ctx context.Context, signature Source) (time.Time, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}

	input, err := cmsExtractionInput(ctx, signature, c.configuredMaxInputSize())
	if err != nil {
		return time.Time{}, err
	}

	return withBackendResult(c, ctx, "GetTimeFromSig", func(ops backend) (time.Time, error) {
		return ops.CMSTimestamp(ctx, input)
	})
}

// GetCertFromXML returns one certificate per XML signature in source, in
// document order.
// It does not verify signatures or establish certificate trust.
func (c *Client) GetCertFromXML(ctx context.Context, source Source) ([]*x509.Certificate, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	value, err := xmlInput(source, c.configuredMaxInputSize())
	if err != nil {
		return nil, err
	}

	value = xmlCertificateInput(value)

	return withBackendResult(c, ctx, "GetCertFromXML", func(b backend) ([]*x509.Certificate, error) {
		return b.XMLCertificates(ctx, value)
	})
}

// GetSigAlgFromXML returns the native XML signature algorithm identifier in
// source.
func (c *Client) GetSigAlgFromXML(ctx context.Context, source Source) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}

	value, err := xmlInput(source, c.configuredMaxInputSize())
	if err != nil {
		return "", err
	}

	return withBackendResult(c, ctx, "GetSigAlgFromXML", func(ops backend) (string, error) {
		return ops.XMLAlgorithm(ctx, value)
	})
}

// parseNativeCertificate accepts DER, a single CERTIFICATE PEM block, or
// Base64 DER from a native result. It permits NUL padding without truncating
// embedded zero bytes in binary DER.
func parseNativeCertificate(data []byte) (*x509.Certificate, error) {
	if isEmptyNativeCertificate(data) {
		return nil, fmt.Errorf("%w: certificate output is empty", ErrInvalidInput)
	}

	if cert, err := x509.ParseCertificate(data); err == nil {
		return cert, nil
	}

	// Binary native buffers may be NUL-padded. Use the outer ASN.1 length to
	// separate padding without truncating legitimate NUL bytes inside DER.
	var raw asn1.RawValue
	if rest, err := asn1.Unmarshal(data, &raw); err == nil && len(rest) != 0 && len(bytes.Trim(rest, "\x00")) == 0 {
		if cert, err := x509.ParseCertificate(raw.FullBytes); err == nil {
			return cert, nil
		}
	}

	text := bytes.TrimSpace(nativebytes.BeforeNUL(data))
	if bytes.HasPrefix(text, []byte("-----BEGIN ")) {
		der, err := parseCertificatePEM(text)
		if err != nil {
			return nil, err
		}

		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: certificate PEM contains invalid DER: %w", ErrInvalidInput, err)
		}

		return cert, nil
	}

	if der, err := base64.StdEncoding.AppendDecode(nil, text); err == nil && len(der) != 0 {
		if cert, err := x509.ParseCertificate(der); err == nil {
			return cert, nil
		}
	}

	return nil, fmt.Errorf("%w: certificate output is not DER, PEM, or base64 DER", ErrInvalidInput)
}

func isEmptyNativeCertificate(data []byte) bool {
	if len(bytes.Trim(data, "\x00 \t\r\n")) == 0 {
		return true
	}

	// DER certificates always start with an ASN.1 SEQUENCE. Other supported
	// representations are textual, so bytes beyond their first C terminator do
	// not make an otherwise empty native result non-empty.
	return data[0] != 0x30 && len(bytes.TrimSpace(nativebytes.BeforeNUL(data))) == 0
}

// Attribute values may themselves contain commas or equals signs. Derive
// identifiers only from the original RDNs, never from SDK display strings.
func (info *CertificateInfo) applySubjectDetails(subject pkix.Name) {
	if info.SubjectSerialNumber != "" {
		info.IIN = certinfo.Identifier(subject.Names, "2.5.4.5", kzIINPrefix)
	}

	if info.SubjectOrganizationalUnit != "" {
		info.BIN = certinfo.Identifier(subject.Names, "2.5.4.11", kzBINPrefix)
	}

	info.applySubjectPolicy()
}

func (info *CertificateInfo) applySubjectPolicy() {
	for _, policy := range info.Policies {
		info.applyKazakhstanPolicy(policy)
	}

	if info.SubjectType == CertificateSubjectUnknown {
		info.SubjectType = inferKazakhstanSubjectType(info)
	}
}

func (info *CertificateInfo) applyKazakhstanPolicy(policy string) {
	switch {
	case policy == kzPolicyPerson:
		info.SubjectType = CertificateSubjectPerson
	case policy == kzPolicyPersonSystem:
		info.SubjectType = CertificateSubjectPerson
		info.addCertificateRole(CertificateRolePersonSystem)
	case policy == kzPolicyLegalEntity:
		info.SubjectType = CertificateSubjectLegalEntity
	case policy == kzPolicyFirstHead:
		info.SubjectType = CertificateSubjectLegalEntity
		info.addCertificateRole(CertificateRoleFirstHead)
	case policy == kzPolicySigner:
		info.SubjectType = CertificateSubjectLegalEntity
		info.addCertificateRole(CertificateRoleSigner)
	case policy == kzPolicyFinancialSigner:
		info.SubjectType = CertificateSubjectLegalEntity
		info.addCertificateRole(CertificateRoleFinancialSigner)
	case policy == kzPolicyHR:
		info.SubjectType = CertificateSubjectLegalEntity
		info.addCertificateRole(CertificateRoleHR)
	case policy == kzPolicyEmployee:
		info.SubjectType = CertificateSubjectLegalEntity
		info.addCertificateRole(CertificateRoleEmployee)
	case policy == kzPolicyLegalEntitySystem || strings.HasPrefix(policy, kzPolicyLegalEntitySystemPfx):
		info.SubjectType = CertificateSubjectLegalEntity
		info.addCertificateRole(CertificateRoleLegalEntitySystem)
	}
}

func (info *CertificateInfo) addCertificateRole(role CertificateRole) {
	if slices.Contains(info.Roles, role) {
		return
	}

	info.Roles = append(info.Roles, role)
}

func inferKazakhstanSubjectType(info *CertificateInfo) CertificateSubjectType {
	switch {
	case info.BIN != "":
		return CertificateSubjectLegalEntity
	case info.IIN != "":
		return CertificateSubjectPerson
	default:
		return CertificateSubjectUnknown
	}
}
