package kalkan

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/skarm/kalkan/internal/javakalkan"
)

// javaBackend owns a Java worker and translates its input errors.
type javaBackend struct {
	client *javakalkan.Client
}

func newJavaBackend(cfg config) *javaBackend {
	limit := cfg.maxOutputBufferSize
	if limit == 0 {
		limit = DefaultMaxOutputBufferSize
	}

	mode, source := CertificateValidationOCSP, cfg.ocspURL
	if revocation := cfg.java.revocation; revocation != nil {
		mode = revocation.mode
		if mode != CertificateValidationOCSP || revocation.source != "" {
			source = revocation.source
		}
	}

	policy := cloneEndpointPolicy(cfg.endpointPolicy)
	client := javakalkan.New(javakalkan.Config{
		ProviderPath:     cfg.java.providerPath,
		Executable:       cfg.java.executable,
		XMLLibraries:     slices.Clone(cfg.java.xmlLibraries),
		MaxInputSize:     cfg.maxInputSize,
		MaxOutputSize:    limit,
		RevocationMode:   javaRevocationMode(mode),
		RevocationSource: source,
		ValidateURL: func(raw string) (string, error) {
			return normalizeNativeHTTPURLWithPolicy("Java validation URL", raw, "revocation", policy)
		},
	})

	return &javaBackend{client: client}
}

func (b *javaBackend) Err() error { return b.client.Err() }

func (b *javaBackend) Close() error { return b.client.Close() }

func (*javaBackend) NormalizeError(err error) error {
	if errors.Is(err, javakalkan.ErrInvalidInput) {
		return errors.Join(ErrInvalidInput, err)
	}

	return err
}

func (b *javaBackend) SignZIP(ctx context.Context, input zipSigningInput) error {
	return b.client.WithContext(ctx).SignZIP(input.path, input.output.desiredPath, input.alias, input.check == SkipCertificateTimeCheck)
}

func javaTrustRole(role CertificateType) javakalkan.TrustRole {
	switch role {
	case CertificateCA:
		return javakalkan.TrustRoleRoot
	case CertificateIntermediate:
		return javakalkan.TrustRoleIntermediate
	case CertificateUser:
		return javakalkan.TrustRoleUser
	default:
		return -1
	}
}

func javaCanonicalization(value XMLCanonicalization) javakalkan.Canonicalization {
	switch value {
	case XMLCanonicalizationInclusive:
		return javakalkan.CanonicalizationInclusive
	case XMLCanonicalizationInclusiveWithComments:
		return javakalkan.CanonicalizationInclusiveWithComments
	case XMLCanonicalizationInclusive11:
		return javakalkan.CanonicalizationInclusive11
	case XMLCanonicalizationInclusive11WithComments:
		return javakalkan.CanonicalizationInclusive11WithComments
	case XMLCanonicalizationExclusive:
		return javakalkan.CanonicalizationExclusive
	case XMLCanonicalizationExclusiveWithComments:
		return javakalkan.CanonicalizationExclusiveWithComments

	default:
		return -1
	}
}

func javaRevocationMode(mode CertificateValidationMode) javakalkan.RevocationMode {
	switch mode {
	case CertificateValidationNone:
		return javakalkan.RevocationModeNone
	case CertificateValidationCRL:
		return javakalkan.RevocationModeCRL
	default:
		return javakalkan.RevocationModeOCSP
	}
}

func (b *javaBackend) ValidateCertificate(ctx context.Context, input validationInput) (*CertificateValidation, error) {
	result, err := b.client.WithContext(ctx).ValidateCertificate(javakalkan.ValidationRequest{
		Certificate: input.certificate,
		ExplicitDER: input.explicitDER,
		Mode:        javaRevocationMode(input.mode),
		Source:      input.source,
		CheckTime:   input.checkTime,
		SkipTime:    input.check == SkipCertificateTimeCheck,
		ReturnOCSP:  input.returnOCSP,
	})
	if err != nil {
		return nil, err
	}

	return &CertificateValidation{Info: result.Info, OCSPResponse: result.OCSPResponse}, nil
}

func (b *javaBackend) LoadKeyStore(ctx context.Context, store KeyStore) error {
	return b.client.WithContext(ctx).LoadKeyStore(store.Password, store.Path, store.Alias)
}

func (b *javaBackend) LoadTrustedCertificate(ctx context.Context, cert trustedCertificate) error {
	operation := b.client.WithContext(ctx)
	if cert.path != "" {
		return operation.X509LoadCertificateFromFile(cert.path, javaTrustRole(cert.certType))
	}

	encoding := [...]Encoding{CertificateDER: EncodingDER, CertificatePEM: EncodingPEM, CertificateBase64: EncodingBase64}[cert.format]

	der, err := decodeCertificate(cert.data, encoding)
	if err != nil {
		return err
	}

	return operation.LoadTrustedDER(der)
}

func (b *javaBackend) Init(ctx context.Context) error { return b.client.WithContext(ctx).Init() }
func (b *javaBackend) SetTSAURL(ctx context.Context, url string) error {
	return b.client.WithContext(ctx).SetTSAURL(url)
}

func (b *javaBackend) SetProxy(ctx context.Context, p Proxy) error {
	return b.client.WithContext(ctx).SetProxy(javakalkan.Proxy{
		Enabled:  p.Enabled,
		Address:  strings.TrimSpace(p.Address),
		Port:     strings.TrimSpace(p.Port),
		User:     p.User,
		Password: p.Password,
	})
}

func (b *javaBackend) ExportCertificate(ctx context.Context) ([]byte, error) {
	return b.client.WithContext(ctx).ExportCertificate()
}

func javaEncoding(encoding Encoding) javakalkan.Encoding {
	switch encoding {
	case EncodingBase64:
		return javakalkan.Base64
	case EncodingPEM:
		return javakalkan.PEM
	case EncodingDER:
		return javakalkan.DER
	default:
		return javakalkan.Raw
	}
}

func javaOutput(format CMSOutputFormat) javakalkan.Encoding {
	switch format {
	case CMSOutputBase64:
		return javakalkan.Base64
	case CMSOutputPEM:
		return javakalkan.PEM
	default:
		return javakalkan.DER
	}
}

func javaInput(s Source) javakalkan.Input {
	return javakalkan.Input{Data: s.data, Path: s.path, Encoding: javaEncoding(s.encoding)}
}

func javaSigning(alias string, format CMSOutputFormat, check CertificateTimeCheck, timestamp, certificate bool) javakalkan.SignOptions {
	return javakalkan.SignOptions{
		Alias:              alias,
		Output:             javaOutput(format),
		SkipTime:           check == SkipCertificateTimeCheck,
		Timestamp:          timestamp,
		IncludeCertificate: certificate,
	}
}

func (b *javaBackend) Hash(ctx context.Context, req HashRequest) ([]byte, error) {
	algorithm, _, err := digestInfo(req.Algorithm)
	if err != nil {
		return nil, err
	}

	return b.client.WithContext(ctx).HashData(algorithm, javaInput(req.Data))
}

func (b *javaBackend) SignHash(ctx context.Context, req SignHashRequest) ([]byte, error) {
	return b.client.WithContext(ctx).SignHash(javaSigning(req.Alias, req.OutputFormat, req.CertificateTimeCheck, req.Timestamp, req.IncludeCertificate), req.Digest)
}

func (b *javaBackend) SignCMS(ctx context.Context, req preparedCMS) ([]byte, error) {
	return b.client.WithContext(ctx).SignCMS(javakalkan.SignRequest{
		SignOptions: javaSigning(req.Alias, req.OutputFormat, req.CertificateTimeCheck, req.Timestamp, req.IncludeCertificate),
		Data:        javaInput(req.Data), Existing: req.ExistingSignature.data, Detached: req.Detached,
	})
}

func (b *javaBackend) VerifyCMS(ctx context.Context, req VerifyCMSRequest) (*Verification, error) {
	result, err := b.client.WithContext(ctx).VerifyCMS(javakalkan.VerifyRequest{
		Alias:     req.Alias,
		Signature: javaInput(req.Signature),
		Data:      javaInput(req.Data),
		Detached:  req.Detached,
		SignerID:  req.SignerID,
		SkipTime:  req.CertificateTimeCheck == SkipCertificateTimeCheck,
	})
	if err != nil {
		return nil, err
	}

	return &Verification{Info: result.Info, SignerCert: result.SignerCert, Data: result.Data}, nil
}

func (b *javaBackend) CMSTimestamp(ctx context.Context, s Source) (time.Time, error) {
	return b.client.WithContext(ctx).GetTimeFromSig(javaInput(s))
}

func (b *javaBackend) SignXML(ctx context.Context, req SignXMLRequest) ([]byte, error) {
	return b.client.WithContext(ctx).SignXML(javakalkan.XMLRequest{
		Alias:            req.Alias,
		XML:              req.XML.data,
		SignNodeID:       req.SignNodeID,
		ParentSignNode:   req.ParentSignNode,
		ParentNamespace:  req.ParentNamespace,
		Canonicalization: javaCanonicalization(req.Canonicalization),
		SkipTime:         req.CertificateTimeCheck == SkipCertificateTimeCheck,
	})
}

func (b *javaBackend) VerifyXML(ctx context.Context, req VerifyXMLRequest) (string, error) {
	return b.client.WithContext(ctx).VerifyXML(javakalkan.XMLRequest{
		Alias:            req.Alias,
		XML:              req.XML.data,
		Canonicalization: javaCanonicalization(req.Canonicalization),
		SkipTime:         req.CertificateTimeCheck == SkipCertificateTimeCheck,
	})
}

func (b *javaBackend) SignWSSE(ctx context.Context, req SignWSSERequest) ([]byte, error) {
	out, err := b.client.WithContext(ctx).SignWSSE(javakalkan.XMLRequest{
		Alias:            req.Alias,
		XML:              req.XML.data,
		SignNodeID:       req.BodyID,
		Canonicalization: javaCanonicalization(req.Canonicalization),
		SkipTime:         req.CertificateTimeCheck == SkipCertificateTimeCheck,
	})
	if err != nil {
		return nil, err
	}

	// A profile mismatch is an operation failure. The IPC frame was valid.
	if err := validateXMLVerificationStructure(out, req.BodyID); err != nil {
		return nil, fmt.Errorf("%w: generated WSSE does not match SOAP policy: %w", ErrJavaUnsupported, err)
	}

	return out, nil
}

func (b *javaBackend) XMLAlgorithm(ctx context.Context, doc []byte) (string, error) {
	return b.client.WithContext(ctx).GetSigAlgFromXML(doc)
}

func (b *javaBackend) VerifyZIP(ctx context.Context, req VerifyZIPRequest) (string, error) {
	return b.client.WithContext(ctx).VerifyZIP(req.Path, req.CertificateTimeCheck == SkipCertificateTimeCheck)
}

func (b *javaBackend) ZIPCertificate(ctx context.Context, req ExtractZIPSignerCertificateRequest) ([]byte, error) {
	return b.client.WithContext(ctx).GetCertFromZipFile(req.Path, req.SignerID)
}
