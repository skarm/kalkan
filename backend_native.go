package kalkan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/skarm/kalkan/ckalkan"
	"github.com/skarm/kalkan/internal/cmsinput"
)

type nativeSDK interface {
	io.Closer
	Init() error
	SetTSAURL(tsaURL string) error
	SetProxy(req ckalkan.ProxyRequest) error
	HashData(algorithm ckalkan.HashAlgorithm, flags ckalkan.Flag, data []byte) ([]byte, error)
	SignHash(alias string, flags ckalkan.Flag, hash []byte) ([]byte, error)
	SignData(req ckalkan.SignDataRequest) ([]byte, error)
	VerifyData(req ckalkan.VerifyDataRequest) (ckalkan.VerifyDataResult, error)
	GetCertFromCMS(data []byte, signID int, flags ckalkan.Flag) ([]byte, error)
	GetTimeFromSig(data []byte, flags ckalkan.Flag, sigID int) (time.Time, error)
	SignXML(req ckalkan.SignXMLRequest) ([]byte, error)
	VerifyXML(alias string, flags ckalkan.Flag, xml []byte) (string, error)
	SignWSSE(req ckalkan.SignWSSERequest) ([]byte, error)
	GetCertFromXML(xml []byte, signID int) ([]byte, error)
	GetSigAlgFromXML(xml []byte) (string, error)
	X509ExportCertificateFromStore(alias string, format ckalkan.CertFormat) ([]byte, error)
	X509CertificateGetInfo(cert []byte, prop ckalkan.CertProp) ([]byte, error)
	ZipConVerify(zipFile string, flags ckalkan.Flag) (string, error)
	GetCertFromZipFile(zipFile string, flags ckalkan.Flag, signID int) ([]byte, error)
	LoadKeyStore(ckalkan.Store, string, string, string) error
	X509LoadCertificateFromBuffer([]byte, ckalkan.CertFormat) error
	X509LoadCertificateFromFile(string, ckalkan.CertType) error
	ZipConSign(ckalkan.ZipConSignRequest) error
	X509ValidateCertificate(ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error)
}

// nativeBackend retains trusted certificates for reload after LoadKeyStore.
// All methods run while the client call gate is held.
type nativeBackend struct {
	*nativeSession
	batch *callBatch
}

type nativeSession struct {
	sdk      nativeSDK
	pemCache atomic.Pointer[pemCacheEntry]
	trusted  []trustedCertificate
}

func newNativeBackend(sdk nativeSDK) *nativeBackend {
	return &nativeBackend{nativeSession: &nativeSession{sdk: sdk}}
}

// Only this call sees the collector. The session, including its atomic PEM
// cache and retained trust, is shared without copying or mutating the handle.
func (b *nativeBackend) withObservations(batch *callBatch) backend {
	return &nativeBackend{nativeSession: b.nativeSession, batch: batch}
}

func (c *config) validateLibraryPath() error {
	libraryPath, err := validateNativePathString("library path", c.libraryPath)
	if err != nil {
		if c.libraryPath == "" {
			return fmt.Errorf("%w: library path is required", ErrInvalidInput)
		}

		return err
	}

	if !filepath.IsAbs(libraryPath) {
		return fmt.Errorf("%w: absolute library path is required", ErrInvalidInput)
	}

	c.libraryPath = libraryPath

	return nil
}

func openNativeBackend(cfg config) (backend, error) {
	options := []ckalkan.Option{ckalkan.WithLibrary(cfg.libraryPath)}
	if cfg.maxOutputBufferSize > 0 {
		options = append(options, ckalkan.WithMaxBufferSize(cfg.maxOutputBufferSize))
	}

	sdk, err := ckalkan.New(options...)
	if err != nil {
		if errors.Is(err, ckalkan.ErrUnavailable) {
			return nil, ErrUnavailable
		}

		return nil, err
	}

	return newNativeBackend(sdk), nil
}

// The native SDK reports errors per call and has no terminal worker state.
func (*nativeBackend) Err() error { return nil }

func (*nativeBackend) NormalizeError(err error) error {
	return err
}

func (b *nativeBackend) Close() error {
	err := b.sdk.Close()
	b.trusted = nil
	b.pemCache.Store(nil)

	return err
}

func (b *nativeBackend) LoadKeyStore(_ context.Context, store KeyStore) error {
	storage, err := store.Type.native()
	if err != nil {
		return err
	}

	if err := b.sdk.LoadKeyStore(storage, store.Password, store.Path, store.Alias); err != nil {
		return err
	}

	// Restore trust under the same call gate, including after cancellation.
	return b.restoreTrustedCertificates()
}

// The native SDK reads paths itself and reuses them after changing keys.
func (*nativeBackend) PrepareTrust(_ context.Context, cert trustedCertificate) (trustedCertificate, error) {
	return cert, nil
}

func (b *nativeBackend) LoadTrustedCertificate(_ context.Context, cert trustedCertificate) error {
	if err := loadNativeTrustedCertificate(b.sdk, cert); err != nil {
		return err
	}

	b.rememberTrustedCertificate(cert)

	return nil
}

func (b *nativeBackend) SignZIP(_ context.Context, input zipSigningInput) error {
	return b.sdk.ZipConSign(ckalkan.ZipConSignRequest{
		Alias:    input.alias,
		FilePath: input.path,
		Name:     input.output.nativeName,
		OutDir:   input.output.outDir,
		Flags:    nativeTimeFlag(input.check),
	})
}

func nativeCheckTime(at time.Time) (int64, error) {
	if at.IsZero() {
		return 0, nil
	}

	if at.Unix() == 0 {
		return 0, fmt.Errorf("%w: native validation reserves Unix second zero for the default time", ErrInvalidInput)
	}

	return at.Unix(), nil
}

func (b *nativeBackend) ValidateCertificate(_ context.Context, input validationInput) (*CertificateValidation, error) {
	if input.mode == CertificateValidationOCSP && input.source != "" {
		endpoint, err := nativeOCSPEndpoint(input.source, input.policy)
		if err != nil {
			return nil, err
		}

		input.source = endpoint
	}

	if input.explicitDER {
		if err := validateCertificatePEMInputSize(len(input.certificate), input.maxSize); err != nil {
			return nil, err
		}

		input.certificate = encodeCertificatePEM(input.certificate)
	}

	seconds, err := nativeCheckTime(input.checkTime)
	if err != nil {
		return nil, err
	}

	mode, err := input.mode.native()
	if err != nil {
		return nil, err
	}

	flags := nativeTimeFlag(input.check)
	if input.returnOCSP {
		flags |= ckalkan.GetOCSPResponse
	}

	result, err := b.sdk.X509ValidateCertificate(ckalkan.ValidateCertificateRequest{
		Certificate: input.certificate, ValidationType: mode, ValidationPath: input.source,
		CheckTimeUnix: seconds, Flags: flags,
	})
	if err != nil {
		return nil, err
	}

	return &CertificateValidation{Info: result.Info, OCSPResponse: result.OCSPResponse}, nil
}

func (b *nativeBackend) trustSnapshot() []trustedCertificate {
	return slices.Clone(b.trusted)
}

func loadNativeTrustedCertificate(native nativeSDK, cert trustedCertificate) error {
	if cert.path != "" {
		role, err := cert.certType.native()
		if err != nil {
			return err
		}

		return native.X509LoadCertificateFromFile(cert.path, role)
	}

	format, err := cert.format.native()
	if err != nil {
		return err
	}

	return native.X509LoadCertificateFromBuffer(cert.data, format)
}

func (b *nativeBackend) rememberTrustedCertificate(cert trustedCertificate) {
	for _, previous := range b.trusted {
		if cert.path == previous.path && cert.certType == previous.certType &&
			cert.format == previous.format && bytes.Equal(cert.data, previous.data) {
			return
		}
	}

	cert.data = bytes.Clone(cert.data)
	b.trusted = append(b.trusted, cert)
}

func (b *nativeBackend) restoreTrustedCertificates() error {
	if len(b.trusted) == 0 {
		return nil
	}

	for index, cert := range b.trusted {
		if err := loadNativeTrustedCertificate(b.sdk, cert); err != nil {
			return fmt.Errorf("kalkan: key store loaded but restoring trusted certificate %d failed: %w", index+1, err)
		}
	}

	return nil
}

// The common client validates the enums before calling either backend.
func xmlSignatureFlags(mode XMLCanonicalization, check CertificateTimeCheck) ckalkan.Flag {
	flags := [...]ckalkan.Flag{
		XMLCanonicalizationInclusive:               ckalkan.XMLInclC14N,
		XMLCanonicalizationInclusiveWithComments:   ckalkan.XMLInclC14NComment,
		XMLCanonicalizationInclusive11:             ckalkan.XMLInclC14N11,
		XMLCanonicalizationInclusive11WithComments: ckalkan.XMLInclC14N11Comment,
		XMLCanonicalizationExclusive:               ckalkan.XMLExclC14N,
		XMLCanonicalizationExclusiveWithComments:   ckalkan.XMLExclC14NComment,
	}

	return flags[mode] | nativeTimeFlag(check)
}

func (b *nativeBackend) Init(context.Context) error                    { return b.sdk.Init() }
func (b *nativeBackend) SetTSAURL(_ context.Context, url string) error { return b.sdk.SetTSAURL(url) }

func (b *nativeBackend) SetProxy(_ context.Context, p Proxy) error { return b.sdk.SetProxy(p.native()) }

// All settings have been validated by the root client before dispatch.
func nativeTimeFlag(check CertificateTimeCheck) ckalkan.Flag {
	if check == SkipCertificateTimeCheck {
		return ckalkan.NoCheckCertTime
	}

	return 0
}

func nativeSource(in Source) ([]byte, ckalkan.Flag) {
	flags := inputFlag(in.encoding)
	if in.file {
		return []byte(in.path), flags | ckalkan.InFile
	}

	return in.data, flags
}

func nativeSigningFlags(format CMSOutputFormat, check CertificateTimeCheck, timestamp, certificate bool) ckalkan.Flag {
	output := [...]ckalkan.Flag{
		CMSOutputDER:    ckalkan.OutDER,
		CMSOutputBase64: ckalkan.OutBase64,
		CMSOutputPEM:    ckalkan.OutPEM,
	}[format]

	flags := ckalkan.SignCMS | output | nativeTimeFlag(check)
	if timestamp {
		flags |= ckalkan.WithTimestamp
	}

	if certificate {
		flags |= ckalkan.WithCert
	}

	return flags
}

func (b *nativeBackend) Hash(_ context.Context, req HashRequest) ([]byte, error) {
	algorithm, err := req.Algorithm.native()
	if err != nil {
		return nil, err
	}

	data, flags := nativeSource(req.Data)

	return b.sdk.HashData(algorithm, flags, data)
}

func (b *nativeBackend) SignHash(_ context.Context, req SignHashRequest) ([]byte, error) {
	flags := nativeSigningFlags(req.OutputFormat, req.CertificateTimeCheck, req.Timestamp, req.IncludeCertificate)
	return b.sdk.SignHash(req.Alias, flags, req.Digest)
}

func (b *nativeBackend) SignCMS(ctx context.Context, req preparedCMS) ([]byte, error) {
	if !req.ExistingSignature.isZero() {
		if err := cmsinput.Check(req.ExistingSignature.data, req.Data.data, req.Detached); err != nil {
			return nil, fmt.Errorf("%w: existing CMS: %w", ErrInvalidInput, err)
		}
	}

	// Detached SignedData has no payload to compare. Authenticate it against
	// the prepared bytes under the same session gate before entering SignData.
	if req.Detached && !req.ExistingSignature.isZero() {
		_, err := b.VerifyCMS(ctx, VerifyCMSRequest{
			Signature: req.ExistingSignature, Detached: true,
			Data: Bytes(req.Data.data), CertificateTimeCheck: req.CertificateTimeCheck,
		})
		if err != nil {
			return nil, fmt.Errorf("verify detached CMS before append: %w", err)
		}

		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}

	data, flags := nativeSource(req.Data)

	flags |= nativeSigningFlags(req.OutputFormat, req.CertificateTimeCheck, req.Timestamp, req.IncludeCertificate)
	if req.Detached {
		flags |= ckalkan.DetachedData
	}

	return b.sdk.SignData(ckalkan.SignDataRequest{
		Alias:     req.Alias,
		Flags:     flags,
		Data:      data,
		Signature: req.ExistingSignature.data,
	})
}

func (b *nativeBackend) VerifyCMS(_ context.Context, req VerifyCMSRequest) (*Verification, error) {
	sig, flags := nativeSource(req.Signature)

	flags |= ckalkan.SignCMS | nativeTimeFlag(req.CertificateTimeCheck)
	if req.Detached {
		flags |= ckalkan.DetachedData
	}

	if req.Data.encoding == EncodingBase64 {
		flags |= ckalkan.In2Base64
	}

	result, err := b.sdk.VerifyData(ckalkan.VerifyDataRequest{
		Alias:     req.Alias,
		Flags:     flags,
		Data:      req.Data.data,
		Signature: sig,
		CertID:    req.SignerID,
	})
	if err != nil {
		return nil, err
	}

	return &Verification{Info: result.VerifyInfo, Data: result.Data, SignerCert: result.Cert}, nil
}

func (b *nativeBackend) CMSTimestamp(_ context.Context, source Source) (time.Time, error) {
	return b.sdk.GetTimeFromSig(source.data, inputFlag(source.encoding), 0)
}

func (b *nativeBackend) SignXML(_ context.Context, req SignXMLRequest) ([]byte, error) {
	flags := xmlSignatureFlags(req.Canonicalization, req.CertificateTimeCheck)

	return b.sdk.SignXML(ckalkan.SignXMLRequest{
		Alias:           req.Alias,
		XML:             req.XML.data,
		Flags:           flags,
		SignNodeID:      req.SignNodeID,
		ParentSignNode:  req.ParentSignNode,
		ParentNamespace: req.ParentNamespace,
	})
}

func (b *nativeBackend) VerifyXML(_ context.Context, req VerifyXMLRequest) (string, error) {
	flags := xmlSignatureFlags(req.Canonicalization, req.CertificateTimeCheck)

	return b.sdk.VerifyXML(req.Alias, flags, req.XML.data)
}

func (b *nativeBackend) SignWSSE(_ context.Context, req SignWSSERequest) ([]byte, error) {
	flags := xmlSignatureFlags(req.Canonicalization, req.CertificateTimeCheck)

	return b.sdk.SignWSSE(ckalkan.SignWSSERequest{Alias: req.Alias, XML: req.XML.data, Flags: flags, SignNodeID: req.BodyID})
}

func (b *nativeBackend) XMLAlgorithm(_ context.Context, doc []byte) (string, error) {
	return b.sdk.GetSigAlgFromXML(doc)
}

func (b *nativeBackend) VerifyZIP(_ context.Context, req VerifyZIPRequest) (string, error) {
	return b.sdk.ZipConVerify(req.Path, nativeTimeFlag(req.CertificateTimeCheck))
}

func (b *nativeBackend) ZIPCertificate(_ context.Context, req ExtractZIPSignerCertificateRequest) ([]byte, error) {
	return b.sdk.GetCertFromZipFile(req.Path, nativeTimeFlag(req.CertificateTimeCheck), req.SignerID)
}

func inputFlag(encoding Encoding) ckalkan.Flag {
	switch encoding {
	case EncodingBase64:
		return ckalkan.InBase64
	case EncodingPEM:
		return ckalkan.InPEM
	case EncodingDER:
		return ckalkan.InDER
	default:
		return 0
	}
}

func (t KeyStoreType) native() (ckalkan.Store, error) {
	switch t {
	case PKCS12:
		return ckalkan.StorePKCS12, nil
	default:
		return 0, fmt.Errorf("%w: unknown key store type %d", ErrInvalidInput, t)
	}
}

func (t CertificateType) native() (ckalkan.CertType, error) {
	switch t {
	case CertificateCA:
		return ckalkan.CertCA, nil
	case CertificateIntermediate:
		return ckalkan.CertIntermediate, nil
	case CertificateUser:
		return ckalkan.CertUser, nil
	default:
		return 0, fmt.Errorf("%w: unknown certificate type %d", ErrInvalidInput, t)
	}
}

func (f CertificateFormat) native() (ckalkan.CertFormat, error) {
	switch f {
	case CertificateDER:
		return ckalkan.CertDER, nil
	case CertificatePEM:
		return ckalkan.CertPEM, nil
	case CertificateBase64:
		return ckalkan.CertB64, nil
	default:
		return 0, fmt.Errorf("%w: unknown certificate format %d", ErrInvalidInput, f)
	}
}

func (p Proxy) native() ckalkan.ProxyRequest {
	flags := ckalkan.ProxyOff
	if !p.Enabled {
		return ckalkan.ProxyRequest{Flags: flags}
	}

	flags = ckalkan.ProxyOn

	if p.User != "" || p.Password != "" {
		flags |= ckalkan.ProxyAuth
	}

	return ckalkan.ProxyRequest{
		Flags:    flags,
		Address:  strings.TrimSpace(p.Address),
		Port:     strings.TrimSpace(p.Port),
		User:     p.User,
		Password: p.Password,
	}
}

func (a HashAlgorithm) native() (ckalkan.HashAlgorithm, error) {
	name, _, err := digestInfo(a)
	return ckalkan.HashAlgorithm(name), err
}

func (m CertificateValidationMode) native() (ckalkan.ValidationType, error) {
	switch m {
	case CertificateValidationUnspecified:
		return 0, fmt.Errorf("%w: certificate validation mode is required", ErrInvalidInput)
	case CertificateValidationNone:
		return ckalkan.UseNothing, nil
	case CertificateValidationCRL:
		return ckalkan.UseCRL, nil
	case CertificateValidationOCSP:
		return ckalkan.UseOCSP, nil
	default:
		return 0, fmt.Errorf("%w: unknown certificate validation mode %d", ErrInvalidInput, m)
	}
}
