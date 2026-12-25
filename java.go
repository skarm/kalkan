package kalkan

import (
	"fmt"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/skarm/kalkan/internal/javakalkan"
)

// JavaError describes a failure reported by the Java provider. It does not
// contain a native KalkanCrypt status code; use errors.As to inspect it.
type JavaError = javakalkan.Error

var (
	// ErrJavaUnsupported identifies operations unsupported by the Java backend.
	ErrJavaUnsupported = javakalkan.ErrUnsupported
	// ErrJavaWorkerFailed means the Java session ended or its protocol failed.
	// Open a new client to create a new session after this error.
	ErrJavaWorkerFailed = javakalkan.ErrWorkerFailed
)

// WithJavaProvider selects the Kalkan Java provider instead of a native shared
// library. Path must be an absolute path to the vendor's provider JAR. Requires
// Java 17 or later. Each client owns one Java child process.
// Supports hashes, PKCS12, CMS, ZIP and certificate operations.
// XML/WS-Security operations additionally require WithJavaXMLLibraries.
// CMS verification checks revocation through OCSP by default and validates
// present RFC 3161 signature timestamps. See WithJavaRevocation for CRL/offline.
// It cannot be combined with WithLibraryPath. The vendor JAR is not bundled.
func WithJavaProvider(path string) Option {
	return func(c *config) { c.java.providerPath, c.java.providerSet = path, true }
}

// WithJavaExecutable sets the Java launcher used with WithJavaProvider.
// An empty value uses "java" from PATH. The embedded worker
// runs on Java 17 or later without a compiler.
func WithJavaExecutable(path string) Option {
	return func(c *config) { c.java.executable = path }
}

// WithJavaXMLLibraries enables Java XML/WS-Security signatures using the Kalkan
// XMLDSig adapter and Apache Santuario. Supply absolute paths to the adapter,
// xmlsec and its runtime dependencies. The provider-only backend remains usable
// without these optional JARs. Paths are copied when this option is created.
func WithJavaXMLLibraries(paths ...string) Option {
	owned := slices.Clone(paths)
	return func(c *config) { c.java.xmlLibraries = slices.Clone(owned) }
}

type javaConfig struct {
	providerPath string
	providerSet  bool
	executable   string
	xmlLibraries []string
	revocation   *javaRevocationConfig
	source       javakalkan.RevocationSource
}

type javaRevocationConfig struct {
	mode   CertificateValidationMode
	source string
}

// WithJavaRevocation selects revocation checking for Java CMS, XML and ZIP verification,
// including timestamp authority chains. The default is OCSP using WithOCSPURL.
// OCSP source is a responder URL; CRL source is a file, directory, or HTTP(S)
// URL. An empty CRL source selects the first HTTP(S) distribution point. Every non-root
// certificate needs a current, authenticated good status; unavailable, unknown,
// stale or invalid evidence fails verification. No network fallback is implicit.
// CertificateValidationNone explicitly disables revocation checking, but keeps
// signature, trust-chain and timestamp checks. It is intended for offline use.
// Requires WithJavaProvider; it does not change native backend behavior or the
// mode explicitly selected by a standalone ValidateCertificate request.
func WithJavaRevocation(mode CertificateValidationMode, source string) Option {
	return func(c *config) { c.java.revocation = &javaRevocationConfig{mode, source} }
}

func validateJavaJAR(field, path string) error {
	if !filepath.IsAbs(path) || !utf8.ValidString(path) || strings.ContainsAny(path, "\x00"+string(filepath.ListSeparator)) {
		return fmt.Errorf("%w: %s requires an absolute UTF-8 JAR path without NUL or classpath separators", ErrInvalidInput, field)
	}

	return nil
}

func (c *javaConfig) validate(maxOutputBufferSize int) error {
	if err := validateJavaJAR("Java provider", c.providerPath); err != nil {
		return err
	}

	for _, jar := range c.xmlLibraries {
		if err := validateJavaJAR("Java XML library", jar); err != nil {
			return err
		}
	}

	if err := rejectEmbeddedNUL("Java executable", c.executable); err != nil {
		return err
	}

	if maxOutputBufferSize > math.MaxInt32 {
		return fmt.Errorf("%w: Java output limit exceeds %d bytes", ErrInvalidInput, math.MaxInt32)
	}

	if c.revocation != nil {
		r := *c.revocation
		if err := r.mode.validate(); err != nil {
			return err
		}

		if err := rejectEmbeddedNUL("Java revocation source", r.source); err != nil {
			return err
		}

		if r.mode == CertificateValidationNone && r.source != "" {
			return fmt.Errorf("%w: revocation source requires CRL or OCSP mode", ErrInvalidInput)
		}
	}

	return nil
}

func javaEndpoint(raw string) (string, error) {
	value, err := javakalkan.NormalizeEndpoint(raw)
	if err != nil {
		return "", fmt.Errorf("%w: invalid Java HTTP endpoint", ErrInvalidInput)
	}

	return value, nil
}

func javaSource(mode CertificateValidationMode, raw string) (javakalkan.RevocationSource, error) {
	if raw == "" {
		return javakalkan.RevocationSource{}, nil
	}

	if mode == CertificateValidationCRL && !strings.Contains(raw, "://") {
		return javakalkan.RevocationSource{Path: raw}, nil
	}

	endpoint, err := javaEndpoint(raw)

	return javakalkan.RevocationSource{Endpoint: endpoint}, err
}

func (c *config) prepareJavaEndpoints() error {
	var err error

	c.tsaURL, err = javaEndpoint(c.tsaURL)
	if err != nil {
		return err
	}

	c.ocspURL, err = javaEndpoint(c.ocspURL)
	if err != nil {
		return err
	}

	if c.java.revocation == nil {
		c.java.revocation = &javaRevocationConfig{mode: CertificateValidationOCSP}
	}

	r := c.java.revocation
	if r.mode == CertificateValidationOCSP && r.source == "" {
		c.java.source = javakalkan.RevocationSource{Endpoint: c.ocspURL}
		return nil
	}

	c.java.source, err = javaSource(r.mode, r.source)

	return err
}

func (c *javaConfig) requireProvider() error {
	if len(c.xmlLibraries) != 0 {
		return fmt.Errorf("%w: WithJavaXMLLibraries requires WithJavaProvider", ErrInvalidInput)
	}

	if c.revocation != nil {
		return fmt.Errorf("%w: WithJavaRevocation requires WithJavaProvider", ErrInvalidInput)
	}

	if c.executable != "" {
		return fmt.Errorf("%w: WithJavaExecutable requires WithJavaProvider", ErrInvalidInput)
	}

	return nil
}
