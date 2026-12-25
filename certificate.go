package kalkan

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

// KeyStoreType identifies a KalkanCrypt key storage provider.
type KeyStoreType int

const (
	// PKCS12 loads a file-system PKCS#12 container.
	PKCS12 KeyStoreType = iota
)

// KeyStore describes a private-key container to load into KalkanCrypt.
// Type defaults to [PKCS12].
// Path must identify a container and cannot be empty.
type KeyStore struct {
	// Type selects the storage provider.
	Type KeyStoreType
	// Path is the container file path.
	Path string
	// Password is the container password.
	Password string
	// Alias optionally selects a key alias inside the container.
	Alias string
}

// TrustedCertificate describes a certificate loaded into KalkanCrypt's trust
// store. Set either a nonempty Path or nonempty Data. A zero value is invalid.
type TrustedCertificate struct {
	// Data contains certificate bytes when Path is empty. Keep the bytes unchanged
	// until loading returns. After success the session owns the loaded certificate.
	Data []byte
	// Path supplies a certificate file. The native backend rereads it after each
	// successful LoadKeyStore, so it must remain available and unchanged there.
	// The Java backend retains the loaded certificate independently of keys.
	Path string
	// Type selects the CA, intermediate, or user certificate role for Path.
	// The client validates Type for both sources.
	// The SDK buffer function receives only Data and Format, without a role parameter.
	Type CertificateType
	// Format selects PEM, DER, or base64 bytes for Data.
	Format CertificateFormat
}

// CertificateType identifies a certificate role in KalkanCrypt's store.
type CertificateType int

const (
	// CertificateCA marks a root CA certificate.
	CertificateCA CertificateType = iota
	// CertificateIntermediate marks an intermediate CA certificate.
	CertificateIntermediate
	// CertificateUser marks a user certificate.
	CertificateUser
)

// CertificateFormat identifies certificate byte encoding.
type CertificateFormat int

const (
	// CertificateDER is DER binary certificate data.
	CertificateDER CertificateFormat = iota
	// CertificatePEM is PEM text certificate data.
	CertificatePEM
	// CertificateBase64 is base64 certificate data.
	CertificateBase64
)

// Proxy configures the backend HTTP proxy and the optional Go OCSP HTTP proxy.
// Its zero value disables proxy use; the remaining fields are ignored when
// Enabled is false.
type Proxy struct {
	// Enabled enables or disables proxy use.
	Enabled bool
	// Address is the proxy host or IP address.
	Address string
	// Port is the proxy port.
	Port string
	// User is the optional proxy username.
	User string
	// Password is the optional proxy password.
	Password string
}

func (p Proxy) validate() error {
	_, err := p.httpURL()
	return err
}

// Both HTTP transports use the same validated endpoint. Keep the original
// spelling in Proxy for the native SDK and the client configuration.
func (p Proxy) httpURL() (*url.URL, error) {
	if !p.Enabled {
		return nil, nil
	}

	address := strings.TrimSpace(p.Address)
	if address == "" {
		return nil, fmt.Errorf("%w: proxy address is empty", ErrInvalidInput)
	}

	if err := rejectEmbeddedNUL("proxy address", address); err != nil {
		return nil, err
	}

	if strings.ContainsAny(address, "[]:") {
		host := address
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			host = host[1 : len(host)-1]
		}

		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return nil, fmt.Errorf("%w: proxy address must be a host without a port", ErrInvalidInput)
		}

		address = host
	} else if strings.ContainsAny(address, "/@?#%\\") {
		return nil, fmt.Errorf("%w: proxy address", ErrInvalidInput)
	}

	if strings.ContainsFunc(address, unicode.IsSpace) {
		return nil, fmt.Errorf("%w: proxy address contains whitespace", ErrInvalidInput)
	}

	port := strings.TrimSpace(p.Port)
	if port == "" {
		return nil, fmt.Errorf("%w: proxy port is empty", ErrInvalidInput)
	}

	if err := rejectEmbeddedNUL("proxy port", port); err != nil {
		return nil, err
	}

	number, err := strconv.Atoi(port)
	if err != nil {
		return nil, fmt.Errorf("%w: proxy port must be a number: %w", ErrInvalidInput, err)
	}

	if number < 1 || number > 65535 {
		return nil, fmt.Errorf("%w: proxy port must be in range 1..65535", ErrInvalidInput)
	}

	if err := rejectEmbeddedNUL("proxy user", p.User); err != nil {
		return nil, err
	}

	if err := rejectEmbeddedNUL("proxy password", p.Password); err != nil {
		return nil, err
	}

	endpoint := &url.URL{Scheme: "http", Host: net.JoinHostPort(address, strconv.Itoa(number))}
	if p.User != "" || p.Password != "" {
		endpoint.User = url.UserPassword(p.User, p.Password)
	}

	return endpoint, nil
}

// LoadKeyStore loads a key container into the client session.
// After a successful native load, it restores all trusted certificates loaded
// through this client before allowing another operation to run. If restoration
// fails, the error reports partial success: the key store has already changed,
// and a later LoadKeyStore retries restoration from the retained certificates.
// The Java backend keeps its trust store intact and does not reread certificates.
// Callers using different key stores must externally synchronize the entire
// load-and-sign sequence; the client serializes individual calls only.
func (c *Client) LoadKeyStore(ctx context.Context, store KeyStore) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if store.Type != PKCS12 {
		return fmt.Errorf("%w: unknown key store type %d", ErrInvalidInput, store.Type)
	}

	path, err := validateNativePathString("key store path", store.Path)
	if err != nil {
		return err
	}

	if err := rejectEmbeddedNUL("key store password", store.Password); err != nil {
		return err
	}

	if err := rejectEmbeddedNUL("key store alias", store.Alias); err != nil {
		return err
	}

	return withBackend(c, ctx, "LoadKeyStore", func(session backend) error {
		store.Path = path
		return session.LoadKeyStore(ctx, store)
	})
}

// LoadTrustedCertificate adds a certificate to the session's trust store.
// Certificates stay trusted until Close, including across LoadKeyStore calls.
func (c *Client) LoadTrustedCertificate(ctx context.Context, cert TrustedCertificate) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	input, err := trustedInput(cert, c.configuredMaxInputSize())
	if err != nil {
		return err
	}

	return withBackend(c, ctx, "LoadTrustedCertificate", func(session backend) error {
		prepared, err := session.PrepareTrust(ctx, input)
		if err != nil {
			return err
		}

		return session.LoadTrustedCertificate(ctx, prepared)
	})
}

func trustedInput(cert TrustedCertificate, limit int64) (trustedCertificate, error) {
	if cert.Type < CertificateCA || cert.Type > CertificateUser {
		return trustedCertificate{}, fmt.Errorf("%w: unknown certificate type %d", ErrInvalidInput, cert.Type)
	}

	path := cert.Path
	if path != "" && len(cert.Data) != 0 {
		return trustedCertificate{}, fmt.Errorf("%w: trusted certificate must set either Path or Data, not both", ErrInvalidInput)
	}

	if path != "" {
		validatedPath, err := validateNativePathString("trusted certificate path", path)
		if err != nil {
			return trustedCertificate{}, err
		}

		return trustedCertificate{path: validatedPath, certType: cert.Type}, nil
	}

	if len(cert.Data) == 0 {
		return trustedCertificate{}, fmt.Errorf("%w: trusted certificate data is empty", ErrInvalidInput)
	}

	if cert.Format < CertificateDER || cert.Format > CertificateBase64 {
		return trustedCertificate{}, fmt.Errorf("%w: unknown certificate format %d", ErrInvalidInput, cert.Format)
	}

	if err := validateBytesSize(cert.Data, "trusted certificate data", limit); err != nil {
		return trustedCertificate{}, err
	}

	// Buffer inputs have no explicit role.
	return trustedCertificate{data: cert.Data, format: cert.Format}, nil
}

// SetProxy configures the backend and optional Go OCSP HTTP proxy for the open session.
func (c *Client) SetProxy(ctx context.Context, proxy Proxy) error {
	if ctx == nil {
		ctx = context.Background()
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := proxy.validate(); err != nil {
		return err
	}

	return withBackend(c, ctx, "SetProxy", func(ops backend) error {
		if err := ops.SetProxy(ctx, proxy); err != nil {
			return err
		}

		c.mu.Lock()
		c.config.proxy = proxy
		c.mu.Unlock()

		return nil
	})
}
