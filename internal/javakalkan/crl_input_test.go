package javakalkan

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLocalCRLBundleLimit(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"issuer.crl", "root.der"} {
		if err := os.WriteFile(filepath.Join(dir, name), append([]byte{0x30, 98}, bytes.Repeat([]byte{1}, 98)...), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := New(Config{MaxInputSize: 300}).WithContext(t.Context())
	if _, err := c.localCRLs(dir); !errors.Is(err, errEvidenceSize) {
		t.Fatalf("combined CRL limit = %v", err)
	}
	c.cfg.MaxInputSize = 1024
	bundle, err := c.localCRLs(dir)
	if err != nil || bytes.Count(bundle, []byte("BEGIN X509 CRL")) != 2 {
		t.Fatalf("CRL bundle = %q, %v", bundle, err)
	}
}

func TestCRLFramingConsumesEveryByte(t *testing.T) {
	der := []byte{0x30, 3, 2, 1, 10} // Last byte belongs to the DER value, not whitespace.
	block := []byte("-----BEGIN X509 CRL-----\nMAMCAQo=\n-----END X509 CRL-----\n")
	pair := bytes.Repeat(block, 2)
	for _, good := range [][]byte{pair, bytes.ReplaceAll(pair, []byte("\n"), []byte("\r\n")), bytes.Repeat(der, 2)} {
		got, err := appendCRLFile(nil, good, int64(len(pair)))
		if err != nil || !bytes.Equal(got, pair) {
			t.Fatalf("bundle %q, %v", got, err)
		}
		if _, err := appendCRLFile(nil, good, int64(len(pair)-1)); !errors.Is(err, errEvidenceSize) {
			t.Fatalf("limit: %v", err)
		}
	}
	for _, bad := range [][]byte{nil, append(bytes.Clone(der), 0), append(bytes.Clone(der), der[:4]...), append(bytes.Clone(block), []byte("junk")...), append([]byte("-----BEGIN X509 CRL-----\ninvalid\n"), block...), bytes.ReplaceAll(block, []byte("MAMCAQo="), []byte("MAMCAQowAwIBCg==")), bytes.ReplaceAll(block, []byte("X509 CRL"), []byte("CERTIFICATE"))} {
		if _, err := appendCRLFile(nil, bad, 1024); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("accepted malformed bundle %q: %v", bad, err)
		}
	}
}

func TestCRLFramingBeforeLaunch(t *testing.T) {
	op := testClient(t, "ok")
	op.cfg.RevocationMode = RevocationModeCRL
	op.cfg.RevocationSource = RevocationSource{Path: t.TempDir()}
	if err := op.Init(); !errors.Is(err, ErrInvalidInput) || op.cmd != nil || op.directory != "" {
		t.Fatalf("invalid local CRL reached launcher: %v", err)
	}
}
