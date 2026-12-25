package javakalkan

import (
	"crypto/x509"
	"errors"
	"testing"
)

func TestCertificateReplyDecodedOnce(t *testing.T) {
	op := New(Config{}).WithContext(t.Context())
	calls := 0
	parsed, err := op.decodeCertificates([][]byte{{1}, {2}}, func(der []byte) (*x509.Certificate, error) {
		calls++
		return &x509.Certificate{Raw: der}, nil
	})
	if err != nil || calls != 2 || len(parsed) != 2 || parsed[0].Raw[0] != 1 || parsed[1].Raw[0] != 2 {
		t.Fatalf("calls=%d certificates=%d err=%v", calls, len(parsed), err)
	}
}

func TestCertificateReplyFailureScope(t *testing.T) {
	op := New(Config{}).WithContext(t.Context())
	if _, err := op.certificates([]byte{0x30, 0x01}); !errors.Is(err, ErrWorkerFailed) || !errors.Is(op.Err(), ErrWorkerFailed) {
		t.Fatalf("broken frame: %v, session: %v", err, op.Err())
	}
}
