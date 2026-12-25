package javakalkan

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPEMInputRequiresExactlyOneBlock(t *testing.T) {
	want := []byte("payload")
	valid := pem.EncodeToMemory(&pem.Block{Type: "CMS", Bytes: want})
	for _, data := range [][]byte{valid, append([]byte(" \n\t"), valid...)} {
		got, err := decodeSinglePEM(data)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("single PEM block = %q, %v", got, err)
		}
	}
	for _, data := range [][]byte{
		append([]byte("junk\n"), valid...),
		append([]byte("-----BEGIN CMS-----\ninvalid*\n-----END CMS-----\n"), valid...),
		bytes.Repeat(valid, 2),
		append(bytes.Clone(valid), []byte("trailing junk")...),
	} {
		if got, err := decodeSinglePEM(data); !errors.Is(err, ErrInvalidInput) || got != nil {
			t.Errorf("ambiguous PEM decoded as %q, %v", got, err)
		}
	}
}

func TestFileInputBoundsBeforeBuffering(t *testing.T) {
	c := New(Config{MaxInputSize: 32}).WithContext(t.Context())
	path := filepath.Join(t.TempDir(), "input")
	if err := os.WriteFile(path, bytes.Repeat([]byte{1}, 33), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, read := range []func(string) ([]byte, error){c.readFile, c.readEvidenceFile} {
		if _, err := read(path); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("file bound=%v", err)
		}
	}
	if _, err := c.readFile(filepath.Dir(path)); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("directory input=%v", err)
	}
}

func TestPEMOutputBoundary(t *testing.T) {
	for _, size := range []int{0, 1, 47, 48, 49, 96, 1024} {
		data := make([]byte, size)
		expected := pem.EncodeToMemory(&pem.Block{Type: "CMS", Bytes: data})
		op := New(Config{MaxOutputSize: len(expected)}).WithContext(t.Context())
		got, err := op.outputBytes("SignCMS", data, SignOptions{Output: PEM})
		if err != nil || !bytes.Equal(got, expected) {
			t.Fatalf("size %d: %v", size, err)
		}
		op.cfg.MaxOutputSize--
		if _, err := op.outputBytes("SignCMS", data, SignOptions{Output: PEM}); err == nil {
			t.Fatalf("accepted oversized PEM for %d", size)
		}
	}
}
