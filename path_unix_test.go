//go:build darwin || linux

package kalkan

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/skarm/kalkan/ckalkan"
)

func TestCMSFileInputLimitDoesNotDependOnStatSize(t *testing.T) {
	for _, limit := range []int64{3, 4} {
		name := "over limit"
		if limit == 4 {
			name = "exact limit"
		}
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cms.fifo")
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			type result struct {
				data []byte
				err  error
			}
			done := make(chan result, 1)
			go func() {
				data, err := readCMSInputFile(t.Context(), path, limit, false)
				done <- result{data: data, err: err}
			}()
			writer, err := os.OpenFile(path, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			if _, err := writer.Write([]byte("ABCD")); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			got := awaitTestEvent(t, done, "CMS FIFO read")
			if limit == 3 {
				if !errors.Is(got.err, ErrInvalidInput) || got.data != nil {
					t.Fatalf("oversized CMS = %q, %v; want rejected input", got.data, got.err)
				}
			} else if got.err != nil || string(got.data) != "ABCD" {
				t.Fatalf("CMS = %q, %v; want ABCD", got.data, got.err)
			}
		})
	}
}

func TestCMSFileReadCancellationDiscardsPartialInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cms.fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		data, err := readCMSInputFile(ctx, path, 0, false)
		if len(data) != 0 {
			t.Error("canceled file read returned partial CMS data")
		}
		done <- err
	}()
	writer, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.Write(bytes.Repeat([]byte("x"), 64<<10)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := awaitTestEvent(t, done, "canceled CMS read"); !errors.Is(err, context.Canceled) {
		t.Fatalf("file read error = %v, want context cancellation", err)
	}
}

func TestSignCMSAppendRejectsEncodedFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "payload.fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	client := &Client{session: newNativeBackend(&fakeSDK{})}
	_, err := client.SignCMS(t.Context(), SignCMSRequest{
		Data: File(path).WithEncoding(EncodingBase64), ExistingSignature: DER([]byte("existing")),
	})
	if !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("encoded FIFO append = %v, want ErrInvalidInput", err)
	}
}

func TestVerifyZIPPassesFIFOInputToNative(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "source.zip")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	assertVerifyZIPReceivesPath(t, fifoPath)
}

func TestVerifyZIPPassesSymlinkSourceToNative(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target.zip")
	if err := os.WriteFile(targetPath, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "source.zip")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}

	assertVerifyZIPReceivesPath(t, linkPath)
}

func TestExtractZIPSignerCertificatePassesFIFOToNative(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "source.zip")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	assertExtractZIPSignerCertificateReceivesPath(t, fifoPath)
}

func TestExtractZIPSignerCertificatePassesSymlinkToNative(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target.zip")
	if err := os.WriteFile(targetPath, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "source.zip")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}

	assertExtractZIPSignerCertificateReceivesPath(t, linkPath)
}

func TestSignZIPOutputThroughSymlinkParent(t *testing.T) {
	for _, mode := range []string{"direct", "atomic"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "actual", "sub")
			if err := os.MkdirAll(target, 0o700); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, "link")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			native := &fakeSDK{zipConSignFunc: func(req ckalkan.ZipConSignRequest) error {
				return os.WriteFile(req.OutDir+"/"+req.Name+".zip", []byte("signed"), 0o600)
			}}
			client := &Client{session: newNativeBackend(native), config: runtimeConfig{atomicZIPOutput: mode == "atomic"}}
			result, err := client.SignZIP(t.Context(), SignZIPRequest{
				InputPath: t.TempDir(), OutputPath: link + "/../signed.ZIP",
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{result.Path, filepath.Join(dir, "actual", "signed.zip")} {
				if data, err := os.ReadFile(path); err != nil || string(data) != "signed" {
					t.Fatalf("read %q = %q, %v", path, data, err)
				}
			}
			if _, err := os.Lstat(filepath.Join(dir, "signed.zip")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("unexpected output in lexical parent: %v", err)
			}
		})
	}
}

func TestSignZIPPassesFIFOInputToNative(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "source.zip")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	assertSignZIPReceivesInputPath(t, fifoPath, filepath.Join(dir, "signed.zip"))
}

func TestSignZIPPassesSymlinkInputToNative(t *testing.T) {
	dir := t.TempDir()
	targetPath := filepath.Join(dir, "target.zip")
	if err := os.WriteFile(targetPath, []byte("zip"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "source.zip")
	if err := os.Symlink(targetPath, linkPath); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}

	assertSignZIPReceivesInputPath(t, linkPath, filepath.Join(dir, "signed.zip"))
}

func assertVerifyZIPReceivesPath(t *testing.T, path string) {
	t.Helper()

	var calls int
	native := &fakeSDK{
		zipConVerifyFunc: func(zipFile string, flags ckalkan.Flag) (string, error) {
			calls++
			if zipFile != path {
				t.Fatalf("zip path = %q, want %q", zipFile, path)
			}
			return "Checking zip - OK", nil
		},
		getCertFromZipFileFunc: func(string, ckalkan.Flag, int) ([]byte, error) {
			t.Error("VerifyZIP called native GetCertFromZipFile")
			return nil, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	if _, err := client.VerifyZIP(context.Background(), VerifyZIPRequest{Path: path}); err != nil {
		t.Fatalf("VerifyZIP returned error: %v", err)
	}
	if calls != 1 {
		t.Fatalf("native ZipConVerify calls = %d, want 1", calls)
	}
}

func assertExtractZIPSignerCertificateReceivesPath(t *testing.T, path string) {
	t.Helper()

	var called bool
	native := &fakeSDK{
		getCertFromZipFileFunc: func(zipFile string, flags ckalkan.Flag, signID int) ([]byte, error) {
			called = true
			if zipFile != path {
				t.Fatalf("zip path = %q, want %q", zipFile, path)
			}
			return []byte("zip-cert"), nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	if _, err := client.ExtractZIPSignerCertificate(context.Background(), ExtractZIPSignerCertificateRequest{Path: path}); err != nil {
		t.Fatalf("ExtractZIPSignerCertificate returned error: %v", err)
	}
	if !called {
		t.Fatal("ExtractZIPSignerCertificate did not call native")
	}
}

func assertSignZIPReceivesInputPath(t *testing.T, inputPath, outputPath string) {
	t.Helper()

	var called bool
	native := &fakeSDK{
		zipConSignFunc: func(req ckalkan.ZipConSignRequest) error {
			called = true
			if req.FilePath != inputPath {
				t.Fatalf("input path = %q, want %q", req.FilePath, inputPath)
			}
			return os.WriteFile(outputPath, []byte("zip"), 0o600)
		},
	}
	client := &Client{session: newNativeBackend(native)}

	if _, err := client.SignZIP(context.Background(), SignZIPRequest{
		InputPath:  inputPath,
		OutputPath: outputPath,
	}); err != nil {
		t.Fatalf("SignZIP returned error: %v", err)
	}
	if !called {
		t.Fatal("SignZIP did not call native")
	}
}

func TestSignZIPRejectsExistingDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	outputPath := filepath.Join(dir, "signed.zip")
	if err := os.Symlink(filepath.Join(dir, "missing-target.zip"), outputPath); err != nil {
		t.Fatalf("Symlink failed: %v", err)
	}

	native := &fakeSDK{
		zipConSignFunc: func(req ckalkan.ZipConSignRequest) error {
			t.Error("SignZIP called native ZipConSign for a pre-existing dangling symlink output")
			return nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	_, err := client.SignZIP(context.Background(), SignZIPRequest{
		InputPath:  filepath.Join(dir, "payload.txt"),
		OutputPath: outputPath,
	})
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("SignZIP error = %v, want existing output rejection", err)
	}
}

func TestLoadKeyStorePassesFIFOPathToNative(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "key.p12")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	native := &fakeSDK{
		loadKeyStoreFunc: func(storage ckalkan.Store, password, container, alias string) error {
			if container != fifoPath {
				t.Fatalf("container = %q, want %q", container, fifoPath)
			}
			return nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	err := client.LoadKeyStore(context.Background(), KeyStore{
		Type: PKCS12,
		Path: fifoPath,
	})
	if err != nil {
		t.Fatalf("LoadKeyStore returned error: %v", err)
	}
}

func TestLoadTrustedCertificatePassesFIFOPathToNative(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "ca.pem")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	native := &fakeSDK{
		loadCertFileFunc: func(path string, certType ckalkan.CertType) error {
			if path != fifoPath {
				t.Fatalf("path = %q, want %q", path, fifoPath)
			}
			return nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	err := client.LoadTrustedCertificate(context.Background(), TrustedCertificate{
		Path: fifoPath,
		Type: CertificateCA,
	})
	if err != nil {
		t.Fatalf("LoadTrustedCertificate returned error: %v", err)
	}
}

func TestValidateCertificatePassesCRLFIFOPathToNative(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "cert.crl")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo failed: %v", err)
	}

	native := &fakeSDK{
		validateCertificateFunc: func(req ckalkan.ValidateCertificateRequest) (ckalkan.ValidateCertificateResult, error) {
			if req.ValidationPath != fifoPath {
				t.Fatalf("RevocationSource = %q, want %q", req.ValidationPath, fifoPath)
			}
			return ckalkan.ValidateCertificateResult{Info: "ok"}, nil
		},
	}
	client := &Client{session: newNativeBackend(native)}

	_, err := client.ValidateCertificate(context.Background(), ValidateCertificateRequest{
		Certificate:      Bytes([]byte("cert")),
		Mode:             CertificateValidationCRL,
		RevocationSource: fifoPath,
	})
	if err != nil {
		t.Fatalf("ValidateCertificate returned error: %v", err)
	}
}
