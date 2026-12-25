package javakalkan

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/skarm/kalkan/ckalkan"
)

// A child test process stands in for Java to exercise broken pipes, malformed
// responses and cancellation without depending on an installed vendor SDK.
func TestMain(m *testing.M) {
	if mode := os.Getenv("KALKAN_JAVA_TEST_WORKER"); mode != "" {
		runTestWorker(mode)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func runTestWorker(mode string) {
	write := func(status int32, fields ...[]byte) {
		_ = binary.Write(os.Stdout, binary.BigEndian, status)
		_ = binary.Write(os.Stdout, binary.BigEndian, int32(len(fields)))
		for _, field := range fields {
			_ = binary.Write(os.Stdout, binary.BigEndian, int32(len(field)))
			_, _ = os.Stdout.Write(field)
		}
	}
	for {
		var opcode, count int32
		if binary.Read(os.Stdin, binary.BigEndian, &opcode) != nil {
			return
		}
		if binary.Read(os.Stdin, binary.BigEndian, &count) != nil {
			return
		}
		args := make([][]byte, count)
		for i := range count {
			var size int32
			if binary.Read(os.Stdin, binary.BigEndian, &size) != nil {
				return
			}
			args[i] = make([]byte, size)
			if _, err := io.ReadFull(os.Stdin, args[i]); err != nil {
				return
			}
		}
		if mode == "exit-init" {
			return
		}
		if opcode == 0 {
			write(0, []byte(wireVersion))
			continue
		}
		if opcode == 10 {
			write(0)
			continue
		}
		if opcode == 100 {
			if string(args[0]) == "ok" {
				write(0, args[1], nil)
			} else {
				write(3, args[1])
			}
			continue
		}
		switch mode {
		case "stderr":
			info, err := os.Stderr.Stat()
			if err != nil || info.Mode()&os.ModeNamedPipe != 0 {
				write(wireCryptoError, []byte("worker stderr is not redirected directly to the null device"))
				continue
			}
			write(wireSuccess, make([]byte, 32))
		case "unexpected-ocsp":
			write(wireSuccess, []byte("OK"), []byte{1})
		case "missing-ocsp":
			write(wireSuccess, []byte("OK"), nil)
		case "unchanged-cms":
			switch opcode {
			case wireHashCode:
				// The same placeholder digest is used when creating and reading the ZIP.
				write(wireSuccess, make([]byte, 32))
			case wireSignCMSCode:
				write(wireSuccess, args[6])
			default:
				write(wireUnsupported, []byte("unexpected operation"))
			}
		case "wrong-payload":
			write(wireSuccess, []byte("different payload"), nil, []byte("OK"))
		case "empty-dsig":
			write(wireSuccess, []byte(`<x><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"/></x>`), []byte("0"), []byte("0"))
		case "unsigned-xml":
			write(wireSuccess, []byte("<doc/>"), []byte("0"), []byte("0"))
		case "bad-ocsp":
			write(wireSuccess, []byte("OK"), []byte{1})
		case "bad-signer":
			write(wireSuccess, nil, []byte{1}, []byte("OK"))
		case "bad-xml":
			write(wireSuccess, []byte{1}, []byte("0"), []byte("0"))
		case "bad-cms", "bad-hash-signature", "bad-export", "bad-cms-cert", "bad-xml-cert":
			write(wireSuccess, []byte{1})
		case "missing-signer":
			write(wireSuccess, nil, nil, []byte("OK"))
		case "bad-text", "short-hash":
			write(wireSuccess, []byte{0xff})
		case "bad-error":
			write(wireCryptoError, []byte{0xff})
		case "bad-callback":
			write(wireFetchRequest, []byte("GET"), []byte{0xff}, nil)
		case "empty-list-item", "empty-signature":
			write(wireSuccess, nil)
		case "network", "bad-get", "bad-method":
			method := map[string]string{"network": "POST", "bad-get": "GET", "bad-method": "PUT"}[mode]
			write(wireFetchRequest, []byte(method), []byte(os.Getenv("KALKAN_JAVA_TEST_URL")), []byte("OCSP request"))
		case "hang":
			// The parent must terminate this blocked process when ctx expires.
			time.Sleep(time.Minute)
		case "oversized":
			write(4, []byte("10000"))
			mode = "ok"
		case "crypto-error":
			write(3, []byte("signature rejected"))
			mode = "ok"
		case "truncated":
			_ = binary.Write(os.Stdout, binary.BigEndian, int32(0))
			_ = binary.Write(os.Stdout, binary.BigEndian, int32(1))
			_ = binary.Write(os.Stdout, binary.BigEndian, int32(100))
			_, _ = os.Stdout.Write([]byte("short"))
			return
		default:
			write(0, make([]byte, 32))
		}
	}
}

func testClient(t *testing.T, mode string) *Operation {
	t.Helper()
	t.Setenv("KALKAN_JAVA_TEST_WORKER", mode)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	provider := filepath.Join(t.TempDir(), "provider.jar")
	if err := os.WriteFile(provider, []byte("test provider"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := New(Config{ProviderPath: provider, Executable: executable, MaxOutputSize: 4096}).WithContext(t.Context())
	t.Cleanup(func() {
		if err := c.Close(); err != nil {
			t.Error(err)
		}
		if c.directory != "" {
			if _, err := os.Stat(c.directory); !os.IsNotExist(err) {
				t.Errorf("worker directory still exists: %v", err)
			}
		}
	})
	return c
}

func TestWorkerStderrDoesNotRequirePipeDrain(t *testing.T) {
	c := testClient(t, "stderr")
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.HashData(SHA256, Input{}); err != nil {
		t.Fatal(err)
	}
}

func TestCanceledOperationTerminatesSession(t *testing.T) {
	c := testClient(t, "hang")
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	c = c.WithContext(ctx)
	_, err := c.HashData(SHA256, Input{Data: []byte("payload")})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Hash = %v, want deadline", err)
	}
	c = c.WithContext(context.Background())
	_, err = c.HashData(SHA256, Input{})
	if !errors.Is(err, ErrWorkerFailed) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("reuse = %v, want failed worker without previous deadline", err)
	}
	if err := c.SetProxy(nil); !errors.Is(err, ErrWorkerFailed) {
		t.Fatalf("SetProxy after termination = %v, want failed worker", err)
	}
	select {
	case <-c.exited:
	case <-time.After(5 * time.Second):
		t.Fatal("worker was not reaped")
	}
}

func TestWorkerSigningContract(t *testing.T) {
	req := wireSignCMS{Alias: "alias", Detached: true, IncludeCertificate: false, SkipTime: true, Timestamp: false}.request()
	if req.opcode != 3 || len(req.fields) != 8 || string(req.fields[2]) != "1" || string(req.fields[3]) != "0" || string(req.fields[4]) != "1" || string(req.fields[5]) != "0" {
		t.Fatalf("unexpected signing contract: %+v", req)
	}
}

func TestCanceledContextDoesNotLeakBetweenOperations(t *testing.T) {
	operation := testClient(t, "ok")
	if err := operation.Init(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := operation.WithContext(ctx).HashData(SHA256, Input{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled operation = %v", err)
	}
	// Cancellation before IPC leaves the session and other operations usable.
	if digest, err := operation.HashData(SHA256, Input{}); err != nil || len(digest) != 32 {
		t.Fatalf("independent operation = %x, %v", digest, err)
	}
}

func TestOperationErrorsPreserveSession(t *testing.T) {
	for _, mode := range []string{"oversized", "crypto-error"} {
		t.Run(mode, func(t *testing.T) {
			c := testClient(t, mode)
			if err := c.Init(); err != nil {
				t.Fatal(err)
			}
			_, err := c.HashData(SHA256, Input{})
			if err == nil || errors.Is(err, ErrWorkerFailed) {
				t.Fatalf("operation = %v, want recoverable error", err)
			}
			if mode == "oversized" {
				var limit *ckalkan.OutputBufferLimitError
				if !errors.As(err, &limit) || limit.Requested != 10000 || limit.Limit != 4096 {
					t.Fatalf("limit error = %#v, %v", limit, err)
				}
			}
			if digest, err := c.HashData(SHA256, Input{}); err != nil || len(digest) != 32 {
				t.Fatalf("recovery = %x, %v", digest, err)
			}
		})
	}
}

func TestUnexpectedExitAndTruncatedResponse(t *testing.T) {
	for _, mode := range []string{"exit-init", "truncated"} {
		t.Run(mode, func(t *testing.T) {
			c := testClient(t, mode)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			c = c.WithContext(ctx)
			err := c.Init()
			if mode == "truncated" {
				if err != nil {
					t.Fatal(err)
				}
				_, err = c.HashData(SHA256, Input{})
			}
			if !errors.Is(err, ErrWorkerFailed) || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("failure = %v, want immediate worker failure", err)
			}
		})
	}
}

func TestCancellationClosesReaderWithWriterStillOpen(t *testing.T) {
	request, input, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = request.Close(); _ = input.Close() })
	output, retainedWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = output.Close(); _ = retainedWriter.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	c := New(Config{MaxOutputSize: 4096}).WithContext(t.Context())
	c = c.WithContext(ctx)
	c.input, c.output, c.reader = input, output, bufio.NewReader(output)
	done := make(chan error, 1)
	go func() {
		_, err := c.HashData(SHA256, Input{})
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Hash = %v, want deadline", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation waits for a writer retained outside the worker")
	}
}

func TestMalformedWorkerResultsEndSession(t *testing.T) {
	for _, mode := range []string{
		"bad-text", "bad-error", "bad-callback", "missing-signer", "short-hash",
		"empty-list-item", "empty-signature", "bad-cms", "bad-hash-signature", "bad-xml", "unsigned-xml", "empty-dsig", "wrong-payload",
		"bad-export", "bad-cms-cert", "bad-xml-cert", "unexpected-ocsp", "missing-ocsp", "bad-ocsp", "bad-signer",
	} {
		t.Run(mode, func(t *testing.T) {
			c := testClient(t, mode)
			if err := c.Init(); err != nil {
				t.Fatal(err)
			}
			var err error
			switch mode {
			case "bad-cms":
				_, err = c.SignCMS(SignRequest{})
			case "bad-hash-signature":
				_, err = c.SignHash(SignOptions{}, make([]byte, 32))
			case "wrong-payload":
				sig, readErr := os.ReadFile("../../testdata/cms/individual_attached.der")
				if readErr != nil {
					t.Fatal(readErr)
				}
				_, err = c.VerifyCMS(VerifyRequest{Signature: Input{Data: sig}})
			case "bad-xml", "unsigned-xml", "empty-dsig":
				_, err = c.SignXML(XMLRequest{})
			case "bad-export":
				_, err = c.ExportCertificate()
			case "bad-cms-cert":
				_, err = c.CMSCertificates(Input{})
			case "bad-xml-cert":
				_, err = c.XMLCertificates(nil)
			case "unexpected-ocsp":
				_, err = c.ValidateCertificate(ValidationRequest{Mode: RevocationModeNone})
			case "missing-ocsp", "bad-ocsp":
				_, err = c.ValidateCertificate(ValidationRequest{Mode: RevocationModeOCSP, ReturnOCSP: true})
			case "missing-signer", "bad-signer":
				_, err = c.VerifyCMS(VerifyRequest{SignerID: 1})
			case "bad-text":
				_, err = c.VerifyXML(XMLRequest{})
			case "empty-list-item":
				_, err = c.CMSCertificates(Input{})
			case "empty-signature":
				_, err = c.SignCMS(SignRequest{})
			default:
				_, err = c.HashData(SHA256, Input{})
			}
			if !errors.Is(err, ErrWorkerFailed) || !errors.Is(c.Err(), ErrWorkerFailed) {
				t.Fatalf("call=%v, session=%v", err, c.Err())
			}
		})
	}
}

func TestWorkerPreservesTemporaryDirectoryThroughSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows resolves parent components before symlinks")
	}
	c := testClient(t, "ok")
	root := t.TempDir()
	target := filepath.Join(root, "actual", "child")
	if err := os.MkdirAll(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", link+"/..")
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "actual", filepath.Base(c.directory), "worker.jar")); err != nil {
		t.Fatal(err)
	}
}

func TestTemporaryClasspathSeparator(t *testing.T) {
	c := testClient(t, "ok")
	dir := filepath.Join(t.TempDir(), "time"+string(os.PathListSeparator)+"day")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	if err := c.Init(); !errors.Is(err, ErrInvalidInput) || c.cmd != nil || c.directory != "" {
		t.Fatalf("worker initialized with invalid temporary path: %v", err)
	}
}

func TestXMLReplyBindsSignatureToRequestedNode(t *testing.T) {
	const doc = `<x Id="body"><Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="c"/><SignatureMethod Algorithm="s"/><Reference URI="#body"><DigestMethod Algorithm="d"/><DigestValue>YQ==</DigestValue></Reference></SignedInfo><SignatureValue>Yg==</SignatureValue></Signature></x>`
	valid := func(data string) bool {
		return signedXML(XMLRequest{XML: []byte(`<x Id="body"/>`), SignNodeID: "body"}, wireSignXMLReply{XML: []byte(data), Previous: "0", Inserted: "0"}, false)
	}
	for _, attr := range []string{`ID="body"`, `id="body"`, `xml:id="body"`, `xmlns:w="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" w:Id="body"`} {
		if !valid(strings.Replace(doc, `Id="body"`, attr, 1)) {
			t.Errorf("valid ID rejected %s", attr)
		}
	}
	if !valid(doc) {
		t.Fatal("valid shape rejected")
	}
	for _, bad := range []string{
		strings.Replace(doc, "#body", "#other", 1),
		strings.Replace(doc, `Id="body"`, `Id="other"`, 1),
		strings.Replace(doc, `Id="body"`, `Id="body" ID="body"`, 1),
		strings.Replace(doc, `Id="body"`, `Id="body" Id="other"`, 1),
		strings.Replace(doc, `Id="body"`, `xmlns:w="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" xmlns:v="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" w:Id="body" v:Id="other"`, 1),
		strings.Replace(doc, `</x>`, `<other xml:id="body"/></x>`, 1),
		strings.Replace(doc, `URI="#body"`, `xmlns:x="urn:custom" x:URI="#body"`, 1),
		strings.Replace(doc, `URI="#body"`, `URI="#other" URI="#body"`, 1),
		strings.Replace(doc, `URI="#body"`, `xmlns:x="urn:custom" x:URI="#other" URI="#body"`, 1),
		strings.Replace(doc, `Algorithm="d"`, `xmlns:x="urn:custom" x:Algorithm="x" Algorithm="d"`, 1),
		strings.Replace(doc, `Id="body"`, `xmlns:p="urn:custom" p:Id="body"`, 1),
		strings.Replace(doc, `Algorithm="d"`, `xmlns:x="urn:custom" x:Algorithm="d"`, 1),
		strings.Replace(doc, `Algorithm="c"`, `Algorithm="a" Algorithm="c"`, 1),
		strings.Replace(doc, "<SignatureValue>Yg==</SignatureValue>", "", 1),
		strings.Replace(doc, "YQ==", "", 1),
		strings.Replace(doc, "Yg==", "!", 1),
		strings.Replace(doc, "<DigestMethod Algorithm=\"d\"/>", "", 1),
		strings.ReplaceAll(doc, "SignedInfo", "Other"),
		strings.ReplaceAll(doc, "Reference", "Other"),
		strings.Replace(doc, "</Signature>", "<SignatureValue>YQ==</SignatureValue></Signature>", 1),
		doc + doc,
	} {
		if valid(bad) {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestXMLReplyAppendContract(t *testing.T) {
	const sig = `<Signature xmlns="http://www.w3.org/2000/09/xmldsig#"><SignedInfo><CanonicalizationMethod Algorithm="c"/><SignatureMethod Algorithm="s"/><Reference URI="#body"><DigestMethod Algorithm="d"/><DigestValue>YQ==</DigestValue></Reference></SignedInfo><SignatureValue>Yg==</SignatureValue></Signature>`
	const root = `<root xmlns:p="urn:slot" Id="body">`
	const old = root + `<p:slot/>` + sig + `</root>`
	fresh := strings.Replace(sig, "Yg==", "Yw==", 1)
	doc := root + `<p:slot>` + fresh + `</p:slot>` + sig + `</root>`
	req := XMLRequest{XML: []byte(old), SignNodeID: "body", ParentSignNode: "p:slot", ParentNamespace: "urn:slot"}
	reply := wireSignXMLReply{XML: []byte(doc), Previous: "1", Inserted: "0"}
	if !signedXML(req, reply, false) {
		t.Fatal("valid insertion before the old signature rejected")
	}
	for _, tc := range []struct{ name, xml, previous, inserted string }{
		{"unchanged", old, "1", "0"},
		{"stale-count", doc, "0", "0"},
		{"missing", strings.Replace(doc, fresh, "", 1), "1", "0"},
		{"wrong-index", doc, "1", "1"},
		{"invalid-index", doc, "1", "-1"},
		{"oversized-count", doc, "64", "0"},
		{"invalid-count", doc, "x", "0"},
		{"old-matches-new-does-not", strings.Replace(doc, "#body", "#other", 1), "1", "0"},
		{"changed-old", strings.Replace(doc, sig, fresh, 1), "1", "0"},
		{"wrong-parent", strings.ReplaceAll(doc, "p:slot", "p:other"), "1", "0"},
		{"wrong-namespace", strings.Replace(doc, "urn:slot", "urn:other", 1), "1", "0"},
		{"nested", strings.Replace(doc, "</Signature>", "<KeyInfo>"+sig+"</KeyInfo></Signature>", 1), "1", "0"},
		{"extra", strings.Replace(doc, "</root>", sig+"</root>", 1), "1", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(Config{}).WithContext(t.Context())
			out, err := c.decodeSignedXML(req, wireSignXMLReply{XML: []byte(tc.xml), Previous: tc.previous, Inserted: tc.inserted}, false)
			if out != nil || !errors.Is(err, ErrWorkerFailed) || !errors.Is(c.Err(), ErrWorkerFailed) {
				t.Fatalf("out=%v error=%v session=%v", out, err, c.Err())
			}
		})
	}
}

func TestUnchangedCMSReplyEndsSession(t *testing.T) {
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile("../../testdata/cms/individual_" + name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	attached, detached, data := read("attached.der"), read("detached.der"), read("document.txt")
	for _, req := range []SignRequest{{Existing: attached, Data: Input{Data: data}}, {Data: Input{Data: attached, Encoding: DER}}, {Existing: detached, Data: Input{Data: data}, Detached: true}} {
		c := testClient(t, "unchanged-cms")
		if err := c.Init(); err != nil {
			t.Fatal(err)
		}
		out, err := c.SignCMS(req)
		if out != nil || !errors.Is(err, ErrWorkerFailed) || !errors.Is(c.Err(), ErrWorkerFailed) {
			t.Errorf("unchanged CMS returned %d bytes: %v session=%v", len(out), err, c.Err())
		}
	}
}

func TestWorkerExitInterruptsReadWithInheritedWriter(t *testing.T) {
	request, input, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer request.Close()
	defer input.Close()
	output, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	defer writer.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c := New(Config{MaxOutputSize: 4096}).WithContext(ctx)
	c.input, c.output, c.reader = input, output, bufio.NewReader(output)
	c.exited = make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := c.HashData(SHA256, Input{})
		done <- err
	}()

	// The launcher exits after reading the request, while a descendant
	// still holds the response pipe open.
	var first [1]byte
	if _, err := io.ReadFull(request, first[:]); err != nil {
		t.Fatal(err)
	}
	close(c.exited)
	if err := <-done; !errors.Is(err, ErrWorkerFailed) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Hash after worker exit = %v, want worker failure before deadline", err)
	}
}

func TestWorkerExitPreservesCompletedProviderError(t *testing.T) {
	c := New(Config{}).WithContext(t.Context())
	done := make(chan workerReply, 1)
	provider := &Error{Code: wireCryptoError, Message: "provider initialization failed"}
	done <- workerReply{err: provider}

	result, err := c.interruptExchange(done)
	if err != nil || !errors.Is(result.err, provider) || !errors.Is(c.Err(), ErrWorkerFailed) {
		t.Fatalf("exchange error = %v, reply = %v, session = %v", err, result.err, c.Err())
	}
}
