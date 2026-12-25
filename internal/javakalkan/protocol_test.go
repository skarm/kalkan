package javakalkan

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Exercise the actual generated request masks against an independent reading
// of the schema. Adding an operation without a test binding fails this test.
func TestProtocolReplyContracts(t *testing.T) {
	requests := []request{
		wireInit{}.request(), wireHash{}.request(), wireLoadKeyStore{}.request(),
		wireSignCMS{}.request(), wireVerifyCMS{}.request(), wireSignHash{}.request(),
		wireGetCertFromCMS{}.request(), wireLoadTrustedCertificate{}.request(), wireExportCertificate{}.request(),
		wireConfigureRevocation{}.request(), wireValidateCertificate{}.request(), wireSetTSAURL{}.request(),
		wireGetTimeFromSig{}.request(), wireSignXML{}.request(), wireVerifyXML{}.request(),
		wireSignWSSE{}.request(), wireGetCertFromXML{}.request(), wireGetSigAlgFromXML{}.request(),
	}
	schema, err := os.ReadFile("worker/protocol.txt")
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, row := range strings.Split(string(schema), "\n") {
		left, right, ok := strings.Cut(row, "->")
		right, _, _ = strings.Cut(right, "|")
		if !ok {
			continue
		}
		in := strings.Fields(left)
		if in[0] == "callback" {
			continue
		}
		code, err := strconv.Atoi(in[0])
		if err != nil || seen >= len(requests) {
			t.Fatalf("missing request binding for %s", row)
		}
		req := requests[seen]
		seen++
		if req.name != in[1] || int(req.opcode) != code || len(req.fields) != len(in)-2 {
			t.Fatalf("binding disagrees with %s", row)
		}
		t.Run(req.name, func(t *testing.T) { checkReplyContract(t, req, strings.Fields(right)) })
	}
	if seen != len(requests) {
		t.Fatal("obsolete request binding")
	}
}

func checkReplyContract(t *testing.T, req request, spec []string) {
	t.Helper()
	valid := make([][]byte, len(spec))
	for i := range valid {
		valid[i] = []byte("ok")
	}
	check := func(name string, values [][]byte, wantFailure bool) {
		t.Helper()
		c := New(Config{MaxOutputSize: 256}).WithContext(t.Context())
		file, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		c.input = file
		defer c.Close()
		var frame bytes.Buffer
		write := func(v int) {
			if err := binary.Write(&frame, binary.BigEndian, int32(v)); err != nil {
				t.Fatal(err)
			}
		}
		write(wireSuccess)
		write(len(values))
		for _, v := range values {
			write(len(v))
			frame.Write(v)
		}
		c.reader = bufio.NewReader(&frame)
		_, err = c.call(req)
		if (err != nil) != wantFailure || errors.Is(err, ErrWorkerFailed) != wantFailure || errors.Is(c.Err(), ErrWorkerFailed) != wantFailure {
			t.Fatalf("%s: call=%v session=%v wantFailure=%t", name, err, c.Err(), wantFailure)
		}
	}
	check("valid frame", valid, false)
	if len(spec) > 0 {
		check("missing field", valid[1:], true)
	}
	if len(spec) == 1 && strings.HasSuffix(spec[0], ":list") {
		maxList := bytes.Fields(bytes.Repeat([]byte("x "), wireMaxCertificates))
		check("list boundary", maxList, false)
		check("excessive list", append(maxList, []byte("x")), true)
	} else {
		check("extra field", append(valid, []byte("x")), true)
	}
	for i, field := range spec {
		values := append([][]byte(nil), valid...)
		values[i] = nil
		check("empty "+field, values, !strings.HasSuffix(field, "?"))
		values[i] = []byte{0xff}
		check("non-UTF8 "+field, values, strings.HasSuffix(field, ":text"))
	}
}

// Exercise the embedded worker with deliberately malformed host replies.
// This test-only hook lets the external SDK tests supply their generated PKI.
func CheckCallbackReplies(t *testing.T, root, intermediate, leaf []byte) {
	t.Helper()
	for _, tc := range []struct {
		name   string
		opcode int32
		fields [][]byte
	}{
		{"opcode", wireHashCode, [][]byte{[]byte(FetchStatusOK), nil}},
		{"status", wireFetchResponse, [][]byte{[]byte("unknown"), nil}},
		{"error payload", wireFetchResponse, [][]byte{[]byte(FetchStatusPolicy), []byte("unexpected")}},
		{"field count", wireFetchResponse, [][]byte{[]byte(FetchStatusOK)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(Config{ProviderPath: os.Getenv("KALKANCRYPT_JAVA_PROVIDER"), Executable: os.Getenv("KALKANCRYPT_JAVA_EXECUTABLE"), MaxOutputSize: 1 << 20}).WithContext(t.Context())
			defer c.Close()
			if err := c.Init(); err != nil {
				t.Fatal(err)
			}
			if err := c.LoadTrustedDER(root, TrustRoleRoot); err != nil {
				t.Fatal(err)
			}
			if err := c.LoadTrustedDER(intermediate, TrustRoleIntermediate); err != nil {
				t.Fatal(err)
			}
			req := wireValidateCertificate{Mode: RevocationModeOCSP, Certificate: leaf, Source: "http://unused.invalid"}.request()
			if err := c.writeFrame(req.opcode, req.fields); err != nil {
				t.Fatal(err)
			}
			if code, _, err := c.readFrame(req.outputs); err != nil || code != wireFetchRequest {
				t.Fatalf("expected callback: %d %v", code, err)
			}
			if err := c.writeFrame(tc.opcode, tc.fields); err != nil {
				t.Fatal(err)
			}
			select {
			case <-c.exited:
			case <-time.After(5 * time.Second):
				t.Fatal("worker survived malformed reply")
			}
			if _, err := c.reader.ReadByte(); !errors.Is(err, io.EOF) {
				t.Fatalf("unexpected operation reply: %v", err)
			}
		})
	}
}
