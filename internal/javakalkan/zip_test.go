package javakalkan

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/skarm/kalkan/ckalkan"
)

func TestZIPOutputLimitAndExclusiveCreation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "output.zip")
	entries := map[string][]byte{"payload": []byte("data")}
	op := New(Config{MaxInputSize: 64}).WithContext(t.Context())
	var limit *ckalkan.OutputBufferLimitError
	if err := op.writeZIP(path, entries); !errors.As(err, &limit) || limit.Limit != 64 || limit.Requested <= 64 {
		t.Fatalf("archive overhead = %v, want size limit", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial archive left behind: %v", err)
	}

	op.cfg.MaxInputSize = 4096
	if err := op.writeZIP(path, entries); err != nil {
		t.Fatal(err)
	}
	if err := op.writeZIP(path, entries); !errors.Is(err, os.ErrExist) {
		t.Fatalf("second write = %v, want existing destination", err)
	}
	read, err := op.zipEntries(path)
	if err != nil || !bytes.Equal(read.files["payload"], entries["payload"]) {
		t.Fatalf("original archive = %v, %v", read, err)
	}
}

func TestZIPDirectoryInputLimit(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a", "b"} {
		if err := os.WriteFile(filepath.Join(dir, name), make([]byte, 600), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	op := New(Config{MaxInputSize: 1024}).WithContext(t.Context())
	if _, err := op.zipSigningInputs(dir); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("oversized directory: %v", err)
	}
	op.cfg.MaxInputSize = 1200
	if _, err := op.zipSigningInputs(dir); err != nil {
		t.Fatalf("directory at input limit: %v", err)
	}
}

func TestZIPInputBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		files   []string
		payload []byte
		limit   int64
	}{
		{"duplicate", []string{"data", "data"}, []byte("data"), 4096},
		{"dotted I case alias", []string{"İ.txt", "i\u0307.txt"}, []byte("data"), 4096},
		{"repeated dot alias", []string{"İ\u0307.txt", "i\u0307.txt"}, []byte("data"), 4096},
		{"Greek case alias", []string{"Σ.txt", "ς.txt"}, []byte("data"), 4096},
		{"canonical alias", []string{"café", "cafe\u0301"}, []byte("data"), 4096},
		{"case alias", []string{"data", "DATA"}, []byte("data"), 4096},
		{"traversal", []string{"../data"}, []byte("data"), 4096},
		{"absolute path", []string{"/data"}, []byte("data"), 4096},
		{"backslash", []string{"a\\data"}, []byte("data"), 4096},
		{"decompression limit", []string{"data"}, bytes.Repeat([]byte("compressible"), 1000), 1024},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b bytes.Buffer
			w := zip.NewWriter(&b)
			for _, name := range tc.files {
				f, err := w.Create(name)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.Write(tc.payload); err != nil {
					t.Fatal(err)
				}
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "input.zip")
			if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			c := New(Config{MaxInputSize: tc.limit}).WithContext(t.Context())
			if _, err := c.zipEntries(path); err == nil {
				t.Fatal("unsafe archive accepted")
			}
		})
	}
	if os.PathSeparator == '\\' {
		t.Skip("symlink permissions are platform dependent on Windows")
	}
	directory := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(directory, "link.txt")); err != nil {
		t.Fatal(err)
	}
	c := New(Config{}).WithContext(t.Context())
	if _, err := c.zipSigningInputs(directory); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("directory symlink accepted: %v", err)
	}
}

func TestZIPDirectoryMetadataBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name      string
		payload   []byte
		wantError bool
	}{
		{"unsigned.txt", []byte("unsigned payload hidden by directory attributes"), true},
		{"empty.txt", nil, true},
		{"valid/", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var encoded bytes.Buffer
			writer := zip.NewWriter(&encoded)
			header := &zip.FileHeader{Name: tc.name, Method: zip.Store}
			header.SetMode(os.ModeDir | 0o755)
			file, err := writer.CreateHeader(header)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := file.Write(tc.payload); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "directory.zip")
			if err := os.WriteFile(path, encoded.Bytes(), 0o600); err != nil {
				t.Fatal(err)
			}
			c := New(Config{}).WithContext(t.Context())
			_, err = c.zipEntries(path)
			if (err != nil) != tc.wantError {
				t.Fatalf("directory metadata accepted=%t, want error=%t: %v", err == nil, tc.wantError, err)
			}
		})
	}
}

func TestNCAManifestRejectsAmbiguousXML(t *testing.T) {
	const signature = "META-INF/signature-test.cms"
	const valid = `<NCAManifest><SigReference URI="` + signature + `"/><DataObjectReference URI="data.txt"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>AA==</DigestValue></DataObjectReference></NCAManifest>`
	entries := map[string][]byte{zipManifestPath: []byte(valid), signature: {1}, "data.txt": {1}}
	if _, err := parseNCAManifest(entries); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, old, new string }{
		{"namespaced signature", `<SigReference `, `<other:SigReference xmlns:other="urn:other" `},
		{"duplicate URI", `URI="` + signature + `"`, `URI="META-INF/signature-other.cms" URI="` + signature + `"`},
		{"duplicate digest method", `<DigestMethod `, `<DigestMethod Algorithm="unknown"/><DigestMethod `},
		{"duplicate digest value", `<DigestValue>`, `<DigestValue>wrong</DigestValue><DigestValue>`},
		{"unknown child", `</NCAManifest>`, `<Unknown/></NCAManifest>`},
		{"DTD", `<NCAManifest>`, `<!DOCTYPE NCAManifest><NCAManifest>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entries[zipManifestPath] = []byte(strings.Replace(valid, tc.old, tc.new, 1))
			if _, err := parseNCAManifest(entries); err == nil {
				t.Fatal("ambiguous or unsupported manifest accepted")
			}
		})
	}
}

func TestZIPLocalHeaders(t *testing.T) {
	for _, method := range []uint16{zip.Store, zip.Deflate} {
		var encoded bytes.Buffer
		writer := zip.NewWriter(&encoded)
		file, err := writer.CreateHeader(&zip.FileHeader{Name: "safe.txt", Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("signed payload")); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		for _, fault := range []string{"valid", "name", "flags", "method", "CRC", "size", "prefix"} {
			t.Run(fault, func(t *testing.T) {
				data := bytes.Clone(encoded.Bytes())
				switch fault {
				case "name":
					copy(data[30:], "../a.txt")
				case "flags":
					data[6] ^= 1
				case "method":
					data[8] ^= 1
				case "CRC":
					data[14] ^= 1
				case "size":
					data[18] ^= 1
				case "prefix":
					data = append([]byte("unlisted prefix"), data...)
				}
				path := filepath.Join(t.TempDir(), "input.zip")
				if err := os.WriteFile(path, data, 0o600); err != nil {
					t.Fatal(err)
				}
				c := New(Config{}).WithContext(t.Context())
				_, err := c.zipEntries(path)
				if (err == nil) != (fault == "valid") {
					t.Fatalf("local header fault %s: %v", fault, err)
				}
			})
		}
	}
}

func TestZIP64LocalSizes(t *testing.T) {
	data := []byte("bounded ZIP64 payload")
	extra := make([]byte, 20)
	binary.LittleEndian.PutUint16(extra, 1)
	binary.LittleEndian.PutUint16(extra[2:], 16)
	binary.LittleEndian.PutUint64(extra[4:], uint64(len(data)))
	binary.LittleEndian.PutUint64(extra[12:], uint64(len(data)))
	var encoded bytes.Buffer
	writer := zip.NewWriter(&encoded)
	file, err := writer.CreateRaw(&zip.FileHeader{Name: "payload", Method: zip.Store, CRC32: crc32.ChecksumIEEE(data), CompressedSize64: uint64(len(data)), UncompressedSize64: uint64(len(data)), Extra: extra})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	// Force the local header to obtain its two sizes from the ZIP64 extra.
	valid := bytes.Clone(encoded.Bytes())
	binary.LittleEndian.PutUint32(valid[18:], 0xffffffff)
	binary.LittleEndian.PutUint32(valid[22:], 0xffffffff)
	for _, corrupt := range []bool{false, true} {
		input := bytes.Clone(valid)
		if corrupt {
			input[30+len("payload")+4] ^= 1
		}
		path := filepath.Join(t.TempDir(), "zip64.zip")
		if err := os.WriteFile(path, input, 0o600); err != nil {
			t.Fatal(err)
		}
		c := New(Config{}).WithContext(t.Context())
		entries, err := c.zipEntries(path)
		if corrupt {
			if err == nil {
				t.Fatal("inconsistent ZIP64 local size accepted")
			}
		} else if err != nil || !bytes.Equal(entries.files["payload"], data) {
			t.Fatalf("bounded ZIP64 rejected: %v", err)
		}
	}
}

func TestZIPRejectsUnrepresentableXMLNames(t *testing.T) {
	for _, name := range []string{"bad\x01name", "bad\xffname", "bad\uffffname", "bad\ufffename"} {
		if safeZIPName(name) {
			t.Errorf("accepted name %q which cannot round-trip in XML", name)
		}
	}
}

func TestDirectoryInputsPreserveSymlinkParents(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"actual/sub", "actual/input", "input"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "actual", "sub"), link); err != nil {
		t.Skip(err)
	}
	for name, data := range map[string]string{"actual/input/list.crl": "0\x03\x02\x01\x01", "input/list.crl": "0\x03\x02\x01\x02"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	op := New(Config{}).WithContext(t.Context())
	for _, suffix := range []string{"", "/", "/.", "//././"} {
		if _, err := op.zipSigningInputs(link + suffix); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("root link suffix %q: %v", suffix, err)
		}
	}
	source := link + "/../input"
	// Windows resolves ".." before following the link. Let the OS resolve
	// the original path without filepath.Join cleaning it first.
	want, err := os.ReadFile(source + "/list.crl")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := op.zipSigningInputs(source)
	if err != nil || !bytes.Equal(entries.files["list.crl"], want) {
		t.Fatalf("ZIP inputs %v, %v", entries, err)
	}
	bundle, err := op.localCRLs(source)
	if err != nil || !bytes.Contains(bundle, []byte(base64.StdEncoding.EncodeToString(want))) {
		t.Fatalf("CRL bundle %q, %v", bundle, err)
	}
}

func TestZIPRejectsLiteralListPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("pipe is not a Windows file name character")
	}
	dir := t.TempDir()
	input := filepath.Join(dir, "first")
	for _, name := range []string{input, input + "|", input + "|second"} {
		if err := os.WriteFile(name, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	op := New(Config{}).WithContext(t.Context())
	for _, name := range []string{input + "|", input + "|second"} {
		if _, err := op.zipSigningInputs(name); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("ambiguous %q: %v", name, err)
		}
	}
}

func TestZIPFileDirectoryCollisions(t *testing.T) {
	op := New(Config{}).WithContext(t.Context())
	for _, tc := range []struct {
		first, second string
		valid         bool
	}{
		{"doc", "doc/sub", false}, {"DOC/sub", "doc", false}, {"doc/", "doc/sub", true}, {"doc/sub", "doc/", true}, {"doc", "docs/sub", true},
	} {
		var buf bytes.Buffer
		writer := zip.NewWriter(&buf)
		for _, name := range []string{tc.first, tc.second} {
			if _, err := writer.Create(name); err != nil {
				t.Fatal(err)
			}
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "input.zip")
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := op.zipEntries(path)
		if tc.valid && err != nil || !tc.valid && !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%q, %q: %v", tc.first, tc.second, err)
		}
	}
}

func TestZIPContentsMetadataAndLimits(t *testing.T) {
	z := newZIPContents(16)
	if err := z.add("META-İNF", []byte("a"), false); err != nil {
		t.Fatal(err)
	}
	if err := z.validatePayloads(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("reserved payload: %v", err)
	}
	if _, err := z.signed([]byte("m"), "META-INF/signature-a.cms", []byte("s")); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("generated conflict: %v", err)
	}
	z = newZIPContents(3)
	if err := z.add("payload", []byte("a"), false); err != nil {
		t.Fatal(err)
	}
	signed, err := z.signed([]byte("m"), "META-INF/signature-a.cms", []byte("s"))
	if err != nil || signed.remaining() != 0 {
		t.Fatalf("exact size: %v", err)
	}
	var limit *ckalkan.OutputBufferLimitError
	if _, err := signed.signed([]byte("m"), "META-INF/signature-a.cms", []byte("ss")); !errors.As(err, &limit) || limit.Requested != 4 || limit.Limit != 3 {
		t.Fatalf("replacement limit: %v", err)
	}
}

func TestZIPListPreservesFileSemantics(t *testing.T) {
	op := New(Config{}).WithContext(t.Context())
	dir := t.TempDir()
	path := filepath.Join(dir, "input.zip")
	if err := op.writeZIP(path, map[string][]byte{"inner.txt": []byte("payload")}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path + "|", path + "|" + other + "|"} {
		entries, err := op.zipSigningInputs(name)
		if err != nil || !bytes.Equal(entries.files["input.zip"], raw) {
			t.Fatalf("list %s: %v", name, err)
		}
	}
	entries, err := op.zipSigningInputs(path)
	if err != nil || string(entries.files["inner.txt"]) != "payload" {
		t.Fatalf("archive: %v", err)
	}
	for _, name := range []string{dir + "|", other + "||", "|" + other, other + "||" + path} {
		if _, err := op.zipSigningInputs(name); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestZIPEntryErrorCategories(t *testing.T) {
	op := New(Config{}).WithContext(t.Context())
	path := filepath.Join(t.TempDir(), "archive.zip")
	if _, err := op.zipEntries(path); !errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing file: %v", err)
	}
	if err := op.writeZIP(path, map[string][]byte{"file": []byte("document")}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := op.WithContext(ctx).zipEntries(path); !errors.Is(err, context.Canceled) || errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cancellation: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	offset, err := r.File[0].DataOffset()
	if err != nil {
		t.Fatal(err)
	}
	data[offset] = 0xff // Reserved DEFLATE block type.
	if err = os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if result, err := op.zipEntries(path); result != nil || !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("corrupt stream: %v", err)
	}
}

func TestZIPAppendRejectsUnchangedCMS(t *testing.T) {
	c := testClient(t, "unchanged-cms")
	if err := c.Init(); err != nil {
		t.Fatal(err)
	}
	input, output := filepath.Join(t.TempDir(), "one.zip"), filepath.Join(t.TempDir(), "two.zip")
	entries := newZIPContents(c.evidenceLimit())
	if err := entries.add("document", []byte("payload"), false); err != nil {
		t.Fatal(err)
	}
	manifest, name, err := c.newZIPManifest(entries)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile("../../testdata/cms/individual_detached.der")
	if err != nil {
		t.Fatal(err)
	}
	signed, err := entries.signed(manifest, name, sig)
	if err != nil {
		t.Fatal(err)
	}
	if err = c.writeZIP(input, signed.files); err != nil {
		t.Fatal(err)
	}
	if err = c.SignZIP(input, output, "", true); !errors.Is(err, ErrWorkerFailed) || !errors.Is(c.Err(), ErrWorkerFailed) {
		t.Fatalf("unchanged ZIP signature: %v", err)
	}
	if _, err = os.Stat(output); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected output: %v", err)
	}
}
