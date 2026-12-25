package javakalkan

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

// Measures Go encoding overhead only, without starting the provider.
func BenchmarkBase64Output(b *testing.B) {
	for _, tc := range []struct {
		name string
		size int
	}{{"1KiB", 1 << 10}, {"1MiB", 1 << 20}} {
		b.Run(tc.name, func(b *testing.B) {
			data := bytes.Repeat([]byte{0xa5}, tc.size)
			operation := New(Config{MaxOutputSize: 4 << 20}).WithContext(b.Context())
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := operation.outputBytes("SignCMS", data, SignOptions{Output: Base64}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkWorkerStartup(b *testing.B) {
	provider := os.Getenv("KALKANCRYPT_JAVA_PROVIDER")
	if provider == "" {
		b.Skip("set KALKANCRYPT_JAVA_PROVIDER to benchmark JVM startup")
	}
	cfg := Config{
		ProviderPath:  provider,
		Executable:    os.Getenv("KALKANCRYPT_JAVA_EXECUTABLE"),
		XMLLibraries:  filepath.SplitList(os.Getenv("KALKANCRYPT_JAVA_XML_LIBRARIES")),
		MaxOutputSize: 64 << 20,
	}
	for b.Loop() {
		client := New(cfg)
		err := client.WithContext(b.Context()).Init()
		b.StopTimer()
		closeErr := client.Close()
		if err != nil {
			b.Fatal(err)
		}
		if closeErr != nil {
			b.Fatal(closeErr)
		}
		b.StartTimer()
	}
}

// Measure Go archive output independently of JVM startup and signing.
func BenchmarkZIPOutput(b *testing.B) {
	data := make([]byte, 8<<20)
	rand.Read(data)
	entries := map[string][]byte{"payload": data}
	path := filepath.Join(b.TempDir(), "output.zip")
	op := New(Config{}).WithContext(b.Context())
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	for b.Loop() {
		if err := op.writeZIP(path, entries); err != nil {
			b.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			b.Fatal(err)
		}
	}
}
