package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedWorkerMatchesSources(t *testing.T) {
	sources, err := filepath.Glob("src/kalkan/worker/*.java")
	if err != nil {
		t.Fatal(err)
	}
	inputs := append([]string{"protocol.txt", "../wire_generated.go"}, sources...)
	digest := sha256.New()
	for _, name := range inputs {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		digest.Write(data)
	}
	digest.Write(archive)
	want, err := os.ReadFile("worker.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(digest.Sum(nil)) != strings.TrimSpace(string(want)) {
		t.Fatal("worker sources or bindings changed: run make java-worker")
	}
}
