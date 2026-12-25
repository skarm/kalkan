// Package worker embeds the Java worker. The caller supplies the provider JARs.
package worker

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
)

//go:generate python3 build.py

//go:embed worker.jar
var archive []byte

// Prepare materializes only the compiled worker in a private session directory.
func Prepare(directory string) (string, error) {
	path := filepath.Join(directory, "worker.jar")
	if err := os.WriteFile(path, archive, 0o600); err != nil {
		return "", fmt.Errorf("prepare Java worker: %w", err)
	}

	return path, nil
}
