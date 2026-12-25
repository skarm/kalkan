//go:build !(linux && amd64 && cgo) && !(windows && amd64)

package kalkan

import (
	"errors"
	"testing"
)

func TestOpenNativeUnavailable(t *testing.T) {
	client, err := Open(t.Context(), WithLibraryPath(testLibraryPath()))
	if client != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Open = %v, %v, want nil and ErrUnavailable", client, err)
	}
}
