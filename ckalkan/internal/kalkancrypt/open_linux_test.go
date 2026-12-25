//go:build linux && amd64 && cgo

package kalkancrypt_test

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	kalkancrypt "github.com/skarm/kalkan/ckalkan/internal/kalkancrypt"
)

func TestConcurrentOpenPreservesLoaderDiagnostics(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for i := range 8 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(dir, "missing-"+strconv.Itoa(i)+".so")
			for range 16 {
				ctx, err := kalkancrypt.Open(path)
				if err == nil {
					_ = ctx.Close()
					t.Fatal("opened missing library")
				}
				if !strings.Contains(err.Error(), path) {
					t.Fatalf("Open(%q) lost its loader diagnostic: %v", path, err)
				}
			}
		})
	}
}

func TestOpenReturnsErrorForMissingLibrary(t *testing.T) {
	ctx, err := kalkancrypt.Open(filepath.Join(t.TempDir(), "missing-libkalkancrypt.so"))
	if err == nil {
		if ctx != nil {
			_ = ctx.Close()
		}
		t.Fatal("Open unexpectedly succeeded for a missing library")
	}
	if ctx != nil {
		t.Fatalf("Open returned context %#v with error %v", ctx, err)
	}
}

func TestOpenReturnsErrorForLibraryWithoutFunctionList(t *testing.T) {
	libc, ok := firstExistingFile(
		"/lib/x86_64-linux-gnu/libc.so.6",
		"/usr/lib/x86_64-linux-gnu/libc.so.6",
		"/lib/aarch64-linux-gnu/libc.so.6",
		"/usr/lib/aarch64-linux-gnu/libc.so.6",
	)
	if !ok {
		t.Skip("no system libc shared library found")
	}

	ctx, err := kalkancrypt.Open(libc)
	if err == nil {
		if ctx != nil {
			_ = ctx.Close()
		}
		t.Fatal("Open unexpectedly succeeded for libc")
	}
	if ctx != nil {
		t.Fatalf("Open returned context %#v with error %v", ctx, err)
	}
	if !strings.Contains(err.Error(), "KC_GetFunctionList") {
		t.Fatalf("Open(%q) error = %v, want KC_GetFunctionList lookup failure", libc, err)
	}
}
