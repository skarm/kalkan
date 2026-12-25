package ckalkan

import (
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skarm/kalkan/ckalkan/internal/kalkancrypt"
)

func TestNewRequiresExplicitLibrary(t *testing.T) {
	if _, err := New(); !errors.Is(err, ErrNoLibrary) {
		t.Fatalf("New without library returned %v, want ErrNoLibrary", err)
	}
}

func TestNewRejectsEmbeddedNULInLibraryBeforeLoader(t *testing.T) {
	if _, err := New(WithLibrary("/tmp/lib.so\x00suffix")); err == nil || !strings.Contains(err.Error(), "NUL") {
		t.Fatalf("New with embedded NUL library returned %v, want NUL rejection", err)
	}
}

func TestNewDoesNotApplyPublicLibraryPathPolicy(t *testing.T) {
	c, err := New(WithLibrary("ckalkan-test-missing-library.so"))
	if err == nil {
		_ = c.Close()
		t.Fatal("New unexpectedly loaded a relative test library")
	}
	if strings.Contains(err.Error(), "absolute library path") {
		t.Fatalf("New error = %v, want loader error without root absolute-path policy", err)
	}
}

func TestFinalizeClearsErrorAndCallsNativeFinalize(t *testing.T) {
	var clearCalls int
	var finalizeCalls int
	ctx := &fakeNativeContext{
		clearErrorFunc: func() {
			clearCalls++
		},
		finalizeFunc: func() {
			finalizeCalls++
		},
	}

	cli := &Client{ctx: ctx, config: defaultConfig()}
	if err := cli.Finalize(); err != nil {
		t.Fatalf("Finalize failed: %v", err)
	}
	if clearCalls != 1 {
		t.Fatalf("ClearError calls = %d, want 1", clearCalls)
	}
	if finalizeCalls != 1 {
		t.Fatalf("Finalize calls = %d, want 1", finalizeCalls)
	}
}

func TestXMLFinalizeClearsErrorAndCallsNativeXMLFinalize(t *testing.T) {
	var clearCalls int
	var finalizeCalls int
	ctx := &fakeNativeContext{
		clearErrorFunc: func() {
			clearCalls++
		},
		xmlFinalizeFunc: func() {
			finalizeCalls++
		},
	}

	cli := &Client{ctx: ctx, config: defaultConfig()}
	if err := cli.XMLFinalize(); err != nil {
		t.Fatalf("XMLFinalize failed: %v", err)
	}
	if clearCalls != 1 {
		t.Fatalf("ClearError calls = %d, want 1", clearCalls)
	}
	if finalizeCalls != 1 {
		t.Fatalf("XMLFinalize calls = %d, want 1", finalizeCalls)
	}
}

func TestCloseFinalizesOnceInOrder(t *testing.T) {
	var calls []string
	cli := &Client{ctx: &fakeNativeContext{
		xmlFinalizeFunc: func() { calls = append(calls, "XMLFinalize") },
		finalizeFunc:    func() { calls = append(calls, "Finalize") },
		closeFunc: func() error {
			calls = append(calls, "Close")
			return nil
		},
	}}
	for range 2 {
		if err := cli.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(calls, ","); got != "XMLFinalize,Finalize,Close" {
		t.Fatalf("cleanup order = %q", got)
	}
	if err := cli.Init(); !errors.Is(err, ErrClosed) && !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Init after Close = %v", err)
	}
}

func TestClosePoisonsProcessOnNativeCloseError(t *testing.T) {
	closeErr := errors.New("dlclose failed")

	process.mu.Lock()
	previousActive := process.active
	previousPoisoned := process.poisoned
	process.active = true
	process.poisoned = false
	process.mu.Unlock()

	defer func() {
		process.mu.Lock()
		process.active = previousActive
		process.poisoned = previousPoisoned
		process.mu.Unlock()
	}()

	cli := &Client{
		ctx: &fakeNativeContext{
			closeFunc: func() error {
				return closeErr
			},
		},
		config:   defaultConfig(),
		ownsSlot: true,
	}

	err := cli.Close()
	if !errors.Is(err, closeErr) {
		t.Fatalf("Close error = %v, want wrapped close error", err)
	}

	if err := cli.Close(); err != nil {
		t.Fatalf("second Close after failure = %v", err)
	}

	process.mu.Lock()
	active := process.active
	poisoned := process.poisoned
	process.mu.Unlock()

	if !active {
		t.Fatal("process.active was cleared after failed native close")
	}
	if !poisoned {
		t.Fatal("process was not marked poisoned after failed native close")
	}

	_, err = New(WithLibrary(filepath.Join(t.TempDir(), "missing.so")))
	if !errors.Is(err, ErrPoisoned) {
		t.Fatalf("New after failed Close error = %v, want ErrPoisoned", err)
	}
}

func TestClosedClientMethodsReturnErrClosed(t *testing.T) {
	if !kalkancrypt.Available() {
		t.Skip("ErrClosed is observable only when the native loader is available")
	}

	cli := &Client{ctx: &fakeNativeContext{}}
	if err := cli.Close(); err != nil {
		t.Fatal(err)
	}

	if err := cli.Init(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Init on closed client = %v, want ErrClosed", err)
	}
	if _, err := cli.HashData(SHA256, 0, []byte("abc")); !errors.Is(err, ErrClosed) {
		t.Fatalf("HashData on closed client = %v, want ErrClosed", err)
	}
	if _, err := cli.VerifyData(VerifyDataRequest{Flags: SignCMS}); !errors.Is(err, ErrClosed) {
		t.Fatalf("VerifyData on closed client = %v, want ErrClosed", err)
	}
}

func TestUnsupportedBuildReturnsUnavailable(t *testing.T) {
	if kalkancrypt.Available() {
		t.Skip("test is for builds without a native KalkanCrypt loader")
	}

	if _, err := New(); !errors.Is(err, ErrNoLibrary) {
		t.Fatalf("New without library returned %v, want ErrNoLibrary", err)
	}

	if _, err := New(WithLibrary(filepath.Join(t.TempDir(), "missing.so"))); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("New with library on unsupported build returned %v, want ErrUnavailable", err)
	}

	var cli Client
	if err := cli.Init(); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("method on unsupported build returned %v, want ErrUnavailable", err)
	}
}

func TestUnavailableErrorsArePlatformNeutral(t *testing.T) {
	for _, err := range []error{ErrUnavailable, kalkancrypt.ErrUnavailable} {
		if strings.Contains(strings.ToLower(err.Error()), "linux") {
			t.Fatalf("unavailable error hard-codes Linux: %q", err)
		}
	}
}

func TestSerializesConcurrentCalls(t *testing.T) {
	ctx := &fakeNativeContext{}
	var mu sync.Mutex
	var active int
	var maxActive int
	ctx.hashDataFunc = func(kalkancrypt.HashDataCall) (kalkancrypt.BufferResult, error) {
		mu.Lock()
		active++
		if active > maxActive {
			maxActive = active
		}
		mu.Unlock()

		time.Sleep(time.Millisecond)

		mu.Lock()
		active--
		mu.Unlock()
		return kalkancrypt.BufferResult{Code: uint64(ErrorOK), Data: []byte("ok"), OutLen: 2}, nil
	}

	cli := &Client{ctx: ctx, config: defaultConfig()}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := cli.HashData(SHA256, 0, []byte("abc")); err != nil {
				t.Errorf("HashData failed: %v", err)
			}
		})
	}
	wg.Wait()

	mu.Lock()
	got := maxActive
	mu.Unlock()
	if got != 1 {
		t.Fatalf("max concurrent backend calls = %d, want 1", got)
	}
}
