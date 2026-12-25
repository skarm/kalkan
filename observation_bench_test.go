package kalkan

import (
	"context"
	"testing"
)

func BenchmarkWithOperationsDiagnosticsDisabled(b *testing.B) {
	client := &Client{session: newNativeBackend(&fakeSDK{})}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if err := withBackend(client, ctx, "Init", func(native backend) error {
			return native.Init(context.Background())
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkWithOperationsResultDiagnosticsDisabled(b *testing.B) {
	client := &Client{session: newNativeBackend(&fakeSDK{})}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		_, err := withBackendResult(client, ctx, "Init", func(native backend) (int, error) {
			return 1, native.Init(context.Background())
		})
		if err != nil {
			b.Fatal(err)
		}
	}
}
