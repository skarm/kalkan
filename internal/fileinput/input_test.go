package fileinput_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/skarm/kalkan/internal/fileinput"
)

type cancelingInput struct {
	cancel context.CancelFunc
	reads  int
}

func (r *cancelingInput) Read(p []byte) (int, error) {
	r.reads++
	r.cancel()
	copy(p, "partial data")
	return len("partial data"), nil
}

func TestSharedInputLimitsAndCancellation(t *testing.T) {
	for _, size := range []int{0, 32, 33} {
		data, err := fileinput.Read(t.Context(), bytes.NewReader(bytes.Repeat([]byte{1}, size)), 32, 0)
		if size > 32 {
			if !errors.Is(err, fileinput.ErrInvalid) {
				t.Fatalf("oversize error=%v", err)
			}
		} else if err != nil || len(data) != size {
			t.Fatalf("size=%d got=%d error=%v", size, len(data), err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	source := &cancelingInput{cancel: cancel}
	if data, err := fileinput.Read(ctx, source, 1024, 0); !errors.Is(err, context.Canceled) || data != nil || source.reads != 1 {
		t.Fatalf("partial input escaped cancellation: data=%q err=%v reads=%d", data, err, source.reads)
	}
}
