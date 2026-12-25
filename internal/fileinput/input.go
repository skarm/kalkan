// Package fileinput reads bounded inputs from paths and open directory roots.
package fileinput

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

// FieldLimit caps byte inputs passed to a native signed int or Java byte array.
// A disabled application limit never removes the transport's bound.
func FieldLimit(configured int64) int64 {
	if configured <= 0 {
		return math.MaxInt32
	}

	return min(configured, math.MaxInt32)
}

var ErrInvalid = errors.New("invalid file input")

// A nil root uses the caller's path verbatim. Relative names from directory
// traversal are always opened through the same root that listed them.
func File(ctx context.Context, root *os.Root, name string, limit int64, regular bool) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	stat, open := os.Stat, os.Open
	if root != nil {
		stat, open = root.Lstat, root.Open
	}

	if regular {
		info, err := stat(name)
		if err != nil {
			return nil, err
		}

		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: expected a regular file", ErrInvalid)
		}
	}

	file, err := open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	info, err := file.Stat()
	if regular && err != nil {
		return nil, err
	}

	if regular && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: expected a regular file", ErrInvalid)
	}

	var initial int64
	if err == nil && info.Mode().IsRegular() {
		initial = info.Size()
		if limit >= 0 && initial > limit {
			return nil, fmt.Errorf("%w: file exceeds size limit", ErrInvalid)
		}
	}

	return Read(ctx, file, limit, initial)
}

// Read checks cancellation and the actual byte count even for growing files
// and streams. A negative limit means unlimited.
func Read(ctx context.Context, input io.Reader, limit, initial int64) ([]byte, error) {
	if limit >= 0 && limit < math.MaxInt64 {
		input = io.LimitReader(input, limit+1)
	}

	var buffer bytes.Buffer
	if initial > 0 {
		buffer.Grow(int(min(initial, 8<<20)) + bytes.MinRead)
	}

	var chunk [32 * 1024]byte

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		n, err := input.Read(chunk[:])
		if limit >= 0 && int64(buffer.Len())+int64(n) > limit {
			return nil, fmt.Errorf("%w: input exceeds size limit", ErrInvalid)
		}

		buffer.Write(chunk[:n])

		if errors.Is(err, io.EOF) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}

			return buffer.Bytes(), nil
		}

		if err != nil {
			return nil, err
		}
	}
}
