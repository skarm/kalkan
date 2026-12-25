package javakalkan

import (
	"archive/zip"
	"context"
	"errors"
	"os"

	"github.com/skarm/kalkan/ckalkan"
)

func zipLimitError(size, limit int64) error {
	if size < 0 || limit < 0 {
		return ErrInvalidInput
	}

	return &ckalkan.OutputBufferLimitError{Operation: "SignZIP", Requested: uint64(size), Limit: uint64(limit)}
}

// Limit the complete archive, including the central directory written by Close.
type zipOutput struct {
	ctx              context.Context
	file             *os.File
	limit, remaining int64
}

func (out *zipOutput) Write(data []byte) (int, error) {
	if err := out.ctx.Err(); err != nil {
		return 0, err
	}

	if int64(len(data)) > out.remaining {
		return 0, zipLimitError(out.limit-out.remaining+int64(len(data)), out.limit)
	}

	n, err := out.file.Write(data)
	out.remaining -= int64(n)

	return n, err
}

// The root output plan owns path resolution and optional atomic publication.
// Write directly to its exclusive destination to avoid a second archive buffer.
func (c *Operation) writeZIP(destination string, entries map[string][]byte) (err error) {
	if err := c.ctx.Err(); err != nil {
		return err
	}

	file, err := os.OpenFile(destination, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}

		if err == nil {
			err = c.ctx.Err()
		}

		if err != nil {
			err = errors.Join(err, os.Remove(destination))
		}
	}()

	writer := zip.NewWriter(&zipOutput{ctx: c.ctx, file: file, limit: c.evidenceLimit(), remaining: c.evidenceLimit()})
	for _, name := range sortedZIPNames(entries) {
		if err := c.ctx.Err(); err != nil {
			return err
		}

		output, err := writer.Create(name)
		if err != nil {
			return err
		}

		if _, err := output.Write(entries[name]); err != nil {
			return err
		}
	}

	return writer.Close()
}
