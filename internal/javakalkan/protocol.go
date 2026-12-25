package javakalkan

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
)

// Request fields are assembled by generated bindings from worker/protocol.txt.
type request struct {
	name                        string
	opcode                      int32
	outputs                     int
	textMask                    uint16
	secretMask                  uint16
	replyTextMask, requiredMask uint16
	fields                      [][]byte
}

func encodeBool(value bool) []byte {
	if value {
		return []byte("1")
	}

	return []byte("0")
}

func encodeNumber[T ~int](n T) []byte { return []byte(strconv.Itoa(int(n))) }
func encodeInstant(n *int64) []byte {
	if n == nil {
		return nil
	}

	return []byte(strconv.FormatInt(*n, 10))
}

func (c *Operation) exchange(operation request) ([][]byte, error) {
	if err := c.writeFrame(operation.opcode, operation.fields); err != nil {
		return nil, err
	}

	for requests := 0; ; requests++ {
		status, values, err := c.readFrame(operation.outputs)
		if err != nil {
			return nil, err
		}

		textMask := operation.replyTextMask
		if status == wireFetchRequest {
			textMask = wireFetchTextMask
		} else if status != wireSuccess {
			textMask = 1
		}

		for i, field := range values {
			if textMask&(1<<i) != 0 && !utf8.Valid(field) {
				return nil, errors.New("invalid UTF-8 in worker reply")
			}

			if status == wireSuccess && (operation.outputs < 0 || operation.requiredMask&(1<<i) != 0) && len(field) == 0 {
				return nil, errors.New("empty required worker reply field")
			}
		}

		if status == wireFetchRequest {
			if requests >= wireMaxCallbacks {
				return nil, errors.New("too many worker network requests")
			}

			fetch := decodeFetch(values)
			body, fetchErr := c.fetch(fetch.Method, fetch.URL, fetch.Body)

			replyStatus := "ok"
			if fetchErr != nil {
				replyStatus = "error"
				// Do not send URLs, response bodies or credentials to diagnostics.
				body = []byte("revocation retrieval failed: " + safeFetchError(fetchErr))
			}

			if err := c.writeFrame(wireFetchResponse, (wireFetchReply{Status: replyStatus, Body: body}).encode()); err != nil {
				return nil, err
			}

			continue
		}

		if status != wireSuccess {
			return nil, &Error{Code: status, Message: string(values[0])}
		}

		return values, nil
	}
}

func (c *Client) writeFrame(opcode int32, fields [][]byte) error {
	if len(fields) > wireMaxRequestFields {
		return errors.New("invalid request field count")
	}

	writer := bufio.NewWriter(c.input)

	writeInt := func(v int32) error { return binary.Write(writer, binary.BigEndian, v) }
	if err := writeInt(opcode); err != nil {
		return err
	}

	if err := writeInt(int32(len(fields))); err != nil { //nolint:gosec // Field count is bounded to 16 above.
		return err
	}

	for _, field := range fields {
		if len(field) > math.MaxInt32 {
			return errors.New("request field exceeds Java array limit")
		}

		if err := writeInt(int32(len(field))); err != nil { //nolint:gosec // Field length is bounded to MaxInt32 above.
			return err
		}

		if _, err := writer.Write(field); err != nil {
			return err
		}
	}

	return writer.Flush()
}

func (c *Client) readFrame(outputs int) (int32, [][]byte, error) {
	readInt := func() (int32, error) { var v int32; err := binary.Read(c.reader, binary.BigEndian, &v); return v, err }

	status, err := readInt()
	if err != nil {
		return 0, nil, fmt.Errorf("read worker response (requires a compatible provider and Java 17+): %w", err)
	}

	count, err := readInt()
	if err != nil {
		return 0, nil, err
	}

	switch status {
	case wireSuccess:
		if count < 0 || count > wireMaxCertificates || outputs >= 0 && int(count) != outputs || outputs < 0 && count == 0 {
			return 0, nil, errors.New("invalid worker response count")
		}
	case wireFetchRequest:
		if count != wireFetchFields {
			return 0, nil, errors.New("invalid callback count")
		}
	case wireInvalidArgument, wireUnsupported, wireCryptoError, wireOutputLimit:
		if count != 1 {
			return 0, nil, errors.New("invalid error field count")
		}
	default:
		return 0, nil, errors.New("invalid worker status")
	}

	values := make([][]byte, int(count))
	for i := range values {
		size, err := readInt()
		if err != nil {
			return 0, nil, err
		}

		limit := max(c.cfg.MaxOutputSize, wireMaxText)
		if status != wireSuccess {
			limit = wireMaxText
		}

		if status == wireFetchRequest && i == wireFetchBodyIndex {
			limit = wireMaxFetchBody
		}

		if size < 0 || int64(size) > int64(limit) {
			return 0, nil, fmt.Errorf("worker response field exceeds %d bytes", limit)
		}
		// Read incrementally so a truncated frame cannot allocate its declared
		// size before sending any bytes.
		values[i], err = io.ReadAll(io.LimitReader(c.reader, int64(size)))
		if err != nil {
			return 0, nil, err
		}

		if len(values[i]) != int(size) {
			return 0, nil, io.ErrUnexpectedEOF
		}
	}

	return status, values, nil
}
