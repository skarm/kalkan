package kalkan

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/skarm/kalkan/ckalkan"
)

// OperationObservation describes one backend-call attempt, including setup calls
// during Open and the final Close. Input validation before the call helper does
// not produce an observation. Fields contain no request or response payloads,
// paths, URLs, or raw error text.
type OperationObservation struct {
	// Operation names the attempted operation, such as Hash or SignXML.
	Operation string
	// QueueWait measures the wait to enter the client call gate.
	QueueWait time.Duration
	// NativeDuration measures the backend callback, including its checks and lock waits.
	// It is zero if the helper does not enter the callback.
	NativeDuration time.Duration
	// TotalDuration measures the call helper through gate release, excluding
	// observer and logger execution and validation before the helper.
	TotalDuration time.Duration
	// ErrorClass is a diagnostic category: none, expected_status, native_failure,
	// output_limit, canceled, deadline_exceeded, closed, invalid_input,
	// unavailable, or operation_failure. It does not change the returned error.
	ErrorClass string
	// NativeCode is zero when the error has no native code.
	NativeCode ckalkan.ErrorCode
	// Expected marks an SDK status accepted by the enclosing operation, such
	// as the end of certificate enumeration after at least one certificate.
	Expected bool
}

// Observer receives operation durations and outcome metadata without payloads.
// The client invokes callbacks synchronously after it releases the gate.
// Callbacks can run concurrently and can call Client methods.
// A slow callback delays its caller without the client call gate lock.
//
// The Close callback runs in the shutdown goroutine after the saved close
// result is ready.
// Close can return before that callback finishes.
// Return promptly from callbacks.
// Do not panic in callbacks.
type Observer func(context.Context, OperationObservation)

// Native certificate operations issue multiple SDK calls under one gate.
// Collect each outcome and invoke observers only after releasing the gate.
type callBatch struct {
	operation string
	entries   []OperationObservation
	lastErr   error
}

func (batch *callBatch) read(expected ckalkan.ErrorCode, fn func() ([]byte, error)) ([]byte, error) {
	if batch == nil {
		return fn()
	}

	start := time.Now()
	data, err := fn()
	elapsed := time.Since(start)
	batch.lastErr = err
	batch.entries = append(batch.entries, operationOutcome(batch.operation, elapsed, 0, elapsed, err, expected))

	return data, err
}

// publish runs after the call gate is released. A nil batch reports one outcome.
func (batch *callBatch) publish(c *Client, ctx context.Context, operation string, start time.Time, queueWait, nativeDuration time.Duration, err error) {
	if batch == nil || len(batch.entries) == 0 {
		reportOperation(c, ctx, operation, start, queueWait, nativeDuration, err)
		return
	}

	batch.entries[0].QueueWait = queueWait
	batch.entries[0].TotalDuration += queueWait

	// A successful SDK read can still fail during parsing or between calls.
	if err != nil && !errors.Is(err, batch.lastErr) {
		batch.entries = append(batch.entries, operationOutcome(operation, time.Since(start), queueWait, nativeDuration, err, 0))
	}

	for _, entry := range batch.entries {
		publishObservation(c, ctx, entry)
	}
}

func reportOperation(c *Client, ctx context.Context, operation string, start time.Time, queueWait, nativeDuration time.Duration, err error) {
	publishObservation(c, ctx, operationOutcome(operation, time.Since(start), queueWait, nativeDuration, err, 0))
}

func operationOutcome(operation string, total, queueWait, nativeDuration time.Duration, err error, expected ckalkan.ErrorCode) OperationObservation {
	observation := OperationObservation{
		Operation:      operation,
		QueueWait:      queueWait,
		NativeDuration: nativeDuration,
		TotalDuration:  total,
	}
	observation.NativeCode, _ = ckalkan.ErrorCodeOf(err)

	observation.Expected = expected != 0 && observation.NativeCode == expected
	observation.ErrorClass = operationErrorClass(err, observation.NativeCode, observation.Expected)

	return observation
}

func publishObservation(c *Client, ctx context.Context, observation OperationObservation) {
	if c.config.observer != nil {
		c.config.observer(ctx, observation)
	}

	logOperation(c, ctx, observation)
}

func operationErrorClass(err error, code ckalkan.ErrorCode, expected bool) string {
	var outputLimit *ckalkan.OutputBufferLimitError

	switch {
	case err == nil:
		return "none"
	case expected:
		return "expected_status"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.As(err, &outputLimit):
		return "output_limit"
	case code != 0:
		return "native_failure"
	case errors.Is(err, ErrClosed):
		return "closed"
	case errors.Is(err, ErrInvalidInput):
		return "invalid_input"
	case errors.Is(err, ErrUnavailable):
		return "unavailable"
	default:
		return "operation_failure"
	}
}

func logOperation(c *Client, ctx context.Context, observation OperationObservation) {
	if c.logger == nil {
		return
	}

	level := slog.LevelDebug
	message := "kalkan operation completed"

	if observation.ErrorClass != "none" && !observation.Expected {
		level = slog.LevelError
		message = "kalkan operation failed"
	}

	if !c.logger.Enabled(ctx, level) {
		return
	}

	attrs := []slog.Attr{
		slog.String("operation", observation.Operation),
		slog.Duration("queue_wait", observation.QueueWait),
		slog.Duration("native_duration", observation.NativeDuration),
		slog.Duration("total_duration", observation.TotalDuration),
		slog.String("error_class", observation.ErrorClass),
	}
	if observation.NativeCode != 0 {
		attrs = append(attrs, slog.String("native_code", observation.NativeCode.Hex()))
	}

	c.logger.LogAttrs(ctx, level, message, attrs...)
}
