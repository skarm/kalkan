// Package javakalkan implements the optional subprocess backend for Kalkan's
// Java provider. The proprietary provider JAR is supplied by the caller.
package javakalkan

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/skarm/kalkan/ckalkan"
	"github.com/skarm/kalkan/internal/javakalkan/worker"
)

var (
	ErrUnsupported  = errors.New("kalkan java: unsupported operation")
	ErrInvalidInput = errors.New("kalkan java: invalid input")
	ErrWorkerFailed = errors.New("kalkan java: worker failed")
)

// Error is a Java operation failure, distinct from native SDK error codes.
type Error struct {
	Operation string
	Code      int32
	Message   string
}

func (e *Error) Error() string {
	return fmt.Sprintf("kalkan java: %s: %s", e.Operation, e.Message)
}

func (e *Error) Unwrap() error {
	switch e.Code {
	case wireInvalidArgument:
		return ErrInvalidInput
	case wireUnsupported:
		return ErrUnsupported
	default:
		return nil
	}
}

type Config struct {
	ProviderPath     string
	Executable       string
	XMLLibraries     []string
	MaxInputSize     int64
	MaxOutputSize    int
	RevocationMode   RevocationMode
	RevocationSource RevocationSource
	ValidateURL      func(*url.URL) error
}

// Client owns the persistent Java process. Calls and Close are serialized by
// the enclosing public client; request contexts live in separate Operation views.
type Client struct {
	cfg       Config
	cmd       *exec.Cmd
	input     *os.File
	output    *os.File
	reader    *bufio.Reader
	exited    chan struct{}
	directory string
	failed    bool
	closed    bool
	proxyURL  *url.URL
}

func New(cfg Config) *Client { return &Client{cfg: cfg} }

// Operation pairs the shared session with a request context. The caller must
// hold the session's call gate during use. Cancellation during IPC terminates
// the session.
type Operation struct {
	*Client
	ctx context.Context
}

// WithContext returns an operation with its own context; nil uses context.Background.
func (c *Client) WithContext(ctx context.Context) *Operation {
	if ctx == nil {
		ctx = context.Background()
	}

	return &Operation{Client: c, ctx: ctx}
}

func (c *Operation) Init() error {
	if err := c.Err(); err != nil {
		return err
	}

	if c.cmd != nil {
		return errors.New("kalkan java: already initialized")
	}

	if err := c.ctx.Err(); err != nil {
		return err
	}

	local, err := c.localCRLs(c.cfg.RevocationSource.Path)
	if err != nil {
		return err
	}

	info, err := os.Stat(c.cfg.ProviderPath)
	if err != nil {
		return fmt.Errorf("kalkan java: provider JAR: %w", err)
	}

	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: provider JAR must be a regular file", ErrInvalidInput)
	}

	executable := c.cfg.Executable
	if executable == "" {
		executable = "java"
	}

	launcher, err := exec.LookPath(executable)
	if err != nil {
		return fmt.Errorf("kalkan java: find Java launcher: %w", err)
	}

	tempDir, err := absoluteWorkerPath(os.TempDir())
	if err != nil {
		return err
	}

	if strings.ContainsRune(tempDir, os.PathListSeparator) {
		return fmt.Errorf("%w: Java temporary directory contains a classpath separator", ErrInvalidInput)
	}

	c.directory, err = os.MkdirTemp(tempDir, "kalkan-java-")
	if err != nil {
		return fmt.Errorf("kalkan java: create worker directory: %w", err)
	}

	classpath := []string{c.cfg.ProviderPath}
	for _, library := range c.cfg.XMLLibraries {
		info, err := os.Stat(library)
		if err != nil {
			return fmt.Errorf("java XML library: %w", err)
		}

		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: java XML library must be a regular file", ErrInvalidInput)
		}

		classpath = append(classpath, library)
	}

	jar, err := worker.Prepare(c.directory)
	if err != nil {
		return err
	}

	childInput, input, err := os.Pipe()
	if err != nil {
		return err
	}
	defer childInput.Close()

	output, childOutput, err := os.Pipe()
	if err != nil {
		_ = input.Close()
		return err
	}
	defer childOutput.Close()

	c.input, c.output = input, output
	c.reader = bufio.NewReader(output)
	// Private pipes keep protocol bytes separate from application stdio and
	// prevent exec.Cmd.Wait from closing a reader while a reply is drained.
	c.cmd = exec.Command(launcher, "-cp", strings.Join(append([]string{jar}, classpath...), string(os.PathListSeparator)), "kalkan.worker.Main", strconv.FormatBool(len(c.cfg.XMLLibraries) != 0)) //nolint:noctx // Operation contexts terminate the session below.

	// Leave Stderr nil to discard it via the null device. A copy pipe would
	// keep Wait (and Close) blocked if a launcher descendant inherited it.
	c.cmd.Stdin, c.cmd.Stdout = childInput, childOutput
	if err := c.cmd.Start(); err != nil {
		c.cmd = nil
		return fmt.Errorf("kalkan java: start Java: %w", err)
	}

	_ = childInput.Close()
	_ = childOutput.Close()

	c.exited = make(chan struct{})
	go func() { _ = c.cmd.Wait(); close(c.exited) }()

	fields, err := wireInit{
		Limit: c.cfg.MaxOutputSize,
	}.call(c)
	if err != nil {
		return err
	}

	if fields.Version != wireVersion {
		return c.fail(errors.New("incompatible worker protocol"))
	}

	mode := c.cfg.RevocationMode
	if mode == "" {
		mode = RevocationModeOCSP
	}

	_, err = wireConfigureRevocation{
		Mode:      mode,
		Source:    c.cfg.RevocationSource.Endpoint,
		LocalCRLs: local,
	}.call(c)

	return err
}

func (c *Client) Close() error {
	if c.closed {
		return nil
	}

	c.closed = true
	// All worker state is in memory. Terminate the process so Close does not
	// depend on JVM shutdown hooks or provider-created threads completing.
	if c.input != nil {
		_ = c.input.Close()
	}

	if c.cmd != nil && c.exited != nil {
		_ = c.cmd.Process.Kill()
		<-c.exited
	}

	if c.output != nil {
		_ = c.output.Close()
	}

	var err error
	if c.directory != "" {
		err = os.RemoveAll(c.directory)
	}

	return err
}

// A failed session is terminal. Only the interrupted call owns its context
// error; subsequent callers must be able to distinguish a dead worker.
func (c *Client) Err() error {
	if c.closed || c.failed {
		return ErrWorkerFailed
	}

	select {
	case <-c.exited:
		return ErrWorkerFailed
	default:
		return nil
	}
}

func (c *Client) fail(err error) error {
	c.abort()
	return errors.Join(ErrWorkerFailed, err)
}

func (c *Client) abort() {
	if c.failed {
		return
	}

	c.failed = true

	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
	}

	if c.input != nil {
		_ = c.input.Close()
	}

	if c.output != nil {
		_ = c.output.Close()
	}
}

type workerReply struct {
	fields [][]byte
	err    error
}

func (c *Operation) call(operation request) ([][]byte, error) {
	if operation.secretMask != 0 {
		defer func() {
			for i, field := range operation.fields {
				if operation.secretMask&(1<<i) != 0 {
					clear(field)
				}
			}
		}()
	}

	if err := c.Err(); err != nil {
		return nil, err
	}

	if c.input == nil {
		return nil, ErrWorkerFailed
	}

	if err := c.ctx.Err(); err != nil {
		return nil, err
	}

	fields := operation.fields
	for i, field := range fields {
		if operation.textMask&(1<<i) != 0 && !utf8.Valid(field) {
			return nil, fmt.Errorf("%w: %s requires valid UTF-8 text", ErrInvalidInput, operation.name)
		}

		if len(field) > math.MaxInt32 {
			return nil, fmt.Errorf("%w: request field exceeds Java array limit", ErrInvalidInput)
		}
	}

	result, err := c.waitReply(operation)
	if err != nil {
		return nil, err
	}

	if result.err != nil {
		var remote *Error
		if errors.As(result.err, &remote) {
			remote.Operation = operation.name
			if remote.Code == wireOutputLimit {
				limit := c.cfg.MaxOutputSize
				if limit < 0 {
					return nil, c.fail(errors.New("invalid configured output limit"))
				}

				requested, err := strconv.ParseUint(remote.Message, 10, 64)
				if err != nil || requested <= uint64(limit) {
					return nil, c.fail(errors.New("invalid output limit response"))
				}

				return nil, &ckalkan.OutputBufferLimitError{Operation: operation.name, Requested: requested, Limit: uint64(limit)}
			}

			return nil, remote
		}

		return nil, c.fail(result.err)
	}

	if operation.opcode != wireInitCode {
		for _, field := range result.fields {
			if err := c.CheckOutputSize(operation.name, len(field)); err != nil {
				return nil, err
			}
		}
	}

	return result.fields, nil
}

// A launcher can exit while a descendant retains a pipe. Stop both IPC and
// any HTTP callback on exit, then wait until borrowed request bytes are free.
func (c *Operation) waitReply(operation request) (workerReply, error) {
	ctx, cancel := context.WithCancel(c.ctx)
	defer cancel()

	done := make(chan workerReply, 1)

	go func() {
		values, err := c.WithContext(ctx).exchange(operation)
		done <- workerReply{values, err}
	}()

	select {
	case result := <-done:
		if err := c.ctx.Err(); err != nil {
			c.abort()
			return workerReply{}, err
		}

		return result, nil
	case <-c.exited:
	case <-c.ctx.Done():
	}

	cancel()

	return c.interruptExchange(done)
}

// A provider startup failure writes its final Java error and exits.
// Keep any complete reply even if Wait wins the race with delivery.
func (c *Operation) interruptExchange(done <-chan workerReply) (workerReply, error) {
	c.abort()

	result := <-done

	if err := c.ctx.Err(); err != nil {
		return workerReply{}, err
	}

	return result, nil
}
