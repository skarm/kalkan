package javakalkan

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/skarm/kalkan/ckalkan"
)

func unsupported(operation string) error {
	return fmt.Errorf("%w: %s", ErrUnsupported, operation)
}

func (c *Operation) SetTSAURL(endpoint string) error {
	_, err := wireSetTSAURL{
		URL: endpoint,
	}.call(c)

	return err
}

func (c *Operation) SetProxy(endpoint *url.URL) error {
	if err := c.Err(); err != nil {
		return err
	}

	c.proxyURL = endpoint

	return nil
}

// Resolve paths shared with the persistent JVM at call time. Cleaning
// symlink/.. components would change the target on Unix.
func absoluteWorkerPath(name string) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}

	if name == "" || filepath.VolumeName(name) != "" || os.IsPathSeparator(name[0]) {
		return "", fmt.Errorf("%w: ambiguous worker path", ErrInvalidInput)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}

	return strings.TrimSuffix(cwd, string(os.PathSeparator)) + string(os.PathSeparator) + name, nil
}

func (c *Operation) LoadKeyStore(password, container, alias string) error {
	path, err := absoluteWorkerPath(container)
	if err != nil {
		return err
	}

	_, err = wireLoadKeyStore{
		Path:     path,
		Password: password,
		Alias:    alias,
	}.call(c)

	return err
}

func (c *Operation) CheckOutputSize(operation string, size int) error {
	limit := c.cfg.MaxOutputSize
	if limit < 0 || size < 0 {
		return fmt.Errorf("%w: invalid output size", ErrInvalidInput)
	}

	if size > limit {
		return &ckalkan.OutputBufferLimitError{Operation: operation, Requested: uint64(size), Limit: uint64(limit)}
	}

	return nil
}
