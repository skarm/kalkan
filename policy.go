package kalkan

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func validateNativePathString(field, path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: %s is empty", ErrInvalidInput, field)
	}

	if err := rejectEmbeddedNUL(field, path); err != nil {
		return "", err
	}

	return path, nil
}

func rejectEmbeddedNUL(field, value string) error {
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("%w: %s contains embedded NUL", ErrInvalidInput, field)
	}

	return nil
}

func normalizeNativeHTTPURL(field, value string) (string, error) {
	return normalizeNativeHTTPURLWithPolicy(field, value, "", nil)
}

func normalizeNativeHTTPURLWithPolicy(field, value string, purpose endpointPurpose, policy *EndpointPolicy) (string, error) {
	trimmedURL := strings.TrimSpace(value)
	if trimmedURL == "" {
		return "", fmt.Errorf("%w: %s is empty", ErrInvalidInput, field)
	}

	if err := rejectEmbeddedNUL(field, trimmedURL); err != nil {
		return "", err
	}

	if strings.ContainsFunc(trimmedURL, unicode.IsSpace) {
		return "", fmt.Errorf("%w: %s contains whitespace", ErrInvalidInput, field)
	}

	parsedURL, err := url.Parse(trimmedURL)
	if err != nil {
		return "", fmt.Errorf("%w: %s is invalid: %w", ErrInvalidInput, field, err)
	}

	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return "", fmt.Errorf("%w: %s must use http or https", ErrInvalidInput, field)
	}

	if parsedURL.Hostname() == "" {
		return "", fmt.Errorf("%w: %s host is empty", ErrInvalidInput, field)
	}

	if port := parsedURL.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", fmt.Errorf("%w: %s port must be in range 0..65535", ErrInvalidInput, field)
		}
	}

	// url.Parse leaves RawQuery opaque. Validate RFC 3986 percent escapes
	// without rewriting '+', delimiters, repeated fields or escape casing.
	if strings.Contains(parsedURL.RawQuery, "%") {
		if _, err := url.QueryUnescape(parsedURL.RawQuery); err != nil {
			return "", fmt.Errorf("%w: %s query contains invalid percent-encoding", ErrInvalidInput, field)
		}
	}

	if policy != nil {
		// URL.Fragment cannot distinguish an empty fragment from no fragment.
		if strings.Contains(trimmedURL, "#") {
			return "", fmt.Errorf("%w: %s must not contain a fragment", ErrInvalidInput, field)
		}

		if err := policy.validateEndpoint(field, purpose, parsedURL); err != nil {
			return "", err
		}
	}

	return trimmedURL, nil
}
