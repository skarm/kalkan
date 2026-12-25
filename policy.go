package kalkan

import (
	"fmt"
	"strings"

	"github.com/skarm/kalkan/internal/httpinput"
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
	trimmedURL, parsedURL, err := httpinput.Parse(field, value)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidInput, err)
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

func nativeOCSPEndpoint(raw string, policy *EndpointPolicy) (string, error) {
	return normalizeNativeHTTPURLWithPolicy("certificate revocation OCSP URL", raw, endpointPurposeOCSP, policy)
}
