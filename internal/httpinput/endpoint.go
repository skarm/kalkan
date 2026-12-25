// Package httpinput validates endpoint syntax without rewriting URL paths or queries.
package httpinput

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

func Parse(field, value string) (string, *url.URL, error) {
	trimmedURL := strings.TrimSpace(value)
	if trimmedURL == "" {
		return "", nil, fmt.Errorf("%s is empty", field)
	}

	if strings.ContainsRune(trimmedURL, 0) {
		return "", nil, fmt.Errorf("%s contains embedded NUL", field)
	}

	if strings.ContainsFunc(trimmedURL, unicode.IsSpace) {
		return "", nil, fmt.Errorf("%s contains whitespace", field)
	}

	parsedURL, err := url.Parse(trimmedURL)
	if err != nil {
		// url.Error includes the entire input, including credentials and query.
		return "", nil, fmt.Errorf("%s is invalid", field)
	}

	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return "", nil, fmt.Errorf("%s must use http or https", field)
	}

	if parsedURL.Hostname() == "" {
		return "", nil, fmt.Errorf("%s host is empty", field)
	}

	if port := parsedURL.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", nil, fmt.Errorf("%s port must be in range 0..65535", field)
		}
	}

	// url.Parse leaves RawQuery opaque. Validate RFC 3986 percent escapes
	// without rewriting '+', delimiters, repeated fields or escape casing.
	if strings.Contains(parsedURL.RawQuery, "%") {
		if _, err := url.QueryUnescape(parsedURL.RawQuery); err != nil {
			return "", nil, fmt.Errorf("%s query contains invalid percent-encoding", field)
		}
	}

	return trimmedURL, parsedURL, nil
}
