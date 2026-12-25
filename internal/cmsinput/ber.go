package cmsinput

import (
	"errors"
	"math"
)

// readHeader handles the single-octet tags used by the CMS framing.
// A negative length denotes an indefinite constructed value. Leave bounds
// checking of the body to the caller so even truncated CMS can be recognized.
func readHeader(input []byte) (body []byte, size int, ok bool) {
	if len(input) < 2 || input[0]&31 == 31 || input[1] == 0xff {
		return nil, 0, false
	}

	n := int(input[1])
	if n < 128 {
		return input[2:], n, true
	}

	if n == 128 {
		return input[2:], -1, input[0]&0x20 != 0
	}

	n -= 128
	if n > len(input)-2 {
		return nil, 0, false
	}

	for _, b := range input[2 : 2+n] {
		if size > math.MaxInt>>8 {
			// The body cannot fit in a slice. Keep its start available for
			// classification, while guaranteeing the bounds check fails.
			return input[2+n:], math.MaxInt, true
		}

		size = size<<8 | int(b)
	}

	return input[2+n:], size, true
}

func berValue(input []byte) (body, rest []byte, ok bool) {
	data, n, ok := readHeader(input)
	if !ok || n > len(data) {
		return nil, nil, false
	}

	if n < 0 {
		return indefiniteBody(data)
	}

	return data[:n], data[n:], true
}

// Skip definite values whole so zero bytes in a primitive payload cannot
// terminate an indefinite wrapper. Track nesting without recursive descent.
func indefiniteBody(input []byte) (body, rest []byte, ok bool) {
	rest = input
	for depth := 1; len(rest) >= 2; {
		if rest[0] == 0 {
			if rest[1] != 0 {
				return nil, nil, false
			}

			depth--
			if depth == 0 {
				return input[:len(input)-len(rest)], rest[2:], true
			}

			rest = rest[2:]

			continue
		}

		data, n, ok := readHeader(rest)
		if !ok || n > len(data) {
			return nil, nil, false
		}

		if n < 0 {
			depth++
			rest = data
		} else {
			rest = data[n:]
		}
	}

	return nil, nil, false
}

// A nil destination validates segments without assembling a second payload.
func (f fields) appendOctets(dst []byte, depth int) ([]byte, error) {
	if depth >= 16 {
		return nil, errors.New("CMS octet string nesting too deep")
	}

	for len(f.raw) != 0 {
		if chunk, ok := f.take(0x04); ok {
			if dst != nil {
				dst = append(dst, chunk.raw...)
			}

			continue
		}

		nested, ok := f.take(0x24)
		if !ok {
			return nil, errors.New("invalid CMS octet string segment")
		}

		var err error

		dst, err = nested.appendOctets(dst, depth+1)
		if err != nil {
			return nil, err
		}
	}

	return dst, nil
}
