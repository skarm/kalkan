package cmsinput

import (
	"encoding/asn1"
	"errors"
)

// Only verification accepts streaming BER. Skip definite values whole so that
// zero bytes in a primitive payload cannot terminate an indefinite wrapper.
func indefiniteBody(input []byte) (body, rest []byte, ok bool) {
	rest = input
	for depth := 1; len(rest) >= 2; {
		switch {
		case rest[0] == 0:
			if rest[1] != 0 {
				return nil, nil, false
			}

			depth--
			if depth == 0 {
				return input[:len(input)-len(rest)], rest[2:], true
			}

			rest = rest[2:]
		case rest[1] == 0x80 && rest[0]&0x20 != 0 && rest[0]&0x1f != 0x1f:
			depth++
			rest = rest[2:]
		default:
			var (
				v   asn1.RawValue
				err error
			)

			rest, err = asn1.Unmarshal(rest, &v)
			if err != nil {
				return nil, nil, false
			}
		}
	}

	return nil, nil, false
}

func (f fields) appendOctets(dst []byte, depth int) ([]byte, error) {
	if depth >= 16 {
		return nil, errors.New("CMS octet string nesting too deep")
	}

	for len(f.raw) != 0 {
		if chunk, ok := f.take(0x04); ok {
			dst = append(dst, chunk.raw...)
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
