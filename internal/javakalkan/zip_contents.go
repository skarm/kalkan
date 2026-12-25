package javakalkan

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

const (
	maxZIPEntries  = 4096
	maxZIPPayloads = maxZIPEntries - 2 // Manifest and detached CMS.
)

// Original names are signed verbatim. Only the collision index is normalized.
// Fold before handling dotted I so both U+0130 and its full fold (i plus
// combining dot) also collide with plain i on case-insensitive filesystems.
func zipNameKey(name string) string {
	folded := cases.Fold().String(norm.NFC.String(name))
	afterI := false
	key := strings.Map(func(r rune) rune {
		if afterI && r == '\u0307' {
			return -1
		}

		afterI = r == 'i'

		return r
	}, folded)

	return norm.NFC.String(key)
}

func safeZIPName(name string) bool {
	if !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool {
		return r < 0x20 && r != '\t' || r == 0xfffe || r == 0xffff
	}) {
		return false
	}

	return name != "" && name != "." && !strings.HasPrefix(name, "/") && path.Clean(name) == name &&
		name != ".." && !strings.HasPrefix(name, "../") && !strings.ContainsAny(name, "\\:\x00\r\n")
}

type zipContents struct {
	files        map[string][]byte
	index        map[string]bool // normalized name -> whether it is a directory
	total, limit int64
}

func newZIPContents(limit int64) *zipContents {
	return &zipContents{files: make(map[string][]byte), index: make(map[string]bool), limit: limit}
}

func (z *zipContents) remaining() int64 { return z.limit - z.total }

func (z *zipContents) add(name string, data []byte, directory bool) error {
	if len(z.index) >= maxZIPEntries || !safeZIPName(name) {
		return fmt.Errorf("%w: unsafe ZIP name or too many entries", ErrInvalidInput)
	}

	key := zipNameKey(name)
	if _, found := z.index[key]; found {
		return fmt.Errorf("%w: duplicate ZIP name", ErrInvalidInput)
	}

	if int64(len(data)) > z.remaining() {
		return errEvidenceSize
	}

	z.index[key] = directory
	if !directory {
		z.total += int64(len(data))
		z.files[name] = data
	}

	return nil
}

// Sorted prefix lookup covers implicit directories without expanding every
// parent of a deeply nested name.
func (z *zipContents) validate() error {
	keys := make([]string, 0, len(z.index))
	for key := range z.index {
		keys = append(keys, key)
	}

	slices.Sort(keys)

	for key, directory := range z.index {
		if directory {
			continue
		}

		prefix := key + "/"
		if i, _ := slices.BinarySearch(keys, prefix); i < len(keys) && strings.HasPrefix(keys[i], prefix) {
			return fmt.Errorf("%w: ZIP file also used as directory", ErrInvalidInput)
		}
	}

	return nil
}

func (z *zipContents) validatePayloads() error {
	if len(z.files) == 0 || len(z.files) > maxZIPPayloads {
		return fmt.Errorf("%w: ZIP needs between 1 and %d payload files", ErrInvalidInput, maxZIPPayloads)
	}

	for key, dir := range z.index {
		if key == "meta-inf" && !dir || strings.HasPrefix(key, "meta-inf/") {
			return fmt.Errorf("%w: reserved ZIP metadata name", ErrInvalidInput)
		}
	}

	return z.validate()
}

// Only regular files are emitted. Rebuild the output index with both metadata
// entries, replacing the old signature when co-signing an existing archive.
func (z *zipContents) signed(manifest []byte, signaturePath string, signature []byte) (*zipContents, error) {
	out := newZIPContents(z.limit)

	add := func(name string, data []byte) error {
		if int64(len(data)) > out.remaining() {
			return zipLimitError(out.total+int64(len(data)), out.limit)
		}

		return out.add(name, data, false)
	}
	for name, data := range z.files {
		if name != zipManifestPath && name != signaturePath {
			if err := add(name, data); err != nil {
				return nil, err
			}
		}
	}

	if err := add(zipManifestPath, manifest); err != nil {
		return nil, err
	}

	if err := add(signaturePath, signature); err != nil {
		return nil, err
	}

	if err := out.validate(); err != nil {
		return nil, err
	}

	return out, nil
}
