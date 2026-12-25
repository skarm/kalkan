package javakalkan

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/skarm/kalkan/internal/fileinput"
)

func (c *Operation) zipEntries(filename string) (*zipContents, error) {
	encoded, err := c.readEvidenceFile(filename)
	if err != nil {
		return nil, err
	}

	reader, err := zip.NewReader(bytes.NewReader(encoded), int64(len(encoded)))
	if err != nil {
		return nil, fmt.Errorf("%w: ZIP container: %w", ErrInvalidInput, err)
	}

	if len(reader.File) > maxZIPEntries {
		return nil, fmt.Errorf("%w: ZIP has too many entries", ErrInvalidInput)
	}

	if err := validateZIPLocalHeaders(encoded, reader.File); err != nil {
		return nil, err
	}

	entries := newZIPContents(c.evidenceLimit())
	for _, file := range reader.File {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}

		name := strings.TrimSuffix(file.Name, "/")
		if file.Mode()&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: ZIP symlink entry", ErrInvalidInput)
		}

		if file.FileInfo().IsDir() {
			// Some ZIP readers use the trailing slash, while Go also honors the
			// directory attribute. Never omit a payload that another reader
			// would extract as an unsigned file.
			if !strings.HasSuffix(file.Name, "/") || file.UncompressedSize64 != 0 || file.CRC32 != 0 {
				return nil, fmt.Errorf("%w: inconsistent ZIP directory entry", ErrInvalidInput)
			}

			if err := entries.add(name, nil, true); err != nil {
				return nil, err
			}

			continue
		}

		if !file.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: ZIP entries must be regular files or empty directories", ErrInvalidInput)
		}

		if file.UncompressedSize64 > uint64(maxEvidenceSize) || int64(file.UncompressedSize64) > entries.remaining() {
			return nil, errEvidenceSize
		}

		input, err := file.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: ZIP entry: %w", ErrInvalidInput, err)
		}

		data, readErr := fileinput.Read(c.ctx, input, entries.remaining(), 0)
		closeErr := input.Close()

		if err := c.ctx.Err(); err != nil {
			return nil, err
		}

		if readErr != nil {
			return nil, fmt.Errorf("%w: ZIP content: %w", ErrInvalidInput, readErr)
		}

		if closeErr != nil {
			return nil, fmt.Errorf("%w: ZIP content: %w", ErrInvalidInput, closeErr)
		}

		if err := entries.add(name, data, false); err != nil {
			return nil, err
		}
	}

	if err := entries.validate(); err != nil {
		return nil, err
	}

	return entries, nil
}

// Streaming ZIP readers use local headers, whereas archive/zip uses the central
// directory. Require both views to identify exactly the same files and bytes.
// Prepended executables and unlisted local entries are not signed payloads.
func validateZIPLocalHeaders(encoded []byte, files []*zip.File) error {
	type entry struct {
		file   *zip.File
		offset int64
	}

	ordered := make([]entry, len(files))
	for i, file := range files {
		offset, err := file.DataOffset()
		if err != nil {
			return fmt.Errorf("%w: ZIP local header: %w", ErrInvalidInput, err)
		}

		ordered[i] = entry{file, offset}
	}

	slices.SortFunc(ordered, func(a, b entry) int {
		switch {
		case a.offset < b.offset:
			return -1
		case a.offset > b.offset:
			return 1
		default:
			return 0
		}
	})

	position := int64(0)

	for _, entry := range ordered {
		var err error

		position, err = validateZIPLocalHeader(encoded, entry.file, position, entry.offset)
		if err != nil {
			return err
		}
	}

	expected := uint32(0x02014b50)
	if len(files) == 0 {
		expected = 0x06054b50
	}

	if position > int64(len(encoded))-4 || binary.LittleEndian.Uint32(encoded[position:]) != expected {
		return fmt.Errorf("%w: ZIP contains unlisted entries or unsupported framing", ErrInvalidInput)
	}

	return nil
}

func validateZIPLocalHeader(encoded []byte, file *zip.File, position, expectedOffset int64) (int64, error) {
	u16, u32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	if position < 0 || position > int64(len(encoded))-30 || u32(encoded[position:]) != 0x04034b50 {
		return 0, fmt.Errorf("%w: missing or unlisted ZIP local entry", ErrInvalidInput)
	}

	header := encoded[position : position+30]
	nameEnd := position + 30 + int64(u16(header[26:]))
	dataOffset := nameEnd + int64(u16(header[28:]))

	if dataOffset != expectedOffset || dataOffset > int64(len(encoded)) ||
		string(encoded[position+30:nameEnd]) != file.Name || u16(header[6:]) != file.Flags || u16(header[8:]) != file.Method {
		return 0, fmt.Errorf("%w: ZIP local and central headers disagree", ErrInvalidInput)
	}

	compressed, uncompressed, err := zipLocalSizes(header, encoded[nameEnd:dataOffset])
	if err != nil {
		return 0, err
	}

	if file.Flags&8 == 0 {
		if u32(header[14:]) != file.CRC32 || compressed != file.CompressedSize64 || uncompressed != file.UncompressedSize64 {
			return 0, fmt.Errorf("%w: ZIP local sizes or checksum disagree", ErrInvalidInput)
		}
	} else if u32(header[14:]) != 0 && u32(header[14:]) != file.CRC32 ||
		compressed != 0 && compressed != file.CompressedSize64 ||
		uncompressed != 0 && uncompressed != file.UncompressedSize64 {
		return 0, fmt.Errorf("%w: ZIP local descriptor metadata disagrees", ErrInvalidInput)
	}

	if file.CompressedSize64 > uint64(maxEvidenceSize) || file.CompressedSize64 > uint64(len(encoded)) {
		return 0, fmt.Errorf("%w: ZIP compressed payload is truncated or excessive", ErrInvalidInput)
	}

	if dataOffset > int64(len(encoded))-int64(file.CompressedSize64) {
		return 0, fmt.Errorf("%w: ZIP compressed payload is truncated", ErrInvalidInput)
	}

	position = dataOffset + int64(file.CompressedSize64)
	if file.Flags&8 != 0 {
		return zipDescriptorEnd(encoded, position, file)
	}

	return position, nil
}

func zipLocalSizes(header, extra []byte) (uint64, uint64, error) {
	u16, u32, u64 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32, binary.LittleEndian.Uint64
	compressed, uncompressed := uint64(u32(header[18:])), uint64(u32(header[22:]))

	if compressed != 0xffffffff && uncompressed != 0xffffffff {
		return compressed, uncompressed, nil
	}

	for len(extra) >= 4 {
		tag, size := u16(extra), int(u16(extra[2:]))
		extra = extra[4:]

		if size > len(extra) {
			break
		}

		field := extra[:size]
		extra = extra[size:]

		if tag != 1 {
			continue
		}

		if uncompressed == 0xffffffff && len(field) >= 8 {
			uncompressed, field = u64(field), field[8:]
		}

		if compressed == 0xffffffff && len(field) >= 8 {
			compressed = u64(field)
		}

		if compressed == 0xffffffff || uncompressed == 0xffffffff {
			break
		}

		return compressed, uncompressed, nil
	}

	return 0, 0, fmt.Errorf("%w: missing or malformed ZIP64 local sizes", ErrInvalidInput)
}

func zipDescriptorEnd(encoded []byte, position int64, file *zip.File) (int64, error) {
	u32, u64 := binary.LittleEndian.Uint32, binary.LittleEndian.Uint64
	// The native SDK writes 64-bit descriptors even without ZIP64 headers.
	// Validate the entire descriptor and its boundary, including the optional signature.
	for _, prefix := range []int64{0, 4} {
		if prefix != 0 && (position > int64(len(encoded))-4 || u32(encoded[position:]) != 0x08074b50) {
			continue
		}

		for _, width := range []int64{4, 8} {
			start, end := position+prefix, position+prefix+4+2*width
			if end > int64(len(encoded))-4 || u32(encoded[start:]) != file.CRC32 {
				continue
			}

			compressed, uncompressed := uint64(u32(encoded[start+4:])), uint64(u32(encoded[start+8:]))
			if width == 8 {
				compressed, uncompressed = u64(encoded[start+4:]), u64(encoded[start+12:])
			}

			next := u32(encoded[end:])
			if compressed == file.CompressedSize64 && uncompressed == file.UncompressedSize64 && (next == 0x04034b50 || next == 0x02014b50) {
				return end, nil
			}
		}
	}

	return 0, fmt.Errorf("%w: ZIP data descriptor disagrees", ErrInvalidInput)
}
