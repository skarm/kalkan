package javakalkan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Lstat follows a directory symlink when the path ends in / or /.
// Strip only those suffixes, preserving roots and intermediate components.
func zipRootName(name string) string {
	volume := len(filepath.VolumeName(name))
	for len(name) > volume+1 {
		n := len(name)
		switch {
		case os.IsPathSeparator(name[n-1]):
			name = name[:n-1]
		case name[n-1] == '.' && os.IsPathSeparator(name[n-2]):
			name = name[:n-1]
		default:
			return name
		}
	}

	return name
}

func (c *Operation) zipSigningInputs(filename string) (*zipContents, error) {
	// A literal file name must never silently select another input.
	if !strings.Contains(filename, "|") {
		return c.zipSigningInput(filename)
	}

	if _, err := os.Lstat(filename); err == nil {
		return nil, fmt.Errorf("%w: ambiguous ZIP path containing a list separator", ErrInvalidInput)
	}

	// The native SDK uses a pipe-terminated list for individual files.
	paths := strings.Split(strings.TrimSuffix(filename, "|"), "|")
	for _, path := range paths {
		if path == "" {
			return nil, fmt.Errorf("%w: empty ZIP list item", ErrInvalidInput)
		}
	}

	entries := newZIPContents(c.evidenceLimit())

	for _, filename := range paths {
		info, err := os.Lstat(filename)
		if err != nil {
			return nil, err
		}

		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: ZIP list inputs must be regular files", ErrInvalidInput)
		}

		if err := c.addZIPPayload(entries, nil, filename, filepath.Base(filename)); err != nil {
			return nil, err
		}
	}

	return entries, entries.validatePayloads()
}

func (c *Operation) addZIPPayload(entries *zipContents, root *os.Root, file, name string) error {
	data, err := c.readRegularFile(root, file, entries.remaining())
	if err != nil {
		return err
	}

	return entries.add(name, data, false)
}

func (c *Operation) zipSigningInput(filename string) (*zipContents, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return nil, err
	}

	if root := zipRootName(filename); root != filename {
		info, err = os.Lstat(root)
		if err != nil {
			return nil, err
		}
	}

	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: ZIP symlink inputs are unsupported", ErrInvalidInput)
	}

	if !info.IsDir() && strings.EqualFold(filepath.Ext(filename), ".zip") {
		return c.zipEntries(filename)
	}

	entries := newZIPContents(c.evidenceLimit())

	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: ZIP input must be regular", ErrInvalidInput)
		}

		err = c.addZIPPayload(entries, nil, filename, filepath.Base(filename))
	} else {
		root, errOpen := os.OpenRoot(filename)
		if errOpen != nil {
			return nil, errOpen
		}
		defer root.Close()

		err = fs.WalkDir(root.FS(), ".", func(file string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}

			if err := c.ctx.Err(); err != nil {
				return err
			}

			if entry.Type()&fs.ModeSymlink != 0 {
				return fmt.Errorf("%w: ZIP symlink inputs are unsupported", ErrInvalidInput)
			}

			if entry.IsDir() {
				return nil
			}

			return c.addZIPPayload(entries, root, filepath.FromSlash(file), file)
		})
	}

	if err != nil {
		return nil, err
	}

	return entries, entries.validatePayloads()
}
