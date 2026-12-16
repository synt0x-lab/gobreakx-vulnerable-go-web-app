// Package tarx reads the release tarballs.
package tarx

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
)

// ReadFile returns one file of a .tar.gz.
func ReadFile(archive, name string) ([]byte, error) {
	var data []byte
	err := Walk(archive, func(hdr *tar.Header, r io.Reader) error {
		if hdr.Name == name {
			b, err := io.ReadAll(r)
			data = b
			return err
		}
		return nil
	})
	if err == nil && data == nil {
		err = fmt.Errorf("%s: %s not found", archive, name)
	}
	return data, err
}

// Extract unpacks a release tarball below dir through an os.Root, so no
// entry can escape it.
func Extract(archive, dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return Walk(archive, func(hdr *tar.Header, r io.Reader) error {
		switch hdr.Typeflag {
		case tar.TypeDir:
			return root.MkdirAll(hdr.Name, 0o750)
		case tar.TypeReg:
			f, err := root.OpenFile(hdr.Name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode&0o755))
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, r); err != nil {
				_ = f.Close()
				return err
			}
			return f.Close()
		default:
			return fmt.Errorf("%s: unexpected entry type in release tarball", hdr.Name)
		}
	})
}

// Walk calls fn for every entry of a .tar.gz.
func Walk(archive string, fn func(*tar.Header, io.Reader) error) error {
	f, err := os.Open(archive) //nolint:gosec // G304: release path from the command line
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := fn(hdr, tr); err != nil {
			return err
		}
	}
}
