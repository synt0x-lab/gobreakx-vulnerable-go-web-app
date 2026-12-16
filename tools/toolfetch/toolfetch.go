// Package toolfetch downloads pinned release files that are not Go modules
// (scanner binaries, rule packs), verifies their SHA-256 and caches them in
// .tools/. Updating a pin means changing the version and every
// checksum in one reviewed change, choosing a release at least 14 days old.
package toolfetch

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Pin is a pinned download.
type Pin struct {
	Name    string
	Version string
	// Assets maps GOOS/GOARCH ("any" for platform-independent files) to the
	// download URL and its SHA-256.
	Assets map[string]Asset
	// Archive is true for a .tar.gz that is extracted into a directory.
	Archive bool
}

// Asset is a release file.
type Asset struct{ URL, SHA256 string }

// Pins lists every pinned download.
var Pins = map[string]Pin{
	// Opengrep v2.1.0 (2026-11-25), LGPL-2.1. Checksums are GitHub's asset
	// digests, verified for linux/amd64 by download on 2026-12-15.
	"opengrep": {
		Name: "opengrep", Version: "2.1.0",
		Assets: map[string]Asset{
			"linux/amd64":  {"https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_x86", "d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974"},
			"linux/arm64":  {"https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_linux_aarch64", "3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092"},
			"darwin/arm64": {"https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_osx_arm64", "0beb60121c3f1702c0aee34c0a7ca02599902f16676f54e4a95f317838f19bdd"},
			"darwin/amd64": {"https://github.com/opengrep/opengrep/releases/download/v2.1.0/opengrep_osx_x86", "4009b6fa5c45e027835b54837eedf7aa5ea7d778c77a9f98f27cfbc463b2a0da"},
		},
	},
	// The CodeQL bundle (CLI and query packs) v2.27.6 (2026-11-24), GitHub
	// CodeQL Terms and Conditions: analysis of an open-source codebase is
	// permitted; the bundle is never redistributed. Checksum: GitHub's
	// asset digest, verified by download on 2026-12-15. Extracted by the
	// bench runner with tar, which keeps the executables' modes.
	"codeql-bundle": {
		Name: "codeql-bundle", Version: "2.27.6",
		Assets: map[string]Asset{
			"linux/amd64": {"https://github.com/github/codeql-action/releases/download/codeql-bundle-v2.27.6/codeql-bundle-linux64.tar.gz", "89824352b54c92eaff54dfcd27cfada6cb579a4c09d6668eba01a32d5a63745d"},
		},
	},
	// opengrep/opengrep-rules at its last commit (2025-01-26), LGPL-2.1 with
	// the Commons Clause. Fetched at measurement time, never
	// vendored. Checksum of the GitHub source archive, 2026-12-15.
	"opengrep-rules": {
		Name: "opengrep-rules", Version: "f1d2b562b414783763fd02a6ed2736eaed622efa", Archive: true,
		Assets: map[string]Asset{
			"any": {"https://codeload.github.com/opengrep/opengrep-rules/tar.gz/f1d2b562b414783763fd02a6ed2736eaed622efa", "9a5f1cd5c625418cc1c776120123e2d4371df9bb66e099426b17c3488e13619d"},
		},
	},
}

const maxBytes = 1 << 30

// Fetch returns the local path of a pinned tool (a file) or rule pack (a
// directory), downloading and verifying it if needed. cacheDir is usually
// <repo>/.tools.
func Fetch(cacheDir, name string) (path string, sha string, err error) {
	p, ok := Pins[name]
	if !ok {
		return "", "", fmt.Errorf("unknown pin %q", name)
	}
	a, ok := p.Assets["any"]
	if !ok {
		a, ok = p.Assets[runtime.GOOS+"/"+runtime.GOARCH]
	}
	if !ok {
		return "", "", fmt.Errorf("%s: no pinned asset for %s/%s", name, runtime.GOOS, runtime.GOARCH)
	}
	dl := filepath.Join(cacheDir, name+"-"+p.Version+".download")
	if err := verify(dl, a.SHA256); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(os.Stderr, "toolfetch: cached %s is invalid (%v); downloading again\n", dl, err)
		}
		if err := download(a.URL, dl, a.SHA256); err != nil {
			return "", "", fmt.Errorf("%s: %w", name, err)
		}
	}
	if !p.Archive {
		return dl, a.SHA256, nil
	}
	dir := filepath.Join(cacheDir, name+"-"+p.Version)
	if err := os.RemoveAll(dir); err != nil {
		return "", "", err
	}
	if err := untar(dl, dir); err != nil {
		return "", "", fmt.Errorf("%s: %w", name, err)
	}
	return dir, a.SHA256, nil
}

func verify(path, want string) error {
	f, err := os.Open(path) //nolint:gosec // G304: cache path built from the pin table
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum %s, want %s", got, want)
	}
	return nil
}

func download(url, dst, want string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "download-*.part")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	client := &http.Client{Timeout: 10 * time.Minute}
	resp, err := client.Get(url) //nolint:noctx // one-shot CLI download
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxBytes)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("checksum mismatch for %s: got %s, want %s", url, got, want)
	}
	if err := os.Chmod(tmp.Name(), 0o755); err != nil { //nolint:gosec // G302: executable tool
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

// untar extracts a verified .tar.gz into dir, dropping the top directory
// and refusing anything but regular files and directories inside dir.
func untar(archive, dir string) error {
	f, err := os.Open(archive) //nolint:gosec // G304: verified cache file
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		_, rel, ok := strings.Cut(hdr.Name, "/")
		if !ok || rel == "" {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(rel, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := root.MkdirAll(filepath.Dir(rel), 0o750); err != nil {
				return err
			}
			out, err := root.Create(rel)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, maxBytes)); err != nil {
				_ = out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		}
	}
}
