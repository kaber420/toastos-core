// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package updater

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ExtractTarGz safely extracts tarPath into destDir, rejecting path traversal and unsafe symlinks.
// It returns the package root directory (either destDir or a single top-level directory containing bin/).
func ExtractTarGz(tarPath, destDir string) (string, error) {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", fmt.Errorf("create extract dir: %w", err)
	}
	cleanDest, err := filepath.Abs(destDir)
	if err != nil {
		return "", fmt.Errorf("resolve extract dir: %w", err)
	}
	destPrefix := cleanDest + string(filepath.Separator)

	f, err := os.Open(tarPath)
	if err != nil {
		return "", fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return "", fmt.Errorf("open gzip stream: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", fmt.Errorf("read tar entry: %w", err)
		}

		name := filepath.Clean(hdr.Name)
		if name == "." {
			continue
		}
		if filepath.IsAbs(name) || strings.HasPrefix(name, "..") || strings.Contains(name, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("unsafe path in archive: %q", hdr.Name)
		}

		target := filepath.Join(cleanDest, name)
		if target != cleanDest && !strings.HasPrefix(target, destPrefix) {
			return "", fmt.Errorf("archive entry escapes destination: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)&0o777); err != nil {
				return "", fmt.Errorf("create directory %s: %w", name, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return "", fmt.Errorf("create parent dir for %s: %w", name, err)
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return "", fmt.Errorf("create file %s: %w", name, err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				_ = out.Close()
				return "", fmt.Errorf("extract file %s: %w", name, err)
			}
			if err := out.Close(); err != nil {
				return "", fmt.Errorf("close file %s: %w", name, err)
			}
		case tar.TypeSymlink:
			if filepath.IsAbs(hdr.Linkname) {
				return "", fmt.Errorf("absolute symlink rejected: %q -> %q", hdr.Name, hdr.Linkname)
			}
			resolved := filepath.Clean(filepath.Join(filepath.Dir(target), hdr.Linkname))
			if resolved != cleanDest && !strings.HasPrefix(resolved, destPrefix) {
				return "", fmt.Errorf("symlink escapes destination: %q -> %q", hdr.Name, hdr.Linkname)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return "", fmt.Errorf("create parent dir for symlink %s: %w", name, err)
			}
			_ = os.Remove(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return "", fmt.Errorf("create symlink %s: %w", name, err)
			}
		default:
			// Ignore unsupported special entries (devices, FIFOs, PAX headers).
		}
	}

	if fi, err := os.Stat(filepath.Join(cleanDest, "bin")); err == nil && fi.IsDir() {
		return cleanDest, nil
	}
	entries, err := os.ReadDir(cleanDest)
	if err != nil {
		return "", fmt.Errorf("scan extracted archive: %w", err)
	}
	if len(entries) == 1 && entries[0].IsDir() {
		candidate := filepath.Join(cleanDest, entries[0].Name())
		if fi, err := os.Stat(filepath.Join(candidate, "bin")); err == nil && fi.IsDir() {
			return candidate, nil
		}
	}
	return "", errors.New("extracted archive does not contain a bin/ directory")
}

// ValidatePackage ensures all required binaries, systemd units, configs, PAM, and UI assets exist.
func ValidatePackage(pkgRoot string) error {
	var missing []string

	for _, b := range ServiceBins {
		if !fileExists(filepath.Join(pkgRoot, "bin", b)) {
			missing = append(missing, "bin/"+b)
		}
	}
	for _, u := range SystemdUnits {
		if !fileExists(filepath.Join(pkgRoot, "systemd", u)) {
			missing = append(missing, "systemd/"+u)
		}
	}
	for _, c := range ConfigFiles {
		if !fileExists(filepath.Join(pkgRoot, "etc", "casaos", c)) {
			missing = append(missing, "etc/casaos/"+c)
		}
	}
	if !fileExists(filepath.Join(pkgRoot, "etc", "pam.d", "pwauth")) {
		missing = append(missing, "etc/pam.d/pwauth")
	}
	if !fileExists(filepath.Join(pkgRoot, "www", "index.html")) {
		missing = append(missing, "www/index.html")
	}

	if len(missing) > 0 {
		return fmt.Errorf("package is incomplete, missing: %s", strings.Join(missing, ", "))
	}
	return nil
}

func fileExists(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}
