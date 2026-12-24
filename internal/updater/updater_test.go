// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package updater

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestEd25519SignAndVerify(t *testing.T) {
	tmp := t.TempDir()
	privPath, pubPath, err := GenerateKeypair(tmp)
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}

	target := filepath.Join(tmp, "version.json")
	data := []byte(`{"data":{"version":"0.0.1-dev.2","min_version":"0.0.1-dev.1"}}`)
	if err := os.WriteFile(target, data, 0o644); err != nil {
		t.Fatalf("write target: %v", err)
	}

	sigPath, err := SignFile(privPath, target)
	if err != nil {
		t.Fatalf("SignFile: %v", err)
	}
	sigHex, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatalf("read sig: %v", err)
	}

	origEmbedded := EmbeddedPubKeysHex
	EmbeddedPubKeysHex = ""
	t.Cleanup(func() { EmbeddedPubKeysHex = origEmbedded })

	keys, err := LoadPublicKeys(pubPath)
	if err != nil {
		t.Fatalf("LoadPublicKeys: %v", err)
	}
	if err := VerifySignature(data, sigHex, keys); err != nil {
		t.Fatalf("expected valid signature, got error: %v", err)
	}

	tampered := []byte(`{"data":{"version":"0.0.1-dev.9"}}`)
	if err := VerifySignature(tampered, sigHex, keys); err == nil {
		t.Fatal("expected tampered data verification to fail")
	}

	otherDir := t.TempDir()
	_, otherPub, err := GenerateKeypair(otherDir)
	if err != nil {
		t.Fatalf("GenerateKeypair other: %v", err)
	}
	otherKeys, err := LoadPublicKeys(otherPub)
	if err != nil {
		t.Fatalf("LoadPublicKeys other: %v", err)
	}
	if err := VerifySignature(data, sigHex, otherKeys); err == nil {
		t.Fatal("expected wrong key verification to fail")
	}
}

func TestParseAndVerifySHA256(t *testing.T) {
	tmp := t.TempDir()
	f := filepath.Join(tmp, "toastos-0.0.1-dev.1-linux-arm64.tar.gz")
	content := []byte("toast-test-payload")
	if err := os.WriteFile(f, content, 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	sum := sha256.Sum256(content)
	hexSum := hex.EncodeToString(sum[:])

	sumsFile := []byte(hexSum + "  toastos-0.0.1-dev.1-linux-arm64.tar.gz\n")
	got, err := ParseSHA256Sums(sumsFile, "toastos-0.0.1-dev.1-linux-arm64.tar.gz")
	if err != nil {
		t.Fatalf("ParseSHA256Sums: %v", err)
	}
	if got != hexSum {
		t.Fatalf("got %s, want %s", got, hexSum)
	}
	if err := VerifySHA256(f, got); err != nil {
		t.Fatalf("VerifySHA256: %v", err)
	}
	if err := VerifySHA256(f, "0000000000000000000000000000000000000000000000000000000000000000"); err == nil {
		t.Fatal("expected mismatch error")
	}
}

func TestValidateBaseURL(t *testing.T) {
	if _, err := ValidateBaseURL("https://example.com/releases/", false); err != nil {
		t.Fatalf("https should be allowed: %v", err)
	}
	if _, err := ValidateBaseURL("http://192.168.66.10:8080", false); err == nil {
		t.Fatal("http should be blocked when insecureLAN=false")
	}
	got, err := ValidateBaseURL("http://192.168.66.10:8080/", true)
	if err != nil {
		t.Fatalf("http should be allowed when insecureLAN=true: %v", err)
	}
	if got != "http://192.168.66.10:8080" {
		t.Fatalf("unexpected trimmed URL: %s", got)
	}
}

func TestValidateVersionTransition(t *testing.T) {
	if err := ValidateVersionTransition("0.0.1-dev.1", "0.0.1-dev.2", "0.0.1-dev.1", false); err != nil {
		t.Fatalf("upgrade should be allowed: %v", err)
	}
	if err := ValidateVersionTransition("0.0.1-dev.2", "0.0.1-dev.1", "0.0.1-dev.1", false); err == nil {
		t.Fatal("silent downgrade should be blocked")
	}
	if err := ValidateVersionTransition("0.0.1-dev.3", "0.0.1-dev.2", "0.0.1-dev.2", true); err != nil {
		t.Fatalf("allowed downgrade >= min_version should pass: %v", err)
	}
	if err := ValidateVersionTransition("0.0.1-dev.3", "0.0.1-dev.1", "0.0.1-dev.2", true); err == nil {
		t.Fatal("downgrade below min_version should be blocked")
	}
}

func writeTestTarGz(t *testing.T, path string, files map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create tar: %v", err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()
	for name, body := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o644,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write header %s: %v", name, err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("write body %s: %v", name, err)
		}
	}
}

func TestExtractTarGzTraversalBlocked(t *testing.T) {
	tmp := t.TempDir()
	evilTar := filepath.Join(tmp, "evil.tar.gz")
	writeTestTarGz(t, evilTar, map[string]string{
		"../escape.txt": "nope",
	})
	if _, err := ExtractTarGz(evilTar, filepath.Join(tmp, "out")); err == nil {
		t.Fatal("expected path traversal archive to fail")
	}

	okTar := filepath.Join(tmp, "ok.tar.gz")
	writeTestTarGz(t, okTar, map[string]string{
		"bin/casaos": "ok",
	})
	root, err := ExtractTarGz(okTar, filepath.Join(tmp, "ok-out"))
	if err != nil {
		t.Fatalf("expected valid archive to extract: %v", err)
	}
	if !fileExists(filepath.Join(root, "bin", "casaos")) {
		t.Fatal("expected extracted bin/casaos")
	}
}

func TestPruneBackups(t *testing.T) {
	tmp := t.TempDir()
	names := []string{
		"20261221-100000",
		"20261221-110000",
		"20261221-120000",
		"20261221-130000",
	}
	for _, n := range names {
		if err := os.MkdirAll(filepath.Join(tmp, n), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", n, err)
		}
	}
	if err := PruneBackups(tmp, 2); err != nil {
		t.Fatalf("PruneBackups: %v", err)
	}
	remaining, err := listBackupDirsDesc(tmp)
	if err != nil {
		t.Fatalf("listBackupDirsDesc: %v", err)
	}
	if len(remaining) != 2 || remaining[0] != "20261221-130000" || remaining[1] != "20261221-120000" {
		t.Fatalf("unexpected remaining backups: %v", remaining)
	}
}
