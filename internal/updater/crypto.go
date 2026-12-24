// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// EmbeddedPubKeysHex can be injected at build time via:
// -ldflags "-X github.com/IceWhaleTech/CasaOS/internal/updater.EmbeddedPubKeysHex=<hex1>,<hex2>"
var EmbeddedPubKeysHex = ""

// GenerateKeypair generates an Ed25519 signing keypair in outDir.
func GenerateKeypair(outDir string) (privPath, pubPath string, err error) {
	if strings.TrimSpace(outDir) == "" {
		return "", "", errors.New("out directory is required")
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create output directory: %w", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	privPath = filepath.Join(outDir, "toast-release.key")
	pubPath = filepath.Join(outDir, "toast-release.pub")

	if err := os.WriteFile(privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return "", "", fmt.Errorf("write private key: %w", err)
	}
	if err := os.WriteFile(pubPath, []byte(hex.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return "", "", fmt.Errorf("write public key: %w", err)
	}
	return privPath, pubPath, nil
}

// SignFile signs filePath with a hex-encoded Ed25519 private key and writes <filePath>.sig.
func SignFile(privKeyPath, filePath string) (string, error) {
	keyRaw, err := os.ReadFile(privKeyPath)
	if err != nil {
		return "", fmt.Errorf("read private key: %w", err)
	}
	keyBytes, err := hex.DecodeString(strings.TrimSpace(string(keyRaw)))
	if err != nil {
		return "", fmt.Errorf("decode private key hex: %w", err)
	}
	if len(keyBytes) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("invalid private key length: got %d, want %d", len(keyBytes), ed25519.PrivateKeySize)
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", fmt.Errorf("read file to sign: %w", err)
	}
	sig := ed25519.Sign(ed25519.PrivateKey(keyBytes), data)

	sigPath := filePath + ".sig"
	if err := os.WriteFile(sigPath, []byte(hex.EncodeToString(sig)+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("write signature: %w", err)
	}
	return sigPath, nil
}

// LoadPublicKeys loads hex-encoded Ed25519 public keys from EmbeddedPubKeysHex
// and an optional public key file path.
func LoadPublicKeys(extraPubKeyPath string) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey

	if strings.TrimSpace(EmbeddedPubKeysHex) != "" {
		for _, part := range strings.Split(EmbeddedPubKeysHex, ",") {
			pk, err := parsePublicKeyHex(part)
			if err != nil {
				return nil, fmt.Errorf("invalid embedded public key: %w", err)
			}
			keys = append(keys, pk)
		}
	}

	if strings.TrimSpace(extraPubKeyPath) != "" {
		raw, err := os.ReadFile(extraPubKeyPath)
		if err != nil {
			return nil, fmt.Errorf("read public key file: %w", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			pk, err := parsePublicKeyHex(line)
			if err != nil {
				return nil, fmt.Errorf("invalid public key in %s: %w", extraPubKeyPath, err)
			}
			keys = append(keys, pk)
		}
	}

	return keys, nil
}

func parsePublicKeyHex(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("got %d bytes, want %d", len(b), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// VerifySignature verifies a hex-encoded Ed25519 signature over data against any key in pubKeys.
func VerifySignature(data, sigHex []byte, pubKeys []ed25519.PublicKey) error {
	if len(pubKeys) == 0 {
		return errors.New("no trusted public keys available")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(string(sigHex)))
	if err != nil {
		return fmt.Errorf("decode signature hex: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature length: got %d, want %d", len(sig), ed25519.SignatureSize)
	}
	for _, pk := range pubKeys {
		if ed25519.Verify(pk, data, sig) {
			return nil
		}
	}
	return errors.New("signature verification failed")
}

// ParseSHA256Sums extracts the expected SHA256 hex digest for filename from a SHA256SUMS file.
func ParseSHA256Sums(content []byte, filename string) (string, error) {
	target := filepath.Base(filename)
	for _, line := range strings.Split(string(content), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hashHex := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "./")
		name = strings.TrimPrefix(name, "*")
		if filepath.Base(name) == target {
			if len(hashHex) != 64 {
				return "", fmt.Errorf("invalid sha256 length for %s", target)
			}
			return hashHex, nil
		}
	}
	return "", fmt.Errorf("entry for %s not found in SHA256SUMS", target)
}

// VerifySHA256 computes the SHA256 digest of filePath and compares it with expectedHex.
func VerifySHA256(filePath, expectedHex string) error {
	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open file for sha256: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash file: %w", err)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	expected := strings.ToLower(strings.TrimSpace(expectedHex))
	if actual != expected {
		return fmt.Errorf("sha256 mismatch: expected %s, got %s", expected, actual)
	}
	return nil
}
