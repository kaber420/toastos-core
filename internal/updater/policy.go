// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/IceWhaleTech/CasaOS/pkg/utils/version"
)

// VersionManifest describes the signed version.json payload.
type VersionManifest struct {
	Version    string `json:"version"`
	MinVersion string `json:"min_version,omitempty"`
	ChangeLog  string `json:"change_log,omitempty"`
}

type versionEnvelope struct {
	Data *VersionManifest `json:"data"`
}

// ParseVersionManifest parses either {"data":{...}} or a flat {...} version manifest.
func ParseVersionManifest(data []byte) (VersionManifest, error) {
	var env versionEnvelope
	if err := json.Unmarshal(data, &env); err == nil && env.Data != nil {
		if strings.TrimSpace(env.Data.Version) == "" {
			return VersionManifest{}, errors.New("version.json is missing data.version")
		}
		return *env.Data, nil
	}

	var flat VersionManifest
	if err := json.Unmarshal(data, &flat); err != nil {
		return VersionManifest{}, fmt.Errorf("parse version.json: %w", err)
	}
	if strings.TrimSpace(flat.Version) == "" {
		return VersionManifest{}, errors.New("version.json is missing version")
	}
	return flat, nil
}

// ValidateBaseURL enforces HTTPS unless insecureLAN is explicitly enabled.
func ValidateBaseURL(raw string, insecureLAN bool) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("base URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid base URL: %w", err)
	}
	if u.Host == "" {
		return "", errors.New("base URL must include a host")
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// Always allowed.
	case "http":
		if !insecureLAN {
			return "", errors.New("plain HTTP is blocked; use HTTPS or pass --insecure-lan for LAN lab testing")
		}
	default:
		return "", fmt.Errorf("unsupported URL scheme %q (use https://)", u.Scheme)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// ValidateVersionTransition blocks silent downgrades and enforces min_version when downgrading.
func ValidateVersionTransition(localVer, targetVer, minVer string, allowDowngrade bool) error {
	targetVer = strings.TrimSpace(targetVer)
	if targetVer == "" {
		return errors.New("target version is empty")
	}
	if strings.TrimSpace(localVer) == "" {
		return nil
	}
	if version.Compare(targetVer, localVer) < 0 {
		if !allowDowngrade {
			return fmt.Errorf("downgrade from %s to %s is blocked (pass --allow-downgrade to permit)", localVer, targetVer)
		}
		if strings.TrimSpace(minVer) != "" && version.Compare(targetVer, minVer) < 0 {
			return fmt.Errorf("target version %s is below minimum allowed version %s", targetVer, minVer)
		}
	}
	return nil
}
