// SPDX-License-Identifier: GPL-3.0-or-later

package model

type SshServiceStatus struct {
	Running           bool   `json:"running"`
	Enabled           bool   `json:"enabled"`
	UnitName          string `json:"unit_name"`
	Version           string `json:"version"`
	Port              int    `json:"port"`
	PasswordAuth      bool   `json:"password_auth"`
	PermitRootLogin   string `json:"permit_root_login"`
	RestrictGroup     bool   `json:"restrict_group"`
	TwoFAEnabled      bool   `json:"two_fa_enabled"`
	ConfigValid       bool   `json:"config_valid"`
	Managed           bool   `json:"managed"`
	HasAuthorizedKeys bool   `json:"has_authorized_keys"`
}

type SshServiceConfigRequest struct {
	Enabled         *bool  `json:"enabled"`
	Port            int    `json:"port"`
	PasswordAuth    *bool  `json:"password_auth"`
	PermitRootLogin string `json:"permit_root_login"`
	RestrictGroup   *bool  `json:"restrict_group"`
	TwoFAEnabled    *bool  `json:"two_fa_enabled"`
}

type SshKeyUser struct {
	Username   string `json:"username"`
	UID        int    `json:"uid"`
	InToastSSH bool   `json:"in_toastssh"`
	KeyCount   int    `json:"key_count"`
}

type SshAuthorizedKey struct {
	Index       int    `json:"index"`
	Type        string `json:"type"`
	Key         string `json:"key"`
	Comment     string `json:"comment"`
	Fingerprint string `json:"fingerprint"`
}

type SshAddKeyRequest struct {
	PublicKey string `json:"public_key"`
}

type SshSession struct {
	PID       int    `json:"pid"`
	User      string `json:"user"`
	Remote    string `json:"remote"`
	TTY       string `json:"tty"`
	StartedAt string `json:"started_at"`
}
