// SPDX-License-Identifier: GPL-3.0-or-later

package model

// FaillockEntry represents a user's current pam_faillock state.
type FaillockEntry struct {
	Username    string `json:"username"`
	Attempts    int    `json:"attempts"`
	Locked      bool   `json:"locked"`
	LastFailure string `json:"last_failure,omitempty"`
	Source      string `json:"source,omitempty"`
}

// FaillockStatus reports pam_faillock availability, policy and user entries.
type FaillockStatus struct {
	Available     bool            `json:"available"`
	DenyThreshold int             `json:"deny_threshold"`
	UnlockTimeSec int             `json:"unlock_time_sec"`
	Entries       []FaillockEntry `json:"entries"`
}

// AuthFailureEvent represents a parsed failed authentication line from journald.
type AuthFailureEvent struct {
	Timestamp string `json:"timestamp"`
	Service   string `json:"service"`
	User      string `json:"user,omitempty"`
	SourceIP  string `json:"source_ip,omitempty"`
	Message   string `json:"message"`
}

// FirewallInterface describes a host network interface selectable as trusted.
type FirewallInterface struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Addresses []string `json:"addresses"`
	State     string   `json:"state"`
	Trusted   bool     `json:"trusted"`
}

// FirewallConfigRequest represents a desired management-plane firewall config.
type FirewallConfigRequest struct {
	Enabled           bool     `json:"enabled"`
	TrustedInterfaces []string `json:"trusted_interfaces"`
	ProtectPanel      bool     `json:"protect_panel"`
	ProtectSSH        bool     `json:"protect_ssh"`
	ProtectSamba      bool     `json:"protect_samba"`
	PanelPort         int      `json:"panel_port"`
	SSHPort           int      `json:"ssh_port"`
	RollbackSeconds   int      `json:"rollback_seconds"`
}

// FirewallStatus reports live firewall state and pending confirmation window.
type FirewallStatus struct {
	Available            bool                `json:"available"`
	Enabled              bool                `json:"enabled"`
	Applied              bool                `json:"applied"`
	TableName            string              `json:"table_name"`
	TrustedInterfaces    []string            `json:"trusted_interfaces"`
	AvailableInterfaces  []FirewallInterface `json:"available_interfaces"`
	ProtectPanel         bool                `json:"protect_panel"`
	ProtectSSH           bool                `json:"protect_ssh"`
	ProtectSamba         bool                `json:"protect_samba"`
	PanelPort            int                 `json:"panel_port"`
	SSHPort              int                 `json:"ssh_port"`
	PendingConfirm       bool                `json:"pending_confirm"`
	RollbackDeadline     string              `json:"rollback_deadline,omitempty"`
	RollbackRemainingSec int                 `json:"rollback_remaining_sec,omitempty"`
	LastError            string              `json:"last_error,omitempty"`
}
