// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IceWhaleTech/CasaOS/model"
)

func TestRenderFirewallNftables(t *testing.T) {
	disabled := RenderFirewallNftables(FirewallConfig{Enabled: false})
	if !strings.Contains(disabled, "delete table "+FirewallTableName) {
		t.Fatalf("expected delete table when disabled, got:\n%s", disabled)
	}

	enabled := RenderFirewallNftables(FirewallConfig{
		Enabled:           true,
		TrustedInterfaces: []string{"eth0.10", "zt*"},
		ProtectPanel:      true,
		ProtectSSH:        true,
		ProtectSamba:      true,
		PanelPort:         8080,
		SSHPort:           22,
	})
	for _, want := range []string{
		"table " + FirewallTableName,
		"type filter hook input priority 0; policy accept;",
		`iifname "lo" accept`,
		"ct state established,related accept",
		`iifname "eth0.10" accept`,
		`iifname "zt*" accept`,
		"tcp dport { 22, 139, 445, 8080 } drop",
		"udp dport { 137, 138 } drop",
	} {
		if !strings.Contains(enabled, want) {
			t.Fatalf("missing %q in rendered nftables:\n%s", want, enabled)
		}
	}
	if strings.Contains(enabled, "hook forward") {
		t.Fatalf("must not touch forward hook:\n%s", enabled)
	}
}

func TestValidateFirewallConfig(t *testing.T) {
	if err := validateFirewallConfig(FirewallConfig{Enabled: true, PanelPort: 80, SSHPort: 22}); err == nil {
		t.Fatalf("expected error when enabled without trusted interfaces")
	}
	if err := validateFirewallConfig(FirewallConfig{Enabled: true, TrustedInterfaces: []string{"eth0;rm"}, PanelPort: 80, SSHPort: 22}); err == nil {
		t.Fatalf("expected error for invalid interface name")
	}
}

func TestFirewallAutoRollbackAndConfirm(t *testing.T) {
	tmp := t.TempDir()
	var mu sync.Mutex
	var calls []string

	m := &firewallManager{
		cfg:         defaultFirewallConfig(),
		configPath:  filepath.Join(tmp, "firewall.json"),
		nftPath:     filepath.Join(tmp, "99-toastos-mgmt.nft"),
		lookNft:     func() bool { return true },
		listIfaces:  func(_ []string) []model.FirewallInterface { return []model.FirewallInterface{} },
		rollbackMin: 50 * time.Millisecond,
		runNft: func(args []string, stdin string) error {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, strings.Join(args, " "))
			return nil
		},
	}

	st, err := m.Update(model.FirewallConfigRequest{
		Enabled:           true,
		TrustedInterfaces: []string{"eth0"},
		ProtectPanel:      true,
		ProtectSSH:        true,
		PanelPort:         80,
		SSHPort:           22,
		RollbackSeconds:   1,
	})
	if err != nil {
		t.Fatalf("unexpected Update error: %v", err)
	}
	if !st.PendingConfirm || !st.Enabled {
		t.Fatalf("expected pending enabled state: %+v", st)
	}

	// Trigger auto-rollback directly (same callback invoked by time.AfterFunc).
	m.autoRollback(m.generation)
	st = m.GetStatus()
	if st.PendingConfirm || st.Enabled {
		t.Fatalf("expected auto-rollback to revert firewall: %+v", st)
	}

	// Now update and confirm explicitly.
	_, err = m.Update(model.FirewallConfigRequest{
		Enabled:           true,
		TrustedInterfaces: []string{"zt*"},
		ProtectPanel:      true,
		ProtectSSH:        true,
		PanelPort:         80,
		SSHPort:           22,
		RollbackSeconds:   5,
	})
	if err != nil {
		t.Fatalf("unexpected Update error: %v", err)
	}
	st, err = m.Confirm()
	if err != nil {
		t.Fatalf("unexpected Confirm error: %v", err)
	}
	if st.PendingConfirm || !st.Enabled {
		t.Fatalf("expected confirmed enabled state: %+v", st)
	}
	if _, err := os.Stat(m.configPath); err != nil {
		t.Fatalf("expected persisted config file: %v", err)
	}
	if _, err := os.Stat(m.nftPath); err != nil {
		t.Fatalf("expected persisted nft file: %v", err)
	}
}
