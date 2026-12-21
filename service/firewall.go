// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/config"
)

const (
	FirewallConfigJSONPath     = "/etc/casaos/firewall.json"
	FirewallNftPath            = "/etc/nftables.d/99-toastos-mgmt.nft"
	FirewallTableName          = "inet toastos_mgmt"
	FirewallDefaultRollbackSec = 45
	FirewallMinRollbackSec     = 30
	FirewallMaxRollbackSec     = 60
)

var validNftIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.:+*@-]{1,32}$`)

// FirewallConfig stores ToastOS management-plane input firewall configuration.
type FirewallConfig struct {
	Enabled           bool     `json:"enabled"`
	TrustedInterfaces []string `json:"trusted_interfaces"`
	ProtectPanel      bool     `json:"protect_panel"`
	ProtectSSH        bool     `json:"protect_ssh"`
	ProtectSamba      bool     `json:"protect_samba"`
	PanelPort         int      `json:"panel_port"`
	SSHPort           int      `json:"ssh_port"`
}

type nftRunner func(args []string, stdin string) error

type firewallManager struct {
	mu          sync.Mutex
	cfg         FirewallConfig
	prevCfg     FirewallConfig
	applied     bool
	pending     bool
	deadline    time.Time
	generation  uint64
	timer       *time.Timer
	lastError   string
	configPath  string
	nftPath     string
	runNft      nftRunner
	lookNft     func() bool
	listIfaces  func(trusted []string) []model.FirewallInterface
	rollbackMin time.Duration
}

func defaultFirewallConfig() FirewallConfig {
	panelPort := 80
	if config.ServerInfo != nil && len(config.ServerInfo.HttpPort) > 0 {
		if p, err := strconv.Atoi(config.ServerInfo.HttpPort); err == nil && p > 0 && p <= 65535 {
			panelPort = p
		}
	}
	return FirewallConfig{
		Enabled:           false,
		TrustedInterfaces: []string{},
		ProtectPanel:      true,
		ProtectSSH:        true,
		ProtectSamba:      true,
		PanelPort:         panelPort,
		SSHPort:           22,
	}
}

func findNftBinary() string {
	if p, err := exec.LookPath("nft"); err == nil && p != "" {
		return p
	}
	for _, candidate := range []string{"/usr/sbin/nft", "/sbin/nft"} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

func defaultNftRunner(args []string, stdin string) error {
	bin := findNftBinary()
	if bin == "" {
		return fmt.Errorf("nft binary not found")
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nft %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

func defaultLookNft() bool {
	return findNftBinary() != ""
}

func newFirewallManager() *firewallManager {
	m := &firewallManager{
		cfg:        defaultFirewallConfig(),
		configPath: FirewallConfigJSONPath,
		nftPath:    FirewallNftPath,
		runNft:     defaultNftRunner,
		lookNft:    defaultLookNft,
		listIfaces: listFirewallInterfaces,
	}
	m.loadFromDisk()
	return m
}

func (m *firewallManager) loadFromDisk() {
	data, err := os.ReadFile(m.configPath)
	if err != nil {
		return
	}
	var cfg FirewallConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return
	}
	m.cfg = normalizeFirewallConfig(cfg)
	m.applied = m.cfg.Enabled
}

func normalizeFirewallConfig(cfg FirewallConfig) FirewallConfig {
	def := defaultFirewallConfig()
	if cfg.PanelPort <= 0 || cfg.PanelPort > 65535 {
		cfg.PanelPort = def.PanelPort
	}
	if cfg.SSHPort <= 0 || cfg.SSHPort > 65535 {
		cfg.SSHPort = 22
	}
	seen := make(map[string]struct{}, len(cfg.TrustedInterfaces))
	clean := make([]string, 0, len(cfg.TrustedInterfaces))
	for _, raw := range cfg.TrustedInterfaces {
		iface := strings.TrimSpace(raw)
		if iface == "" {
			continue
		}
		if _, ok := seen[iface]; ok {
			continue
		}
		seen[iface] = struct{}{}
		clean = append(clean, iface)
	}
	sort.Strings(clean)
	cfg.TrustedInterfaces = clean
	return cfg
}

func validateFirewallConfig(cfg FirewallConfig) error {
	for _, iface := range cfg.TrustedInterfaces {
		if !validNftIfaceRe.MatchString(iface) {
			return fmt.Errorf("invalid interface name: %s", iface)
		}
	}
	if cfg.Enabled && len(cfg.TrustedInterfaces) == 0 {
		return fmt.Errorf("at least one trusted interface is required when firewall is enabled")
	}
	if cfg.PanelPort < 1 || cfg.PanelPort > 65535 {
		return fmt.Errorf("invalid panel port: %d", cfg.PanelPort)
	}
	if cfg.SSHPort < 1 || cfg.SSHPort > 65535 {
		return fmt.Errorf("invalid SSH port: %d", cfg.SSHPort)
	}
	return nil
}

// RenderFirewallNftables produces an idempotent nftables script affecting only the host input chain.
func RenderFirewallNftables(cfg FirewallConfig) string {
	cfg = normalizeFirewallConfig(cfg)
	var b strings.Builder
	b.WriteString("# Managed by ToastOS - do not edit manually\n")
	if !cfg.Enabled {
		b.WriteString("add table " + FirewallTableName + "\n")
		b.WriteString("flush table " + FirewallTableName + "\n")
		b.WriteString("delete table " + FirewallTableName + "\n")
		return b.String()
	}

	tcpSet := make(map[int]struct{})
	if cfg.ProtectPanel {
		tcpSet[cfg.PanelPort] = struct{}{}
	}
	if cfg.ProtectSSH {
		tcpSet[cfg.SSHPort] = struct{}{}
	}
	if cfg.ProtectSamba {
		tcpSet[139] = struct{}{}
		tcpSet[445] = struct{}{}
	}
	tcpPorts := make([]int, 0, len(tcpSet))
	for p := range tcpSet {
		tcpPorts = append(tcpPorts, p)
	}
	sort.Ints(tcpPorts)

	b.WriteString("add table " + FirewallTableName + "\n")
	b.WriteString("flush table " + FirewallTableName + "\n")
	b.WriteString("table " + FirewallTableName + " {\n")
	b.WriteString("\tchain input {\n")
	b.WriteString("\t\ttype filter hook input priority 0; policy accept;\n")
	b.WriteString("\t\tiifname \"lo\" accept\n")
	b.WriteString("\t\tct state established,related accept\n")
	for _, iface := range cfg.TrustedInterfaces {
		b.WriteString(fmt.Sprintf("\t\tiifname \"%s\" accept\n", iface))
	}
	if len(tcpPorts) > 0 {
		parts := make([]string, len(tcpPorts))
		for i, p := range tcpPorts {
			parts[i] = strconv.Itoa(p)
		}
		b.WriteString(fmt.Sprintf("\t\ttcp dport { %s } drop\n", strings.Join(parts, ", ")))
	}
	if cfg.ProtectSamba {
		b.WriteString("\t\tudp dport { 137, 138 } drop\n")
	}
	b.WriteString("\t}\n")
	b.WriteString("}\n")
	return b.String()
}

func classifyInterfaceType(name string) string {
	switch {
	case strings.HasPrefix(name, "zt"):
		return "zerotier"
	case strings.Contains(name, "."):
		return "vlan"
	case strings.HasPrefix(name, "wl"):
		return "wifi"
	case strings.HasPrefix(name, "en") || strings.HasPrefix(name, "eth"):
		return "ethernet"
	default:
		return "other"
	}
}

func listFirewallInterfaces(trusted []string) []model.FirewallInterface {
	trustedSet := make(map[string]struct{}, len(trusted))
	for _, t := range trusted {
		trustedSet[t] = struct{}{}
	}

	addrMap := make(map[string][]string)
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				addrMap[iface.Name] = append(addrMap[iface.Name], a.String())
			}
		}
	}

	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return []model.FirewallInterface{}
	}

	res := make([]model.FirewallInterface, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if name == "lo" ||
			strings.HasPrefix(name, "docker") ||
			strings.HasPrefix(name, "veth") ||
			strings.HasPrefix(name, "br-") {
			continue
		}
		state := "unknown"
		if raw, err := os.ReadFile(filepath.Join("/sys/class/net", name, "operstate")); err == nil {
			state = strings.TrimSpace(string(raw))
		}
		_, isTrusted := trustedSet[name]
		addrs := addrMap[name]
		if addrs == nil {
			addrs = []string{}
		}
		res = append(res, model.FirewallInterface{
			Name:      name,
			Type:      classifyInterfaceType(name),
			Addresses: addrs,
			State:     state,
			Trusted:   isTrusted,
		})
	}

	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res
}

func (m *firewallManager) statusLocked() model.FirewallStatus {
	rem := 0
	deadline := ""
	if m.pending {
		r := int(time.Until(m.deadline).Seconds())
		if r < 0 {
			r = 0
		}
		rem = r
		deadline = m.deadline.UTC().Format(time.RFC3339)
	}
	trusted := make([]string, len(m.cfg.TrustedInterfaces))
	copy(trusted, m.cfg.TrustedInterfaces)
	return model.FirewallStatus{
		Available:            m.lookNft(),
		Enabled:              m.cfg.Enabled,
		Applied:              m.applied,
		TableName:            FirewallTableName,
		TrustedInterfaces:    trusted,
		AvailableInterfaces:  m.listIfaces(trusted),
		ProtectPanel:         m.cfg.ProtectPanel,
		ProtectSSH:           m.cfg.ProtectSSH,
		ProtectSamba:         m.cfg.ProtectSamba,
		PanelPort:            m.cfg.PanelPort,
		SSHPort:              m.cfg.SSHPort,
		PendingConfirm:       m.pending,
		RollbackDeadline:     deadline,
		RollbackRemainingSec: rem,
		LastError:            m.lastError,
	}
}

func (m *firewallManager) persistLocked(cfg FirewallConfig) error {
	if err := os.MkdirAll(filepath.Dir(m.configPath), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(m.configPath, raw, 0o600); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.nftPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(m.nftPath, []byte(RenderFirewallNftables(cfg)), 0o644)
}

func (m *firewallManager) GetStatus() model.FirewallStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.statusLocked()
}

func (m *firewallManager) Update(req model.FirewallConfigRequest) (model.FirewallStatus, error) {
	cfg := normalizeFirewallConfig(FirewallConfig{
		Enabled:           req.Enabled,
		TrustedInterfaces: req.TrustedInterfaces,
		ProtectPanel:      req.ProtectPanel,
		ProtectSSH:        req.ProtectSSH,
		ProtectSamba:      req.ProtectSamba,
		PanelPort:         req.PanelPort,
		SSHPort:           req.SSHPort,
	})
	if err := validateFirewallConfig(cfg); err != nil {
		return m.GetStatus(), err
	}

	rollbackDur := time.Duration(req.RollbackSeconds) * time.Second
	if req.RollbackSeconds <= 0 {
		rollbackDur = FirewallDefaultRollbackSec * time.Second
	}
	if m.rollbackMin > 0 {
		if rollbackDur < m.rollbackMin {
			rollbackDur = m.rollbackMin
		}
	} else {
		if rollbackDur < FirewallMinRollbackSec*time.Second {
			rollbackDur = FirewallMinRollbackSec * time.Second
		}
		if rollbackDur > FirewallMaxRollbackSec*time.Second {
			rollbackDur = FirewallMaxRollbackSec * time.Second
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if !m.lookNft() {
		return m.statusLocked(), fmt.Errorf("nftables (nft) is not installed")
	}

	script := RenderFirewallNftables(cfg)
	if err := m.runNft([]string{"-c", "-f", "-"}, script); err != nil {
		m.lastError = err.Error()
		return m.statusLocked(), err
	}

	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	if !m.pending {
		m.prevCfg = m.cfg
	}

	if err := m.runNft([]string{"-f", "-"}, script); err != nil {
		m.lastError = err.Error()
		return m.statusLocked(), err
	}

	m.cfg = cfg
	m.applied = cfg.Enabled
	m.pending = true
	m.lastError = ""
	m.deadline = time.Now().Add(rollbackDur)
	m.generation++
	gen := m.generation

	m.timer = time.AfterFunc(rollbackDur, func() {
		m.autoRollback(gen)
	})

	return m.statusLocked(), nil
}

func (m *firewallManager) autoRollback(gen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.pending || m.generation != gen {
		return
	}
	prev := m.prevCfg
	script := RenderFirewallNftables(prev)
	if err := m.runNft([]string{"-f", "-"}, script); err != nil {
		m.lastError = "auto-rollback failed: " + err.Error()
	} else {
		m.lastError = "reverted automatically after confirmation timeout"
	}
	m.cfg = prev
	m.applied = prev.Enabled
	m.pending = false
	m.timer = nil
	m.deadline = time.Time{}
}

func (m *firewallManager) Confirm() (model.FirewallStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.pending {
		return m.statusLocked(), fmt.Errorf("no pending firewall change to confirm")
	}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.generation++
	if err := m.persistLocked(m.cfg); err != nil {
		m.lastError = err.Error()
		return m.statusLocked(), err
	}
	m.prevCfg = m.cfg
	m.pending = false
	m.deadline = time.Time{}
	m.lastError = ""
	return m.statusLocked(), nil
}

func (m *firewallManager) Rollback() (model.FirewallStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.pending {
		return m.statusLocked(), fmt.Errorf("no pending firewall change to rollback")
	}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.generation++
	prev := m.prevCfg
	script := RenderFirewallNftables(prev)
	if err := m.runNft([]string{"-f", "-"}, script); err != nil {
		m.lastError = err.Error()
		return m.statusLocked(), err
	}
	m.cfg = prev
	m.applied = prev.Enabled
	m.pending = false
	m.deadline = time.Time{}
	m.lastError = ""
	return m.statusLocked(), nil
}

func (s *securityService) GetFirewallStatus() model.FirewallStatus {
	return s.fw.GetStatus()
}

func (s *securityService) UpdateFirewall(req model.FirewallConfigRequest) (model.FirewallStatus, error) {
	return s.fw.Update(req)
}

func (s *securityService) ConfirmFirewall() (model.FirewallStatus, error) {
	return s.fw.Confirm()
}

func (s *securityService) RollbackFirewall() (model.FirewallStatus, error) {
	return s.fw.Rollback()
}
