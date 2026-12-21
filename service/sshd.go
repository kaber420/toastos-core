// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/utils/file"
	"golang.org/x/crypto/ssh"
)

const (
	SshdManagedHeader  = "# Managed by ToastOS - do not edit manually"
	SshdDropInPath     = "/etc/ssh/sshd_config.d/99-toastos.conf"
	SshdConfigJSONPath = "/etc/casaos/sshd.json"
	SshdPamPath        = "/etc/pam.d/sshd"
	SshdPamBackupPath  = "/etc/pam.d/sshd.bak.toastos"
	SshdPam2FAMarker   = "# toastos-ssh-2fa"
	SshdPam2FALine     = "auth required pam_google_authenticator.so nullok " + SshdPam2FAMarker
	SshDefaultGroup    = "toastssh"
)

var (
	validSshUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)
	sshdMutex      sync.Mutex
)

// SshdConfig stores ToastOS-managed sshd drop-in settings.
type SshdConfig struct {
	Port            int    `json:"port"`
	PasswordAuth    bool   `json:"password_auth"`
	PermitRootLogin string `json:"permit_root_login"`
	RestrictGroup   bool   `json:"restrict_group"`
	TwoFAEnabled    bool   `json:"two_fa_enabled"`
}

func defaultSshdConfig() SshdConfig {
	return SshdConfig{
		Port:            22,
		PasswordAuth:    true,
		PermitRootLogin: "prohibit-password",
		RestrictGroup:   true,
		TwoFAEnabled:    false,
	}
}

func normalizeSshdConfig(cfg SshdConfig) SshdConfig {
	if cfg.Port < 1 || cfg.Port > 65535 {
		cfg.Port = 22
	}
	switch strings.ToLower(strings.TrimSpace(cfg.PermitRootLogin)) {
	case "no", "prohibit-password", "yes":
		cfg.PermitRootLogin = strings.ToLower(strings.TrimSpace(cfg.PermitRootLogin))
	default:
		cfg.PermitRootLogin = "prohibit-password"
	}
	return cfg
}

// RenderSshdDropIn builds /etc/ssh/sshd_config.d/99-toastos.conf content.
func RenderSshdDropIn(cfg SshdConfig) string {
	cfg = normalizeSshdConfig(cfg)
	yesNo := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}

	var b strings.Builder
	b.WriteString(SshdManagedHeader)
	b.WriteString("\n")
	fmt.Fprintf(&b, "Port %d\n", cfg.Port)
	fmt.Fprintf(&b, "PermitRootLogin %s\n", cfg.PermitRootLogin)
	fmt.Fprintf(&b, "PasswordAuthentication %s\n", yesNo(cfg.PasswordAuth))
	b.WriteString("PubkeyAuthentication yes\n")

	if cfg.RestrictGroup {
		if cfg.PermitRootLogin != "no" {
			b.WriteString("AllowGroups " + SshDefaultGroup + " root\n")
		} else {
			b.WriteString("AllowGroups " + SshDefaultGroup + "\n")
		}
	}

	if cfg.TwoFAEnabled {
		b.WriteString("UsePAM yes\n")
		b.WriteString("KbdInteractiveAuthentication yes\n")
		if cfg.PasswordAuth {
			b.WriteString("AuthenticationMethods publickey,keyboard-interactive password,keyboard-interactive\n")
		} else {
			b.WriteString("AuthenticationMethods publickey,keyboard-interactive\n")
		}
	} else {
		b.WriteString("KbdInteractiveAuthentication no\n")
	}

	return b.String()
}

// ParseAuthorizedKeyLine validates a single OpenSSH authorized_keys line.
func ParseAuthorizedKeyLine(line string) (keyType, keyData, comment, fingerprint string, ok bool) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.ContainsAny(trimmed, "\r\n") {
		return "", "", "", "", false
	}
	pub, cmt, _, rest, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil || len(bytes.TrimSpace(rest)) > 0 {
		return "", "", "", "", false
	}
	return pub.Type(), trimmed, strings.TrimSpace(cmt), ssh.FingerprintSHA256(pub), true
}

// ParseSshSessionsFromPS parses active sshd session children from `ps -eo pid,user,tty,etime,args`.
func ParseSshSessionsFromPS(psOut, whoOut string) []model.SshSession {
	whoRemote := parseWhoRemotes(whoOut)
	sessions := make([]model.SshSession, 0)
	scanner := bufio.NewScanner(strings.NewReader(psOut))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 1 {
			continue
		}
		cmd := strings.Join(fields[4:], " ")
		if !strings.HasPrefix(cmd, "sshd: ") {
			continue
		}
		rest := strings.TrimPrefix(cmd, "sshd: ")
		// Skip master/net/priv listener processes.
		if strings.Contains(rest, "[priv]") || strings.Contains(rest, "[net]") || strings.Contains(rest, "[listener]") {
			continue
		}
		atIdx := strings.Index(rest, "@")
		if atIdx <= 0 {
			continue
		}
		user := strings.TrimSpace(rest[:atIdx])
		tty := strings.TrimSpace(rest[atIdx+1:])
		if sp := strings.IndexByte(tty, ' '); sp > 0 {
			tty = tty[:sp]
		}
		remote := whoRemote[user+"|"+tty]
		sessions = append(sessions, model.SshSession{
			PID:       pid,
			User:      user,
			Remote:    remote,
			TTY:       tty,
			StartedAt: fields[3],
		})
	}
	return sessions
}

func parseWhoRemotes(whoOut string) map[string]string {
	res := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(whoOut))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		user := fields[0]
		tty := fields[1]
		remote := ""
		if idx := strings.Index(line, "("); idx >= 0 {
			if end := strings.Index(line[idx+1:], ")"); end >= 0 {
				remote = strings.TrimSpace(line[idx+1 : idx+1+end])
			}
		}
		if remote != "" {
			res[user+"|"+tty] = remote
		}
	}
	return res
}

type SshdService interface {
	GetStatus() (model.SshServiceStatus, error)
	UpdateConfig(req model.SshServiceConfigRequest) (model.SshServiceStatus, error)
	ListUsers() ([]model.SshKeyUser, error)
	ListKeys(username string) ([]model.SshAuthorizedKey, error)
	AddKey(username, pubKey string) error
	DeleteKey(username string, index int) error
	ListSessions() ([]model.SshSession, error)
	TerminateSession(pid int) error
}

type sshdStruct struct{}

func NewSshdService() SshdService {
	return &sshdStruct{}
}

func loadSshdConfig() SshdConfig {
	data, err := os.ReadFile(SshdConfigJSONPath)
	if err != nil {
		return defaultSshdConfig()
	}
	var cfg SshdConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return defaultSshdConfig()
	}
	return normalizeSshdConfig(cfg)
}

func saveSshdConfig(cfg SshdConfig) error {
	cfg = normalizeSshdConfig(cfg)
	if err := os.MkdirAll(filepath.Dir(SshdConfigJSONPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(SshdConfigJSONPath, append(data, '\n'), 0o644)
}

func findSshdBinary() string {
	if p, err := exec.LookPath("sshd"); err == nil {
		return p
	}
	for _, p := range []string{"/usr/sbin/sshd", "/sbin/sshd"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func detectSshUnit() string {
	out, err := exec.Command("systemctl", "list-unit-files", "ssh.service", "sshd.service", "--no-legend").Output()
	if err == nil {
		s := string(out)
		if strings.Contains(s, "ssh.service") {
			return "ssh"
		}
		if strings.Contains(s, "sshd.service") {
			return "sshd"
		}
	}
	return "ssh"
}

func getSshdVersion() string {
	bin := findSshdBinary()
	if bin == "" {
		return ""
	}
	out, _ := exec.Command(bin, "-V").CombinedOutput()
	line := strings.TrimSpace(string(out))
	if idx := strings.IndexByte(line, '\n'); idx > 0 {
		line = strings.TrimSpace(line[:idx])
	}
	return line
}

func isSshdManaged() bool {
	if !file.Exists(SshdDropInPath) {
		return false
	}
	return strings.Contains(file.ReadLine(1, SshdDropInPath), SshdManagedHeader)
}

func runSshdTest() error {
	bin := findSshdBinary()
	if bin == "" {
		return nil
	}
	out, err := exec.Command(bin, "-t").CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("sshd -t failed: %s", msg)
	}
	return nil
}

func applyPamSsh2FA(enabled bool) error {
	orig, err := os.ReadFile(SshdPamPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !file.Exists(SshdPamBackupPath) {
		_ = os.WriteFile(SshdPamBackupPath, orig, 0o644)
	}

	lines := strings.Split(string(orig), "\n")
	filtered := make([]string, 0, len(lines)+1)
	for _, l := range lines {
		if strings.Contains(l, SshdPam2FAMarker) {
			continue
		}
		filtered = append(filtered, l)
	}

	if enabled {
		inserted := false
		out := make([]string, 0, len(filtered)+1)
		for _, l := range filtered {
			out = append(out, l)
			if !inserted && strings.Contains(l, "@include common-auth") {
				out = append(out, SshdPam2FALine)
				inserted = true
			}
		}
		if !inserted {
			out = append([]string{SshdPam2FALine}, out...)
		}
		filtered = out
	}

	newContent := strings.Join(filtered, "\n")
	return writeFileAtomic(SshdPamPath, []byte(newContent), 0o644)
}

type passwdEntry struct {
	Username string
	UID      int
	GID      int
	Home     string
}

func readPasswdEntries() (map[string]passwdEntry, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	entries := make(map[string]passwdEntry)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 6 {
			continue
		}
		uid, err1 := strconv.Atoi(parts[2])
		gid, err2 := strconv.Atoi(parts[3])
		if err1 != nil || err2 != nil {
			continue
		}
		entries[parts[0]] = passwdEntry{
			Username: parts[0],
			UID:      uid,
			GID:      gid,
			Home:     parts[5],
		}
	}
	return entries, scanner.Err()
}

func readGroupMembers(groupName string) (map[string]bool, error) {
	f, err := os.Open("/etc/group")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	members := make(map[string]bool)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 || parts[0] != groupName {
			continue
		}
		for _, m := range strings.Split(parts[3], ",") {
			u := strings.TrimSpace(m)
			if u != "" {
				members[u] = true
			}
		}
	}
	return members, scanner.Err()
}

func resolveAllowedSshUser(username string) (passwdEntry, bool, error) {
	username = strings.TrimSpace(username)
	if username == "" || !validSshUserRe.MatchString(username) {
		return passwdEntry{}, false, errors.New("invalid username")
	}
	entries, err := readPasswdEntries()
	if err != nil {
		return passwdEntry{}, false, err
	}
	entry, ok := entries[username]
	if !ok {
		return passwdEntry{}, false, errors.New("user not found")
	}
	members, err := readGroupMembers(SshDefaultGroup)
	if err != nil {
		return passwdEntry{}, false, err
	}
	inGroup := members[username]
	if username == "root" || (inGroup && entry.UID >= 1000 && entry.UID < 65534) {
		return entry, inGroup, nil
	}
	return passwdEntry{}, false, errors.New("user must be root or belong to group toastssh")
}

func readAuthorizedKeysFile(home string) ([]model.SshAuthorizedKey, error) {
	akPath := filepath.Join(home, ".ssh", "authorized_keys")
	data, err := os.ReadFile(akPath)
	if err != nil {
		if os.IsNotExist(err) {
			return []model.SshAuthorizedKey{}, nil
		}
		return nil, err
	}
	keys := make([]model.SshAuthorizedKey, 0)
	scanner := bufio.NewScanner(bytes.NewReader(data))
	idx := 0
	for scanner.Scan() {
		kType, kData, cmt, fp, ok := ParseAuthorizedKeyLine(scanner.Text())
		if !ok {
			continue
		}
		keys = append(keys, model.SshAuthorizedKey{
			Index:       idx,
			Type:        kType,
			Key:         kData,
			Comment:     cmt,
			Fingerprint: fp,
		})
		idx++
	}
	return keys, scanner.Err()
}

func writeAuthorizedKeysFile(entry passwdEntry, lines []string) error {
	sshDir := filepath.Join(entry.Home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(sshDir, 0o700)
	_ = os.Chown(sshDir, entry.UID, entry.GID)

	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	akPath := filepath.Join(sshDir, "authorized_keys")
	if err := writeFileAtomic(akPath, []byte(content), 0o600); err != nil {
		return err
	}
	_ = os.Chown(akPath, entry.UID, entry.GID)
	return nil
}

func (s *sshdStruct) countTotalAuthorizedKeys(cfg SshdConfig) int {
	total := 0
	entries, err := readPasswdEntries()
	if err != nil {
		return 0
	}
	members, _ := readGroupMembers(SshDefaultGroup)
	for u := range members {
		if e, ok := entries[u]; ok && e.UID >= 1000 && e.UID < 65534 {
			ks, err := readAuthorizedKeysFile(e.Home)
			if err == nil {
				total += len(ks)
			}
		}
	}
	if cfg.PermitRootLogin != "no" {
		if e, ok := entries["root"]; ok {
			ks, err := readAuthorizedKeysFile(e.Home)
			if err == nil {
				total += len(ks)
			}
		}
	}
	return total
}

func (s *sshdStruct) GetStatus() (model.SshServiceStatus, error) {
	cfg := loadSshdConfig()
	unit := detectSshUnit()
	valid := runSshdTest() == nil
	return model.SshServiceStatus{
		Running:           isSystemdUnitActive(unit),
		Enabled:           isSystemdUnitEnabled(unit),
		UnitName:          unit,
		Version:           getSshdVersion(),
		Port:              cfg.Port,
		PasswordAuth:      cfg.PasswordAuth,
		PermitRootLogin:   cfg.PermitRootLogin,
		RestrictGroup:     cfg.RestrictGroup,
		TwoFAEnabled:      cfg.TwoFAEnabled,
		ConfigValid:       valid,
		Managed:           isSshdManaged(),
		HasAuthorizedKeys: s.countTotalAuthorizedKeys(cfg) > 0,
	}, nil
}

func (s *sshdStruct) UpdateConfig(req model.SshServiceConfigRequest) (model.SshServiceStatus, error) {
	sshdMutex.Lock()
	cfg := loadSshdConfig()
	if req.Port != 0 {
		if req.Port < 1 || req.Port > 65535 {
			sshdMutex.Unlock()
			return model.SshServiceStatus{}, errors.New("port must be between 1 and 65535")
		}
		cfg.Port = req.Port
	}
	if req.PermitRootLogin != "" {
		val := strings.ToLower(strings.TrimSpace(req.PermitRootLogin))
		if val != "no" && val != "prohibit-password" && val != "yes" {
			sshdMutex.Unlock()
			return model.SshServiceStatus{}, errors.New("permit_root_login must be no, prohibit-password, or yes")
		}
		cfg.PermitRootLogin = val
	}
	if req.PasswordAuth != nil {
		cfg.PasswordAuth = *req.PasswordAuth
	}
	if req.RestrictGroup != nil {
		cfg.RestrictGroup = *req.RestrictGroup
	}
	if req.TwoFAEnabled != nil {
		cfg.TwoFAEnabled = *req.TwoFAEnabled
	}

	if !cfg.PasswordAuth && s.countTotalAuthorizedKeys(cfg) == 0 {
		sshdMutex.Unlock()
		return model.SshServiceStatus{}, errors.New("add at least one SSH public key before disabling password authentication")
	}

	hadPrev := file.Exists(SshdDropInPath)
	var prevContent []byte
	if hadPrev {
		prevContent, _ = os.ReadFile(SshdDropInPath)
	}

	content := RenderSshdDropIn(cfg)
	if err := os.MkdirAll(filepath.Dir(SshdDropInPath), 0o755); err != nil {
		sshdMutex.Unlock()
		return model.SshServiceStatus{}, err
	}
	if err := writeFileAtomic(SshdDropInPath, []byte(content), 0o644); err != nil {
		sshdMutex.Unlock()
		return model.SshServiceStatus{}, err
	}

	if err := runSshdTest(); err != nil {
		if hadPrev {
			_ = writeFileAtomic(SshdDropInPath, prevContent, 0o644)
		} else {
			_ = os.Remove(SshdDropInPath)
		}
		sshdMutex.Unlock()
		return model.SshServiceStatus{}, err
	}

	if err := applyPamSsh2FA(cfg.TwoFAEnabled); err != nil {
		sshdMutex.Unlock()
		return model.SshServiceStatus{}, err
	}

	if err := saveSshdConfig(cfg); err != nil {
		sshdMutex.Unlock()
		return model.SshServiceStatus{}, err
	}
	sshdMutex.Unlock()

	unit := detectSshUnit()
	if req.Enabled != nil {
		if *req.Enabled {
			if out, err := exec.Command("systemctl", "enable", "--now", unit).CombinedOutput(); err != nil {
				return model.SshServiceStatus{}, fmt.Errorf("failed to enable %s: %s", unit, strings.TrimSpace(string(out)))
			}
		} else {
			_ = exec.Command("systemctl", "disable", "--now", "ssh.socket").Run()
			if out, err := exec.Command("systemctl", "disable", "--now", unit).CombinedOutput(); err != nil {
				return model.SshServiceStatus{}, fmt.Errorf("failed to disable %s: %s", unit, strings.TrimSpace(string(out)))
			}
		}
	} else if isSystemdUnitActive(unit) {
		if err := exec.Command("systemctl", "reload", unit).Run(); err != nil {
			_ = exec.Command("systemctl", "restart", unit).Run()
		}
	}

	return s.GetStatus()
}

func (s *sshdStruct) ListUsers() ([]model.SshKeyUser, error) {
	entries, err := readPasswdEntries()
	if err != nil {
		return nil, err
	}
	members, err := readGroupMembers(SshDefaultGroup)
	if err != nil {
		return nil, err
	}

	namesSet := make(map[string]bool)
	if _, ok := entries["root"]; ok {
		namesSet["root"] = true
	}
	for u := range members {
		if e, ok := entries[u]; ok && e.UID >= 1000 && e.UID < 65534 {
			namesSet[u] = true
		}
	}

	names := make([]string, 0, len(namesSet))
	for u := range namesSet {
		names = append(names, u)
	}
	sort.Strings(names)

	res := make([]model.SshKeyUser, 0, len(names))
	for _, u := range names {
		e := entries[u]
		keys, _ := readAuthorizedKeysFile(e.Home)
		res = append(res, model.SshKeyUser{
			Username:   u,
			UID:        e.UID,
			InToastSSH: members[u],
			KeyCount:   len(keys),
		})
	}
	return res, nil
}

func (s *sshdStruct) ListKeys(username string) ([]model.SshAuthorizedKey, error) {
	entry, _, err := resolveAllowedSshUser(username)
	if err != nil {
		return nil, err
	}
	return readAuthorizedKeysFile(entry.Home)
}

func (s *sshdStruct) AddKey(username, pubKey string) error {
	entry, _, err := resolveAllowedSshUser(username)
	if err != nil {
		return err
	}
	_, normalized, _, fp, ok := ParseAuthorizedKeyLine(pubKey)
	if !ok {
		return errors.New("invalid SSH public key")
	}
	existing, err := readAuthorizedKeysFile(entry.Home)
	if err != nil {
		return err
	}
	for _, k := range existing {
		if k.Fingerprint == fp {
			return errors.New("SSH public key already exists")
		}
	}
	lines := make([]string, 0, len(existing)+1)
	for _, k := range existing {
		lines = append(lines, k.Key)
	}
	lines = append(lines, normalized)
	return writeAuthorizedKeysFile(entry, lines)
}

func (s *sshdStruct) DeleteKey(username string, index int) error {
	entry, _, err := resolveAllowedSshUser(username)
	if err != nil {
		return err
	}
	existing, err := readAuthorizedKeysFile(entry.Home)
	if err != nil {
		return err
	}
	if index < 0 || index >= len(existing) {
		return errors.New("key index out of range")
	}
	cfg := loadSshdConfig()
	if !cfg.PasswordAuth && s.countTotalAuthorizedKeys(cfg) <= 1 {
		return errors.New("cannot delete the last SSH key while password authentication is disabled")
	}
	lines := make([]string, 0, len(existing)-1)
	for i, k := range existing {
		if i == index {
			continue
		}
		lines = append(lines, k.Key)
	}
	return writeAuthorizedKeysFile(entry, lines)
}

func (s *sshdStruct) ListSessions() ([]model.SshSession, error) {
	psOut, err := exec.Command("ps", "-eo", "pid,user,tty,etime,args").Output()
	if err != nil {
		return nil, err
	}
	whoOut, _ := exec.Command("who").Output()
	return ParseSshSessionsFromPS(string(psOut), string(whoOut)), nil
}

func (s *sshdStruct) TerminateSession(pid int) error {
	if pid <= 1 {
		return errors.New("invalid pid")
	}
	cmdlineBytes, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return errors.New("session process not found")
	}
	cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdlineBytes), "\x00", " "))
	if !strings.HasPrefix(cmdline, "sshd: ") || strings.Contains(cmdline, "[listener]") {
		return errors.New("pid is not an active sshd user session")
	}
	return syscall.Kill(pid, syscall.SIGTERM)
}
