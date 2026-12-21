// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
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

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/utils/file"
	model2 "github.com/IceWhaleTech/CasaOS/service/model"
	"gorm.io/gorm"
)

const (
	SambaManagedHeader  = "# Managed by ToastOS - do not edit manually"
	SambaLegacyHeader   = "# Copyright (c) 2021-2022 CasaOS Inc. All rights reserved."
	SambaMainConfPath   = "/etc/samba/smb.conf"
	SambaMainConfBackup = "/etc/samba/smb.conf.bak"
	SambaSharesConfPath = "/etc/samba/smb.toast.conf"
	SambaConfigJSONPath = "/etc/casaos/samba.json"
	SambaDefaultGroup   = "toastsmb"
)

var (
	validIfaceNameRe   = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)
	validSambaUserRe   = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)
	validShareGroupRe  = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)
	sambaConfigMutex   sync.Mutex
)

// SambaConfig stores ToastOS-managed global Samba settings.
type SambaConfig struct {
	MinProtocol string   `json:"min_protocol"`
	Encrypt     string   `json:"encrypt"`
	Interfaces  []string `json:"interfaces"`
}

func defaultSambaConfig() SambaConfig {
	return SambaConfig{
		MinProtocol: "SMB3",
		Encrypt:     "desired",
		Interfaces:  []string{},
	}
}

func normalizeSambaConfig(cfg SambaConfig) SambaConfig {
	switch strings.ToUpper(strings.TrimSpace(cfg.MinProtocol)) {
	case "SMB2":
		cfg.MinProtocol = "SMB2"
	default:
		cfg.MinProtocol = "SMB3"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Encrypt)) {
	case "required":
		cfg.Encrypt = "required"
	case "off":
		cfg.Encrypt = "off"
	default:
		cfg.Encrypt = "desired"
	}
	cfg.Interfaces = sanitizeInterfaces(cfg.Interfaces)
	return cfg
}

func sanitizeInterfaces(ifaces []string) []string {
	seen := make(map[string]struct{}, len(ifaces))
	out := make([]string, 0, len(ifaces))
	for _, raw := range ifaces {
		name := strings.TrimSpace(raw)
		if name == "" || name == "lo" || !validIfaceNameRe.MatchString(name) {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ParseCSVList splits a comma-separated list into trimmed, unique entries.
func ParseCSVList(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return []string{}
	}
	parts := strings.Split(raw, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		v := strings.TrimSpace(p)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// SanitizeSambaUserList validates a list of Samba usernames or @group tokens, rejecting root.
func SanitizeSambaUserList(users []string) []string {
	seen := make(map[string]struct{}, len(users))
	out := make([]string, 0, len(users))
	for _, raw := range users {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		check := strings.TrimPrefix(u, "@")
		if check == "root" || check == "0" || !validSambaUserRe.MatchString(check) {
			continue
		}
		if _, ok := seen[u]; ok {
			continue
		}
		seen[u] = struct{}{}
		out = append(out, u)
	}
	return out
}

func sanitizeSectionName(name, path string) string {
	n := strings.TrimSpace(name)
	if n == "" {
		n = filepath.Base(path)
	}
	var b strings.Builder
	for _, r := range n {
		if r == '[' || r == ']' || r == '\r' || r == '\n' || r < 32 {
			continue
		}
		b.WriteRune(r)
	}
	res := strings.TrimSpace(b.String())
	if res == "" {
		return "share"
	}
	return res
}

func sanitizePathLine(p string) string {
	return strings.NewReplacer("\r", "", "\n", "").Replace(strings.TrimSpace(p))
}

func sharesHaveGuest(shares []model2.SharesDBModel) bool {
	for _, sh := range shares {
		if sh.GuestOk {
			return true
		}
	}
	return false
}

// RenderGlobalConfig builds the hardened [global] smb.conf section.
func RenderGlobalConfig(cfg SambaConfig, sharesConfPath string, allowGuest bool) string {
	cfg = normalizeSambaConfig(cfg)
	ifaces := append([]string{"lo"}, cfg.Interfaces...)
	mapToGuest := "never"
	if allowGuest {
		mapToGuest = "bad user"
	}
	var b strings.Builder
	b.WriteString(SambaManagedHeader)
	b.WriteString("\n\n[global]\n")
	b.WriteString("   workgroup = WORKGROUP\n")
	b.WriteString("   server string = ToastOS SMB\n")
	b.WriteString("   security = user\n")
	b.WriteString("   map to guest = " + mapToGuest + "\n")
	b.WriteString("   server min protocol = " + cfg.MinProtocol + "\n")
	b.WriteString("   smb encrypt = " + cfg.Encrypt + "\n")
	b.WriteString("   bind interfaces only = yes\n")
	b.WriteString("   interfaces = " + strings.Join(ifaces, " ") + "\n")
	b.WriteString("   ea support = yes\n")
	b.WriteString("   fruit:metadata = stream\n")
	b.WriteString("   fruit:model = Macmini\n")
	b.WriteString("   fruit:veto_appledouble = no\n")
	b.WriteString("   fruit:posix_rename = yes\n")
	b.WriteString("   fruit:zero_file_id = yes\n")
	b.WriteString("   fruit:wipe_intentionally_left_blank_rfork = yes\n")
	b.WriteString("   fruit:delete_empty_adfiles = yes\n")
	b.WriteString("   include = " + sanitizePathLine(sharesConfPath) + "\n")
	return b.String()
}

// RenderSharesConfig builds the hardened smb.toast.conf share definitions.
func RenderSharesConfig(shares []model2.SharesDBModel) string {
	var b strings.Builder
	b.WriteString(SambaManagedHeader)
	b.WriteString("\n")
	for _, share := range shares {
		section := sanitizeSectionName(share.Name, share.Path)
		writeUsers := SanitizeSambaUserList(ParseCSVList(share.ValidUsers))
		readUsers := SanitizeSambaUserList(ParseCSVList(share.ReadOnlyUsers))

		// Build deduplicated valid users union.
		validUnion := make([]string, 0, len(writeUsers)+len(readUsers))
		seen := make(map[string]struct{}, len(writeUsers)+len(readUsers))
		for _, u := range writeUsers {
			seen[u] = struct{}{}
			validUnion = append(validUnion, u)
		}
		for _, u := range readUsers {
			if _, ok := seen[u]; !ok {
				seen[u] = struct{}{}
				validUnion = append(validUnion, u)
			}
		}

		forceGroup := strings.TrimSpace(share.ForceGroup)
		if forceGroup == "" || forceGroup == "root" || forceGroup == "0" || !validShareGroupRe.MatchString(forceGroup) {
			forceGroup = SambaDefaultGroup
		}
		forceUser := strings.TrimSpace(share.ForceUser)
		if forceUser == "root" || forceUser == "0" || !validSambaUserRe.MatchString(forceUser) {
			forceUser = ""
		}

		b.WriteString("\n[" + section + "]\n")
		b.WriteString("   comment = ToastOS share " + section + "\n")
		b.WriteString("   path = " + sanitizePathLine(share.Path) + "\n")
		b.WriteString("   browseable = yes\n")
		if share.GuestOk {
			b.WriteString("   guest ok = yes\n")
			b.WriteString("   public = yes\n")
		} else {
			b.WriteString("   guest ok = no\n")
			b.WriteString("   public = no\n")
			if len(validUnion) == 0 {
				b.WriteString("   valid users = @" + SambaDefaultGroup + "\n")
			} else {
				b.WriteString("   valid users = " + strings.Join(validUnion, ", ") + "\n")
			}
		}

		if len(readUsers) > 0 && len(writeUsers) == 0 {
			b.WriteString("   read only = yes\n")
		} else {
			b.WriteString("   read only = no\n")
			if len(writeUsers) > 0 {
				b.WriteString("   write list = " + strings.Join(writeUsers, ", ") + "\n")
			}
			if len(readUsers) > 0 {
				b.WriteString("   read list = " + strings.Join(readUsers, ", ") + "\n")
			}
		}

		b.WriteString("   create mask = 0660\n")
		b.WriteString("   directory mask = 0770\n")
		b.WriteString("   force group = " + forceGroup + "\n")
		if forceUser != "" {
			b.WriteString("   force user = " + forceUser + "\n")
		}
	}
	return b.String()
}

type SharesService interface {
	GetSharesList() (shares []model2.SharesDBModel)
	GetSharesByPath(path string) (shares []model2.SharesDBModel)
	GetSharesByName(name string) (shares []model2.SharesDBModel)
	GetShareByID(id string) (share model2.SharesDBModel, err error)
	CreateShare(share model2.SharesDBModel) error
	UpdateShare(id string, share model2.SharesDBModel) error
	DeleteShare(id string) error
	DeleteShareByPath(path string)
	UpdateConfigFile() error
	InitSambaConfig() error
	GetServiceStatus() (model.SambaServiceStatus, error)
	UpdateServiceConfig(req model.SambaServiceConfigRequest) (model.SambaServiceStatus, error)
	ListSambaUsers() ([]model.SambaUserInfo, error)
	SyncSambaUserPassword(username, password string) error
	DeleteSambaUser(username string) error
}

type sharesStruct struct {
	db *gorm.DB
}

func loadSambaConfig() SambaConfig {
	data, err := os.ReadFile(SambaConfigJSONPath)
	if err != nil {
		return defaultSambaConfig()
	}
	var cfg SambaConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return defaultSambaConfig()
	}
	return normalizeSambaConfig(cfg)
}

func saveSambaConfig(cfg SambaConfig) error {
	cfg = normalizeSambaConfig(cfg)
	if err := os.MkdirAll(filepath.Dir(SambaConfigJSONPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(SambaConfigJSONPath, append(data, '\n'), 0o644)
}

func writeFileAtomic(path string, content []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".toast-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func validateWithTestparm(mainContent, sharesContent string) error {
	testparmPath, err := exec.LookPath("testparm")
	if err != nil {
		return nil
	}
	tmpDir, err := os.MkdirTemp("", "toast-smb-check-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	tmpShares := filepath.Join(tmpDir, "smb.toast.conf")
	tmpMain := filepath.Join(tmpDir, "smb.conf")
	adjustedMain := strings.ReplaceAll(mainContent, SambaSharesConfPath, tmpShares)

	if err := os.WriteFile(tmpShares, []byte(sharesContent), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(tmpMain, []byte(adjustedMain), 0o600); err != nil {
		return err
	}

	cmd := exec.Command(testparmPath, "-s", tmpMain)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("testparm validation failed: %s", msg)
	}
	return nil
}

func isSystemdUnitActive(unit string) bool {
	return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
}

func isSystemdUnitEnabled(unit string) bool {
	out, err := exec.Command("systemctl", "is-enabled", unit).Output()
	if err != nil {
		return false
	}
	state := strings.TrimSpace(string(out))
	return state == "enabled" || state == "enabled-runtime"
}

func reloadSambaIfRunning() {
	if !isSystemdUnitActive("smbd") {
		return
	}
	if err := exec.Command("systemctl", "reload", "smbd").Run(); err != nil {
		_ = exec.Command("systemctl", "restart", "smbd").Run()
	}
}

func getSambaVersion() string {
	out, err := exec.Command("smbd", "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func listAvailableSambaInterfaces() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{}
	}
	out := make([]string, 0, len(ifaces))
	for _, iface := range ifaces {
		name := iface.Name
		if name == "lo" ||
			strings.HasPrefix(name, "docker") ||
			strings.HasPrefix(name, "veth") ||
			strings.HasPrefix(name, "br-") {
			continue
		}
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func isSambaConfigManaged() bool {
	if !file.Exists(SambaMainConfPath) {
		return false
	}
	first := file.ReadLine(1, SambaMainConfPath)
	return strings.Contains(first, SambaManagedHeader)
}

func (s *sharesStruct) applyConfigLocked(cfg SambaConfig) error {
	var shares []model2.SharesDBModel
	if err := s.db.Find(&shares).Error; err != nil {
		return err
	}
	sharesContent := RenderSharesConfig(shares)
	mainContent := RenderGlobalConfig(cfg, SambaSharesConfPath, sharesHaveGuest(shares))

	if err := validateWithTestparm(mainContent, sharesContent); err != nil {
		return err
	}

	if file.Exists(SambaMainConfPath) && !file.Exists(SambaMainConfBackup) {
		if orig, err := os.ReadFile(SambaMainConfPath); err == nil {
			_ = os.WriteFile(SambaMainConfBackup, orig, 0o644)
		}
	}

	if err := writeFileAtomic(SambaSharesConfPath, []byte(sharesContent), 0o644); err != nil {
		return err
	}
	if err := writeFileAtomic(SambaMainConfPath, []byte(mainContent), 0o644); err != nil {
		return err
	}
	return nil
}

func (s *sharesStruct) GetSharesByName(name string) (shares []model2.SharesDBModel) {
	s.db.Where("name = ?", name).Find(&shares)
	return
}

func (s *sharesStruct) GetSharesByPath(path string) (shares []model2.SharesDBModel) {
	s.db.Where("path = ?", path).Find(&shares)
	return
}

func (s *sharesStruct) GetSharesList() (shares []model2.SharesDBModel) {
	s.db.Order("id asc").Find(&shares)
	return
}

func (s *sharesStruct) GetShareByID(id string) (model2.SharesDBModel, error) {
	var share model2.SharesDBModel
	if err := s.db.Where("id = ?", id).First(&share).Error; err != nil {
		return model2.SharesDBModel{}, err
	}
	return share, nil
}

func (s *sharesStruct) CreateShare(share model2.SharesDBModel) error {
	if share.ForceUser == "root" || share.ForceUser == "0" {
		return errors.New("force_user cannot be root")
	}
	if share.ForceGroup == "" {
		share.ForceGroup = SambaDefaultGroup
	}
	if share.ForceGroup == "root" || share.ForceGroup == "0" {
		return errors.New("force_group cannot be root")
	}
	if err := s.db.Create(&share).Error; err != nil {
		return err
	}
	if err := s.UpdateConfigFile(); err != nil {
		_ = s.db.Delete(&model2.SharesDBModel{}, share.ID).Error
		return err
	}
	return nil
}

func (s *sharesStruct) UpdateShare(id string, share model2.SharesDBModel) error {
	if share.ForceUser == "root" || share.ForceUser == "0" {
		return errors.New("force_user cannot be root")
	}
	if share.ForceGroup == "" {
		share.ForceGroup = SambaDefaultGroup
	}
	if share.ForceGroup == "root" || share.ForceGroup == "0" {
		return errors.New("force_group cannot be root")
	}
	existing, err := s.GetShareByID(id)
	if err != nil {
		return err
	}
	updated := existing
	if share.Name != "" {
		updated.Name = share.Name
	}
	if share.Path != "" {
		updated.Path = share.Path
	}
	updated.GuestOk = share.GuestOk
	updated.Anonymous = share.GuestOk
	updated.ValidUsers = share.ValidUsers
	updated.ReadOnlyUsers = share.ReadOnlyUsers
	updated.ForceUser = share.ForceUser
	updated.ForceGroup = share.ForceGroup

	if err := s.db.Save(&updated).Error; err != nil {
		return err
	}
	if err := s.UpdateConfigFile(); err != nil {
		_ = s.db.Save(&existing).Error
		return err
	}
	return nil
}

func (s *sharesStruct) DeleteShare(id string) error {
	existing, err := s.GetShareByID(id)
	if err != nil {
		return err
	}
	if err := s.db.Where("id = ?", id).Delete(&model2.SharesDBModel{}).Error; err != nil {
		return err
	}
	if err := s.UpdateConfigFile(); err != nil {
		_ = s.db.Create(&existing).Error
		return err
	}
	return nil
}

func (s *sharesStruct) DeleteShareByPath(path string) {
	s.db.Where("path LIKE ?", path+"%").Delete(&model2.SharesDBModel{})
	_ = s.UpdateConfigFile()
}

func (s *sharesStruct) UpdateConfigFile() error {
	sambaConfigMutex.Lock()
	defer sambaConfigMutex.Unlock()

	cfg := loadSambaConfig()
	if err := s.applyConfigLocked(cfg); err != nil {
		return err
	}
	reloadSambaIfRunning()
	return nil
}

func (s *sharesStruct) InitSambaConfig() error {
	return s.UpdateConfigFile()
}

func (s *sharesStruct) GetServiceStatus() (model.SambaServiceStatus, error) {
	cfg := loadSambaConfig()
	status := model.SambaServiceStatus{
		Running:             isSystemdUnitActive("smbd"),
		Enabled:             isSystemdUnitEnabled("smbd"),
		NmbdRunning:         isSystemdUnitActive("nmbd"),
		Version:             getSambaVersion(),
		MinProtocol:         cfg.MinProtocol,
		Encrypt:             cfg.Encrypt,
		Interfaces:          cfg.Interfaces,
		AvailableInterfaces: listAvailableSambaInterfaces(),
		Managed:             isSambaConfigManaged(),
		ConfigValid:         true,
	}
	if testparmPath, err := exec.LookPath("testparm"); err == nil && file.Exists(SambaMainConfPath) {
		if err := exec.Command(testparmPath, "-s", SambaMainConfPath).Run(); err != nil {
			status.ConfigValid = false
		}
	}
	return status, nil
}

func (s *sharesStruct) UpdateServiceConfig(req model.SambaServiceConfigRequest) (model.SambaServiceStatus, error) {
	sambaConfigMutex.Lock()
	cfg := loadSambaConfig()
	if req.MinProtocol != "" {
		proto := strings.ToUpper(strings.TrimSpace(req.MinProtocol))
		if proto != "SMB2" && proto != "SMB3" {
			sambaConfigMutex.Unlock()
			return model.SambaServiceStatus{}, errors.New("min_protocol must be SMB2 or SMB3")
		}
		cfg.MinProtocol = proto
	}
	if req.Encrypt != "" {
		enc := strings.ToLower(strings.TrimSpace(req.Encrypt))
		if enc != "desired" && enc != "required" && enc != "off" {
			sambaConfigMutex.Unlock()
			return model.SambaServiceStatus{}, errors.New("encrypt must be desired, required, or off")
		}
		cfg.Encrypt = enc
	}
	if req.Interfaces != nil {
		for _, raw := range req.Interfaces {
			name := strings.TrimSpace(raw)
			if name == "" || name == "lo" {
				continue
			}
			if !validIfaceNameRe.MatchString(name) {
				sambaConfigMutex.Unlock()
				return model.SambaServiceStatus{}, fmt.Errorf("invalid interface name: %s", name)
			}
		}
		cfg.Interfaces = sanitizeInterfaces(req.Interfaces)
	}

	if err := s.applyConfigLocked(cfg); err != nil {
		sambaConfigMutex.Unlock()
		return model.SambaServiceStatus{}, err
	}
	if err := saveSambaConfig(cfg); err != nil {
		sambaConfigMutex.Unlock()
		return model.SambaServiceStatus{}, err
	}
	sambaConfigMutex.Unlock()

	if req.Enabled != nil {
		if *req.Enabled {
			if out, err := exec.Command("systemctl", "enable", "--now", "smbd").CombinedOutput(); err != nil {
				return model.SambaServiceStatus{}, fmt.Errorf("failed to enable smbd: %s", strings.TrimSpace(string(out)))
			}
			_ = exec.Command("systemctl", "enable", "--now", "nmbd").Run()
		} else {
			if out, err := exec.Command("systemctl", "disable", "--now", "smbd").CombinedOutput(); err != nil {
				return model.SambaServiceStatus{}, fmt.Errorf("failed to disable smbd: %s", strings.TrimSpace(string(out)))
			}
			_ = exec.Command("systemctl", "disable", "--now", "nmbd").Run()
		}
	} else {
		reloadSambaIfRunning()
	}

	return s.GetServiceStatus()
}

func readToastSMBMemberMap() (map[string]bool, error) {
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
		if len(parts) < 4 || parts[0] != SambaDefaultGroup {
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

func readPasswdUIDs() (map[string]int, error) {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	uids := make(map[string]int)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		uid, err := strconv.Atoi(parts[2])
		if err != nil {
			continue
		}
		uids[parts[0]] = uid
	}
	return uids, scanner.Err()
}

func readPdbeditUsers() map[string]bool {
	out := make(map[string]bool)
	pdbeditPath, err := exec.LookPath("pdbedit")
	if err != nil {
		return out
	}
	raw, err := exec.Command(pdbeditPath, "-L").Output()
	if err != nil {
		return out
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		parts := strings.Split(strings.TrimSpace(scanner.Text()), ":")
		if len(parts) >= 1 && parts[0] != "" {
			out[parts[0]] = true
		}
	}
	return out
}

func (s *sharesStruct) ListSambaUsers() ([]model.SambaUserInfo, error) {
	members, err := readToastSMBMemberMap()
	if err != nil {
		return nil, err
	}
	uids, err := readPasswdUIDs()
	if err != nil {
		return nil, err
	}
	smbEnabled := readPdbeditUsers()

	names := make([]string, 0, len(members))
	for u := range members {
		uid, exists := uids[u]
		if !exists || uid < 1000 || uid >= 65534 {
			continue
		}
		names = append(names, u)
	}
	sort.Strings(names)

	res := make([]model.SambaUserInfo, 0, len(names))
	for _, u := range names {
		res = append(res, model.SambaUserInfo{
			Username:   u,
			UID:        uids[u],
			InToastSMB: true,
			SmbEnabled: smbEnabled[u],
		})
	}
	return res, nil
}

func (s *sharesStruct) SyncSambaUserPassword(username, password string) error {
	username = strings.TrimSpace(username)
	if username == "" || username == "root" || !validSambaUserRe.MatchString(username) {
		return errors.New("invalid username")
	}
	if len(password) < 6 {
		return errors.New("password must be at least 6 characters")
	}
	members, err := readToastSMBMemberMap()
	if err != nil {
		return err
	}
	if !members[username] {
		return errors.New("user must belong to group toastsmb")
	}
	uids, err := readPasswdUIDs()
	if err != nil {
		return err
	}
	uid, exists := uids[username]
	if !exists || uid < 1000 || uid >= 65534 {
		return errors.New("system account cannot be used for Samba")
	}

	smbpasswdPath, err := exec.LookPath("smbpasswd")
	if err != nil {
		return errors.New("smbpasswd not installed")
	}

	cmd := exec.Command(smbpasswdPath, "-s", "-a", username)
	cmd.Stdin = strings.NewReader(password + "\n" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("smbpasswd add failed: %s", strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command(smbpasswdPath, "-e", username).CombinedOutput(); err != nil {
		return fmt.Errorf("smbpasswd enable failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func (s *sharesStruct) DeleteSambaUser(username string) error {
	username = strings.TrimSpace(username)
	if username == "" || username == "root" || !validSambaUserRe.MatchString(username) {
		return errors.New("invalid username")
	}
	smbpasswdPath, err := exec.LookPath("smbpasswd")
	if err != nil {
		return errors.New("smbpasswd not installed")
	}
	if out, err := exec.Command(smbpasswdPath, "-x", username).CombinedOutput(); err != nil {
		return fmt.Errorf("smbpasswd delete failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func NewSharesService(db *gorm.DB) SharesService {
	return &sharesStruct{db: db}
}
