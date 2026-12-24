// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package updater

import (
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/IceWhaleTech/CasaOS/common"
	"github.com/IceWhaleTech/CasaOS/pkg/utils/version"
)

const (
	BackupBaseDir      = "/var/backups/toastnms"
	LockPath           = "/run/toastnms/updater.lock"
	DefaultKeepBackups = 2
	maxMetadataBytes   = 2 << 20
	maxArchiveBytes    = 512 << 20
)

var (
	ServiceBins = []string{
		"casaos-gateway",
		"casaos-message-bus",
		"toast-authd",
		"casaos-user-service",
		"casaos",
		"casaos-app-management",
		"casaos-local-storage",
	}
	OptionalCLIBins = []string{
		"toast-updater",
	}
	SystemdUnits = []string{
		"casaos-gateway.service",
		"casaos-message-bus.service",
		"toast-authd.service",
		"casaos-user-service.service",
		"casaos.service",
		"casaos-app-management.service",
		"casaos-local-storage.service",
	}
	ConfigFiles = []string{
		"gateway.ini",
		"message-bus.conf",
		"user-service.conf",
		"casaos.conf",
		"app-management.conf",
		"local-storage.conf",
	}
)

type CheckOptions struct {
	BaseURL     string
	InsecureLAN bool
	PubKeyPath  string
}

type CheckResult struct {
	LocalVersion  string
	RemoteVersion string
	MinVersion    string
	ChangeLog     string
	NeedUpdate    bool
	Signed        bool
}

type ApplyOptions struct {
	BaseURL        string
	TargetVersion  string
	AllowDowngrade bool
	InsecureLAN    bool
	PubKeyPath     string
	KeepBackups    int
	LogFile        string
}

type RollbackOptions struct {
	FromDir string
	LogFile string
}

type logger struct {
	file *os.File
}

func newLogger(logPath string) *logger {
	l := &logger{}
	if strings.TrimSpace(logPath) != "" {
		_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
		if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
			l.file = f
		}
	}
	return l
}

func (l *logger) Logf(format string, args ...interface{}) {
	line := fmt.Sprintf(format, args...)
	if !strings.HasSuffix(line, "\n") {
		line += "\n"
	}
	_, _ = os.Stdout.WriteString(line)
	if l.file != nil {
		_, _ = l.file.WriteString(line)
	}
}

func (l *logger) Close() {
	if l.file != nil {
		_ = l.file.Close()
	}
}

func newHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}
}

// AcquireLock takes an exclusive non-blocking flock on lockPath.
func AcquireLock(lockPath string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return nil, fmt.Errorf("create lock dir: %w", err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, errors.New("another toast-updater operation is already running")
	}
	return f, nil
}

// AtomicInstallFile copies src to a temporary sibling of dst, fsyncs, and renames atomically.
func AtomicInstallFile(src, dst string, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create destination dir: %w", err)
	}
	in, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open source %s: %w", src, err)
	}
	defer in.Close()

	tmp := fmt.Sprintf("%s.tmp.%d", dst, os.Getpid())
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return fmt.Errorf("create temp %s: %w", tmp, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("copy to %s: %w", tmp, err)
	}
	if err := out.Chmod(mode); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod %s: %w", tmp, err)
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("fsync %s: %w", tmp, err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s -> %s: %w", tmp, dst, err)
	}
	return nil
}

func fetchBytes(client *http.Client, url string, maxBytes int64) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func downloadFile(client *http.Client, url, destPath string, maxBytes int64) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		_ = f.Close()
		return err
	}
	if n > maxBytes {
		_ = f.Close()
		return fmt.Errorf("download exceeded size limit (%d bytes)", maxBytes)
	}
	return f.Close()
}

func requireKeys(pubKeys []ed25519.PublicKey, insecureLAN bool) error {
	if len(pubKeys) == 0 && !insecureLAN {
		return errors.New("no trusted Ed25519 public key configured (embed a key, pass --pubkey, or use --insecure-lan for lab testing)")
	}
	return nil
}

// Check queries version.json and validates its signature when keys are present or required.
func Check(opts CheckOptions) (*CheckResult, error) {
	baseURL, err := ValidateBaseURL(opts.BaseURL, opts.InsecureLAN)
	if err != nil {
		return nil, err
	}
	pubKeys, err := LoadPublicKeys(opts.PubKeyPath)
	if err != nil {
		return nil, err
	}
	if err := requireKeys(pubKeys, opts.InsecureLAN); err != nil {
		return nil, err
	}

	client := newHTTPClient(15 * time.Second)
	raw, err := fetchBytes(client, baseURL+"/version.json", maxMetadataBytes)
	if err != nil {
		return nil, fmt.Errorf("fetch version.json: %w", err)
	}

	signed := false
	if len(pubKeys) > 0 {
		sig, err := fetchBytes(client, baseURL+"/version.json.sig", maxMetadataBytes)
		if err != nil {
			return nil, fmt.Errorf("fetch version.json.sig: %w", err)
		}
		if err := VerifySignature(raw, sig, pubKeys); err != nil {
			return nil, fmt.Errorf("version.json signature invalid: %w", err)
		}
		signed = true
	}

	manifest, err := ParseVersionManifest(raw)
	if err != nil {
		return nil, err
	}

	return &CheckResult{
		LocalVersion:  common.VERSION,
		RemoteVersion: manifest.Version,
		MinVersion:    manifest.MinVersion,
		ChangeLog:     manifest.ChangeLog,
		NeedUpdate:    version.Compare(manifest.Version, common.VERSION) > 0,
		Signed:        signed,
	}, nil
}

// Apply downloads, verifies, backs up, installs, restarts services, and rolls back automatically on failure.
func Apply(opts ApplyOptions) (retErr error) {
	signal.Ignore(syscall.SIGHUP)
	log := newLogger(opts.LogFile)
	defer func() {
		if retErr != nil {
			log.Logf("ToastOS upgrade failed: %v", retErr)
		} else {
			log.Logf("ToastOS upgrade successfully")
		}
		log.Close()
	}()

	if os.Geteuid() != 0 {
		return errors.New("toast-updater apply must run as root")
	}
	if fi, err := os.Stat("/run/systemd/system"); err != nil || !fi.IsDir() {
		return errors.New("systemd is required")
	}

	lock, err := AcquireLock(LockPath)
	if err != nil {
		return err
	}
	defer lock.Close()

	baseURL, err := ValidateBaseURL(opts.BaseURL, opts.InsecureLAN)
	if err != nil {
		return err
	}
	pubKeys, err := LoadPublicKeys(opts.PubKeyPath)
	if err != nil {
		return err
	}
	if err := requireKeys(pubKeys, opts.InsecureLAN); err != nil {
		return err
	}

	goArch := runtime.GOARCH
	if goArch != "arm64" && goArch != "amd64" {
		return fmt.Errorf("unsupported architecture: %s", goArch)
	}

	keepBackups := opts.KeepBackups
	if keepBackups == 0 {
		keepBackups = DefaultKeepBackups
	}

	client := newHTTPClient(15 * time.Second)
	dlClient := newHTTPClient(5 * time.Minute)

	log.Logf("==> ToastOS updater: checking %s/version.json", baseURL)
	versionRaw, err := fetchBytes(client, baseURL+"/version.json", maxMetadataBytes)
	if err != nil {
		return fmt.Errorf("fetch version.json: %w", err)
	}
	if len(pubKeys) > 0 {
		sig, err := fetchBytes(client, baseURL+"/version.json.sig", maxMetadataBytes)
		if err != nil {
			return fmt.Errorf("fetch version.json.sig: %w", err)
		}
		if err := VerifySignature(versionRaw, sig, pubKeys); err != nil {
			return fmt.Errorf("version.json signature invalid: %w", err)
		}
		log.Logf("  [OK] version.json Ed25519 signature verified")
	} else {
		log.Logf("  [WARN] running in --insecure-lan mode without Ed25519 signature verification")
	}

	manifest, err := ParseVersionManifest(versionRaw)
	if err != nil {
		return err
	}

	targetVer := strings.TrimSpace(opts.TargetVersion)
	if targetVer == "" {
		targetVer = manifest.Version
	}
	if err := ValidateVersionTransition(common.VERSION, targetVer, manifest.MinVersion, opts.AllowDowngrade); err != nil {
		return err
	}

	tarName := fmt.Sprintf("toastos-%s-linux-%s.tar.gz", targetVer, goArch)
	log.Logf("==> Target version: %s (current: %s, min_version: %s, arch: %s)", targetVer, common.VERSION, manifest.MinVersion, goArch)

	sumsRaw, err := fetchBytes(client, baseURL+"/SHA256SUMS", maxMetadataBytes)
	if err != nil {
		return fmt.Errorf("fetch SHA256SUMS: %w", err)
	}
	if len(pubKeys) > 0 {
		sumsSig, err := fetchBytes(client, baseURL+"/SHA256SUMS.sig", maxMetadataBytes)
		if err != nil {
			return fmt.Errorf("fetch SHA256SUMS.sig: %w", err)
		}
		if err := VerifySignature(sumsRaw, sumsSig, pubKeys); err != nil {
			return fmt.Errorf("SHA256SUMS signature invalid: %w", err)
		}
		log.Logf("  [OK] SHA256SUMS Ed25519 signature verified")
	}

	expectedHash, err := ParseSHA256Sums(sumsRaw, tarName)
	if err != nil {
		return err
	}

	workDir, err := os.MkdirTemp("", "toast-updater-*")
	if err != nil {
		return fmt.Errorf("create temp dir: %w", err)
	}
	defer os.RemoveAll(workDir)

	tarPath := filepath.Join(workDir, tarName)
	log.Logf("==> Downloading %s...", tarName)
	if err := downloadFile(dlClient, baseURL+"/"+tarName, tarPath, maxArchiveBytes); err != nil {
		return fmt.Errorf("download %s: %w", tarName, err)
	}

	if err := VerifySHA256(tarPath, expectedHash); err != nil {
		return err
	}
	log.Logf("  [OK] SHA256 verified (%s)", tarName)

	extractDir := filepath.Join(workDir, "extract")
	pkgRoot, err := ExtractTarGz(tarPath, extractDir)
	if err != nil {
		return err
	}
	if err := ValidatePackage(pkgRoot); err != nil {
		return err
	}
	log.Logf("  [OK] Package structure validated")

	backupDir, err := createBackup(BackupBaseDir, common.VERSION)
	if err != nil {
		return fmt.Errorf("create backup: %w", err)
	}
	log.Logf("==> Backup created: %s", backupDir)

	if err := installPackage(pkgRoot); err != nil {
		log.Logf("  [FAIL] install failed, attempting automatic rollback: %v", err)
		if rbErr := restoreBackup(backupDir); rbErr != nil {
			return fmt.Errorf("install failed (%v) and rollback failed (%v)", err, rbErr)
		}
		_ = restartServices()
		return fmt.Errorf("install failed (rolled back to %s): %w", backupDir, err)
	}

	log.Logf("==> Restarting services...")
	if err := restartServices(); err != nil {
		log.Logf("  [FAIL] restart failed, attempting automatic rollback: %v", err)
		if rbErr := restoreBackup(backupDir); rbErr != nil {
			return fmt.Errorf("restart failed (%v) and rollback failed (%v)", err, rbErr)
		}
		_ = restartServices()
		return fmt.Errorf("restart failed (rolled back to %s): %w", backupDir, err)
	}

	log.Logf("==> Running post-update health checks...")
	if err := healthCheck(); err != nil {
		log.Logf("  [FAIL] health check failed, attempting automatic rollback: %v", err)
		if rbErr := restoreBackup(backupDir); rbErr != nil {
			return fmt.Errorf("health check failed (%v) and rollback failed (%v)", err, rbErr)
		}
		_ = restartServices()
		return fmt.Errorf("health check failed (rolled back to %s): %w", backupDir, err)
	}
	log.Logf("  [OK] All services active and /v1/users/status returned 200")

	if keepBackups > 0 {
		if err := PruneBackups(BackupBaseDir, keepBackups); err != nil {
			log.Logf("  [WARN] failed to prune old backups: %v", err)
		}
	}

	return nil
}

// Rollback restores a previous backup and restarts services.
func Rollback(opts RollbackOptions) (retErr error) {
	signal.Ignore(syscall.SIGHUP)
	log := newLogger(opts.LogFile)
	defer func() {
		if retErr != nil {
			log.Logf("ToastOS rollback failed: %v", retErr)
		} else {
			log.Logf("ToastOS rollback successfully")
		}
		log.Close()
	}()

	if os.Geteuid() != 0 {
		return errors.New("toast-updater rollback must run as root")
	}
	lock, err := AcquireLock(LockPath)
	if err != nil {
		return err
	}
	defer lock.Close()

	backupDir := strings.TrimSpace(opts.FromDir)
	if backupDir == "" {
		backupDir, err = latestBackupDir(BackupBaseDir)
		if err != nil {
			return err
		}
	}
	log.Logf("==> Rolling back from %s...", backupDir)
	if err := restoreBackup(backupDir); err != nil {
		return err
	}
	if err := restartServices(); err != nil {
		return err
	}
	if err := healthCheck(); err != nil {
		return err
	}
	log.Logf("  [OK] Rollback completed and services healthy")
	return nil
}

func createBackup(baseDir, currentVer string) (string, error) {
	ts := time.Now().Format("20060102-150405")
	bdir := filepath.Join(baseDir, ts)
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		return "", err
	}
	_ = os.WriteFile(filepath.Join(bdir, "version.txt"), []byte(currentVer+"\n"), 0o644)

	allBins := append(append([]string{}, ServiceBins...), OptionalCLIBins...)
	for _, b := range allBins {
		src := filepath.Join("/usr/bin", b)
		if fileExists(src) {
			if err := AtomicInstallFile(src, filepath.Join(bdir, "bin", b), 0o755); err != nil {
				return "", err
			}
		}
	}
	for _, u := range SystemdUnits {
		src := filepath.Join("/usr/lib/systemd/system", u)
		if fileExists(src) {
			if err := AtomicInstallFile(src, filepath.Join(bdir, "systemd", u), 0o644); err != nil {
				return "", err
			}
		}
	}
	if fileExists("/etc/pam.d/pwauth") {
		if err := AtomicInstallFile("/etc/pam.d/pwauth", filepath.Join(bdir, "etc", "pam.d", "pwauth"), 0o644); err != nil {
			return "", err
		}
	}
	if fileExists("/var/lib/casaos/www/index.html") {
		cmd := exec.Command("tar", "-czf", filepath.Join(bdir, "www.tar.gz"), "-C", "/var/lib/casaos", "www")
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("backup www: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return bdir, nil
}

func restoreBackup(backupDir string) error {
	binDir := filepath.Join(backupDir, "bin")
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return fmt.Errorf("read backup bin dir: %w", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if err := AtomicInstallFile(filepath.Join(binDir, e.Name()), filepath.Join("/usr/bin", e.Name()), 0o755); err != nil {
			return err
		}
	}

	unitDir := filepath.Join(backupDir, "systemd")
	if unitEntries, err := os.ReadDir(unitDir); err == nil {
		for _, e := range unitEntries {
			if e.IsDir() {
				continue
			}
			if err := AtomicInstallFile(filepath.Join(unitDir, e.Name()), filepath.Join("/usr/lib/systemd/system", e.Name()), 0o644); err != nil {
				return err
			}
		}
	}

	pwauthBackup := filepath.Join(backupDir, "etc", "pam.d", "pwauth")
	if fileExists(pwauthBackup) {
		if err := AtomicInstallFile(pwauthBackup, "/etc/pam.d/pwauth", 0o644); err != nil {
			return err
		}
	}

	wwwArchive := filepath.Join(backupDir, "www.tar.gz")
	if fileExists(wwwArchive) {
		_ = os.RemoveAll("/var/lib/casaos/www")
		cmd := exec.Command("tar", "-xzf", wwwArchive, "-C", "/var/lib/casaos")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("restore www: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func installPackage(pkgRoot string) error {
	for _, b := range ServiceBins {
		if err := AtomicInstallFile(filepath.Join(pkgRoot, "bin", b), filepath.Join("/usr/bin", b), 0o755); err != nil {
			return err
		}
	}
	for _, b := range OptionalCLIBins {
		src := filepath.Join(pkgRoot, "bin", b)
		if fileExists(src) {
			if err := AtomicInstallFile(src, filepath.Join("/usr/bin", b), 0o755); err != nil {
				return err
			}
		}
	}
	for _, u := range SystemdUnits {
		if err := AtomicInstallFile(filepath.Join(pkgRoot, "systemd", u), filepath.Join("/usr/lib/systemd/system", u), 0o644); err != nil {
			return err
		}
	}
	// Preserve existing /etc/casaos/* configs; only create missing ones.
	for _, c := range ConfigFiles {
		dst := filepath.Join("/etc/casaos", c)
		if !fileExists(dst) {
			if err := AtomicInstallFile(filepath.Join(pkgRoot, "etc", "casaos", c), dst, 0o644); err != nil {
				return err
			}
		}
	}
	if err := AtomicInstallFile(filepath.Join(pkgRoot, "etc", "pam.d", "pwauth"), "/etc/pam.d/pwauth", 0o644); err != nil {
		return err
	}

	shellSrc := filepath.Join(pkgRoot, "shell")
	if fi, err := os.Stat(shellSrc); err == nil && fi.IsDir() {
		if err := os.MkdirAll("/usr/share/casaos/shell", 0o755); err != nil {
			return err
		}
		entries, _ := os.ReadDir(shellSrc)
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			mode := os.FileMode(0o644)
			if strings.HasSuffix(e.Name(), ".sh") {
				mode = 0o755
			}
			if err := AtomicInstallFile(filepath.Join(shellSrc, e.Name()), filepath.Join("/usr/share/casaos/shell", e.Name()), mode); err != nil {
				return err
			}
		}
	}

	wwwSrc := filepath.Join(pkgRoot, "www")
	if _, err := exec.LookPath("rsync"); err == nil {
		cmd := exec.Command("rsync", "-a", "--delete", wwwSrc+"/", "/var/lib/casaos/www/")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("sync www: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	} else {
		_ = os.RemoveAll("/var/lib/casaos/www")
		if err := os.MkdirAll("/var/lib/casaos/www", 0o755); err != nil {
			return err
		}
		cmd := exec.Command("cp", "-a", wwwSrc+"/.", "/var/lib/casaos/www/")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("copy www: %w (%s)", err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func restartServices() error {
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	for _, svc := range []string{"toast-authd.service", "casaos-gateway.service"} {
		if out, err := exec.Command("systemctl", "restart", svc).CombinedOutput(); err != nil {
			return fmt.Errorf("restart %s: %w (%s)", svc, err, strings.TrimSpace(string(out)))
		}
		if svc == "casaos-gateway.service" {
			time.Sleep(1 * time.Second)
		}
	}
	rest := []string{
		"restart",
		"casaos-message-bus.service",
		"casaos-user-service.service",
		"casaos.service",
		"casaos-app-management.service",
		"casaos-local-storage.service",
	}
	if out, err := exec.Command("systemctl", rest...).CombinedOutput(); err != nil {
		return fmt.Errorf("restart core services: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	time.Sleep(2 * time.Second)
	return nil
}

func healthCheck() error {
	for _, svc := range SystemdUnits {
		if err := exec.Command("systemctl", "is-active", "--quiet", svc).Run(); err != nil {
			return fmt.Errorf("service %s is not active", svc)
		}
	}
	client := &http.Client{Timeout: 5 * time.Second}
	var lastErr error
	for i := 0; i < 5; i++ {
		resp, err := client.Get("http://127.0.0.1/v1/users/status")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("unexpected HTTP %d from /v1/users/status", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(1 * time.Second)
	}
	return fmt.Errorf("health check failed: %w", lastErr)
}

func latestBackupDir(baseDir string) (string, error) {
	dirs, err := listBackupDirsDesc(baseDir)
	if err != nil {
		return "", err
	}
	if len(dirs) == 0 {
		return "", fmt.Errorf("no backups found in %s", baseDir)
	}
	return filepath.Join(baseDir, dirs[0]), nil
}

func listBackupDirsDesc(baseDir string) ([]string, error) {
	entries, err := os.ReadDir(baseDir)
	if err != nil {
		return nil, err
	}
	var dirs []string
	for _, e := range entries {
		if e.IsDir() {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(dirs)))
	return dirs, nil
}

// PruneBackups keeps the newest keep backup directories inside baseDir and deletes older ones.
func PruneBackups(baseDir string, keep int) error {
	if keep <= 0 {
		return nil
	}
	dirs, err := listBackupDirsDesc(baseDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for i := keep; i < len(dirs); i++ {
		if err := os.RemoveAll(filepath.Join(baseDir, dirs[i])); err != nil {
			return fmt.Errorf("remove old backup %s: %w", dirs[i], err)
		}
	}
	return nil
}
