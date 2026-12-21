package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	net2 "net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/tidwall/gjson"
)

const (
	ztPortFile  = "/var/lib/zerotier-one/zerotier-one.port"
	ztTokenFile = "/var/lib/zerotier-one/authtoken.secret"
	ztDefaultPort = "9993"
)

var (
	ztNetworkIDRegex = regexp.MustCompile(`^[0-9a-fA-F]{16}$`)
	ztInstallMu      sync.Mutex
)

func normalizeZeroTierNetworkID(networkID string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(networkID))
	if !ztNetworkIDRegex.MatchString(id) {
		return "", fmt.Errorf("invalid ZeroTier Network ID: must be 16 hexadecimal characters")
	}
	return id, nil
}

func isZeroTierInstalled() bool {
	if _, err := exec.LookPath("zerotier-one"); err == nil {
		return true
	}
	if _, err := exec.LookPath("zerotier-cli"); err == nil {
		return true
	}
	if _, err := os.Stat("/usr/sbin/zerotier-one"); err == nil {
		return true
	}
	return false
}

func ztRequest(method, path string, body []byte) ([]byte, int, error) {
	port := ztDefaultPort
	if portBytes, err := os.ReadFile(ztPortFile); err == nil {
		if trimmed := strings.TrimSpace(string(portBytes)); trimmed != "" {
			port = trimmed
		}
	}

	tokenBytes, err := os.ReadFile(ztTokenFile)
	if err != nil {
		return nil, 0, errors.New("unable to read ZeroTier local auth token")
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return nil, 0, errors.New("ZeroTier local auth token is empty")
	}

	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}

	targetURL := fmt.Sprintf("http://127.0.0.1:%s%s", port, path)
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("X-ZT1-Auth", token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return respBody, resp.StatusCode, nil
}

func (s *systemService) GetZeroTierStatus() model.ZeroTierStatus {
	status := model.ZeroTierStatus{
		Networks: []model.ZeroTierNetwork{},
	}

	if !isZeroTierInstalled() {
		return status
	}
	status.Installed = true

	statusBody, code, err := ztRequest(http.MethodGet, "/status", nil)
	if err != nil || code != http.StatusOK {
		_ = exec.Command("systemctl", "is-active", "--quiet", "zerotier-one").Run()
		status.Running = false
		return status
	}

	status.Running = true
	status.NodeID = gjson.GetBytes(statusBody, "address").String()
	status.Online = gjson.GetBytes(statusBody, "online").Bool()
	status.Version = gjson.GetBytes(statusBody, "version").String()

	netBody, netCode, err := ztRequest(http.MethodGet, "/network", nil)
	if err != nil || netCode != http.StatusOK {
		return status
	}

	items := gjson.ParseBytes(netBody).Array()
	for _, item := range items {
		id := item.Get("id").String()
		if id == "" {
			id = item.Get("nwid").String()
		}

		assigned := []string{}
		ipv4s := []string{}
		for _, addrRes := range item.Get("assignedAddresses").Array() {
			addr := addrRes.String()
			if addr == "" {
				continue
			}
			assigned = append(assigned, addr)

			ipPart := strings.SplitN(addr, "/", 2)[0]
			if parsed := net2.ParseIP(ipPart); parsed != nil && parsed.To4() != nil {
				ipv4s = append(ipv4s, ipPart)
			}
		}

		status.Networks = append(status.Networks, model.ZeroTierNetwork{
			ID:                id,
			Name:              item.Get("name").String(),
			Status:            item.Get("status").String(),
			Type:              item.Get("type").String(),
			MAC:               item.Get("mac").String(),
			Device:            item.Get("portDeviceName").String(),
			AssignedAddresses: assigned,
			IPv4Addresses:     ipv4s,
		})
	}

	return status
}

func (s *systemService) SetZeroTierServiceState(running bool) (model.ZeroTierStatus, error) {
	if !isZeroTierInstalled() {
		return model.ZeroTierStatus{Networks: []model.ZeroTierNetwork{}}, errors.New("zerotier-one is not installed")
	}

	action := "stop"
	if running {
		action = "start"
	}

	var cmd *exec.Cmd
	if os.Geteuid() != 0 {
		cmd = exec.Command("sudo", "systemctl", action, "zerotier-one")
	} else {
		cmd = exec.Command("systemctl", action, "zerotier-one")
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return s.GetZeroTierStatus(), fmt.Errorf("failed to %s zerotier-one: %s", action, strings.TrimSpace(string(out)))
	}

	if running {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, code, err := ztRequest(http.MethodGet, "/status", nil); err == nil && code == http.StatusOK {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	return s.GetZeroTierStatus(), nil
}

func (s *systemService) InstallZeroTier() (model.ZeroTierStatus, error) {
	if !ztInstallMu.TryLock() {
		return s.GetZeroTierStatus(), errors.New("ZeroTier installation already in progress")
	}
	defer ztInstallMu.Unlock()

	if !isZeroTierInstalled() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()

		installScript := `
set -e
export DEBIAN_FRONTEND=noninteractive
if ! dpkg -s curl gnupg ca-certificates >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq curl gnupg ca-certificates
fi
curl -fsSL https://install.zerotier.com | bash
`
		out, err := exec.CommandContext(ctx, "bash", "-c", installScript).CombinedOutput()
		if err != nil {
			return s.GetZeroTierStatus(), fmt.Errorf("failed to install ZeroTier: %s", strings.TrimSpace(string(out)))
		}
	}

	if out, err := exec.Command("systemctl", "enable", "--now", "zerotier-one").CombinedOutput(); err != nil {
		return s.GetZeroTierStatus(), fmt.Errorf("failed to enable zerotier-one: %s", strings.TrimSpace(string(out)))
	}

	for i := 0; i < 20; i++ {
		st := s.GetZeroTierStatus()
		if st.Running {
			return st, nil
		}
		time.Sleep(500 * time.Millisecond)
	}

	return s.GetZeroTierStatus(), nil
}

func (s *systemService) JoinZeroTierNetwork(networkID string) (model.ZeroTierStatus, error) {
	id, err := normalizeZeroTierNetworkID(networkID)
	if err != nil {
		return model.ZeroTierStatus{Networks: []model.ZeroTierNetwork{}}, err
	}

	respBody, code, err := ztRequest(http.MethodPost, "/network/"+id, []byte("{}"))
	if err != nil {
		return s.GetZeroTierStatus(), fmt.Errorf("failed to join ZeroTier network: %w", err)
	}
	if code >= http.StatusBadRequest {
		return s.GetZeroTierStatus(), fmt.Errorf("ZeroTier daemon rejected join (%d): %s", code, strings.TrimSpace(string(respBody)))
	}

	time.Sleep(300 * time.Millisecond)
	return s.GetZeroTierStatus(), nil
}

func (s *systemService) LeaveZeroTierNetwork(networkID string) (model.ZeroTierStatus, error) {
	id, err := normalizeZeroTierNetworkID(networkID)
	if err != nil {
		return model.ZeroTierStatus{Networks: []model.ZeroTierNetwork{}}, err
	}

	respBody, code, err := ztRequest(http.MethodDelete, "/network/"+id, nil)
	if err != nil {
		return s.GetZeroTierStatus(), fmt.Errorf("failed to leave ZeroTier network: %w", err)
	}
	if code >= http.StatusBadRequest {
		return s.GetZeroTierStatus(), fmt.Errorf("ZeroTier daemon rejected leave (%d): %s", code, strings.TrimSpace(string(respBody)))
	}

	return s.GetZeroTierStatus(), nil
}
