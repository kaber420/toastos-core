package route

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTCPV1RequiresJWTWithoutLoopbackSkipper(t *testing.T) {
	h := InitV1Router()
	req := httptest.NewRequest(http.MethodPost, "/v1/notify/system_status", strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:43210"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized on TCP loopback without JWT, got %d", rec.Code)
	}
}

func TestCoreIPCUnixServer_PermissionsAndPeerCred(t *testing.T) {
	tmp := t.TempDir()

	// 1. Verify 0600 permissions and SO_PEERCRED rejection for mismatched UID
	sockReject := filepath.Join(tmp, "reject.sock")
	srvReject, err := StartIPCUnixServer(sockReject, uint32(os.Geteuid())+1000)
	if err != nil {
		t.Fatalf("StartIPCUnixServer(reject) failed: %v", err)
	}
	defer srvReject.Close()

	fi, err := os.Stat(sockReject)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected socket mode 0600, got %04o", fi.Mode().Perm())
	}

	clientReject := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockReject)
			},
		},
	}
	if _, err := clientReject.Post("http://unix/v1/notify/system_status", "application/json", strings.NewReader(`{}`)); err == nil {
		t.Fatalf("expected SO_PEERCRED to reject mismatched UID connection")
	}

	// 2. Verify matching UID is accepted over Unix socket
	sockAllow := filepath.Join(tmp, "allow.sock")
	srvAllow, err := StartIPCUnixServer(sockAllow, uint32(os.Geteuid()))
	if err != nil {
		t.Fatalf("StartIPCUnixServer(allow) failed: %v", err)
	}
	defer srvAllow.Close()

	clientAllow := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockAllow)
			},
		},
	}
	resp, err := clientAllow.Get("http://unix/nonexistent")
	if err != nil {
		t.Fatalf("expected matching UID to connect over unix socket, got error: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 from dedicated IPC router on unknown path, got %d", resp.StatusCode)
	}
}
