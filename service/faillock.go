// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/IceWhaleTech/CasaOS/model"
)

const (
	defaultFaillockDeny       = 5
	defaultFaillockUnlockTime = 600
	defaultAuthEventsLimit    = 50
	maxAuthEventsLimit        = 200
)

var (
	pamDenyRe         = regexp.MustCompile(`\bdeny\s*=\s*(\d+)`)
	pamUnlockTimeRe   = regexp.MustCompile(`\bunlock_time\s*=\s*(\d+)`)
	faillockHeaderRe  = regexp.MustCompile(`^([a-z_][a-z0-9_-]*):\s*$`)
	authFromIPRe      = regexp.MustCompile(`\bfrom\s+([0-9a-fA-F:.]+)`)
	authRhostRe       = regexp.MustCompile(`\brhost=([0-9a-fA-F:.]+)`)
	authInvalidUserRe = regexp.MustCompile(`Invalid user\s+(\S+)`)
	authFailedForRe   = regexp.MustCompile(`Failed password for (?:invalid user\s+)?(\S+)`)
	authPamUserRe     = regexp.MustCompile(`\buser=([a-zA-Z0-9_.-]+)`)
	authLockedUserRe  = regexp.MustCompile(`(?i)account locked[^a-z0-9_.-]*(?:for\s+)?([a-z_][a-z0-9_-]*)?`)
	authSyslogLineRe  = regexp.MustCompile(`^(\S+)\s+\S+\s+([a-zA-Z0-9_.-]+)(?:\[\d+\])?:\s*(.*)$`)
)

// SecurityService manages host faillock inspection/reset and nftables management input firewall.
type SecurityService interface {
	GetFaillockStatus() (model.FaillockStatus, error)
	ResetFaillockUser(username string) error
	GetAuthFailureEvents(limit int) ([]model.AuthFailureEvent, error)

	GetFirewallStatus() model.FirewallStatus
	UpdateFirewall(req model.FirewallConfigRequest) (model.FirewallStatus, error)
	ConfirmFirewall() (model.FirewallStatus, error)
	RollbackFirewall() (model.FirewallStatus, error)
}

type securityService struct {
	fw *firewallManager
}

// NewSecurityService constructs a SecurityService backed by host faillock/journalctl and nftables.
func NewSecurityService() SecurityService {
	return &securityService{
		fw: newFirewallManager(),
	}
}

func findFaillockBinary() string {
	if p, err := exec.LookPath("faillock"); err == nil && p != "" {
		return p
	}
	for _, candidate := range []string{"/usr/bin/faillock", "/usr/sbin/faillock"} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
			return candidate
		}
	}
	return ""
}

func readFaillockPolicy() (int, int) {
	deny := defaultFaillockDeny
	unlockTime := defaultFaillockUnlockTime

	// Check /etc/security/faillock.conf first, then /etc/pam.d/pwauth (ToastOS default).
	for _, path := range []string{"/etc/security/faillock.conf", "/etc/pam.d/pwauth"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := string(data)
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			if m := pamDenyRe.FindStringSubmatch(trimmed); len(m) == 2 {
				if v, err := strconv.Atoi(m[1]); err == nil && v > 0 {
					deny = v
				}
			}
			if m := pamUnlockTimeRe.FindStringSubmatch(trimmed); len(m) == 2 {
				if v, err := strconv.Atoi(m[1]); err == nil && v >= 0 {
					unlockTime = v
				}
			}
		}
	}

	return deny, unlockTime
}

// ParseFaillockOutput parses stdout from `faillock` into structured user entries.
func ParseFaillockOutput(out string, denyThreshold int) []model.FaillockEntry {
	if denyThreshold <= 0 {
		denyThreshold = defaultFaillockDeny
	}

	entries := make([]model.FaillockEntry, 0)
	var current *model.FaillockEntry

	flush := func() {
		if current == nil {
			return
		}
		if current.Attempts > 0 {
			current.Locked = current.Attempts >= denyThreshold
			entries = append(entries, *current)
		}
		current = nil
	}

	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if m := faillockHeaderRe.FindStringSubmatch(line); len(m) == 2 {
			flush()
			current = &model.FaillockEntry{Username: m[1]}
			continue
		}
		if current == nil {
			continue
		}
		if strings.HasPrefix(strings.ToLower(line), "when ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		// Valid failure entries end with "V" flag.
		if fields[len(fields)-1] != "V" {
			continue
		}
		current.Attempts++
		current.LastFailure = fields[0] + " " + fields[1]
		if len(fields) >= 5 {
			current.Source = fields[3]
		}
	}
	flush()

	return entries
}

func isFaillockMissingTallyOutput(out string) bool {
	trimmed := strings.TrimSpace(out)
	if trimmed == "" {
		return true
	}
	return strings.Contains(strings.ToLower(trimmed), "no such file or directory")
}

func (s *securityService) GetFaillockStatus() (model.FaillockStatus, error) {
	deny, unlockTime := readFaillockPolicy()
	status := model.FaillockStatus{
		Available:     false,
		DenyThreshold: deny,
		UnlockTimeSec: unlockTime,
		Entries:       []model.FaillockEntry{},
	}

	bin := findFaillockBinary()
	if bin == "" {
		return status, nil
	}
	status.Available = true

	out, err := exec.Command(bin).CombinedOutput()
	if err != nil {
		// Some systems return non-zero when /run/faillock or tally files do not exist yet.
		if isFaillockMissingTallyOutput(string(out)) {
			return status, nil
		}
		return status, fmt.Errorf("faillock failed: %s", strings.TrimSpace(string(out)))
	}

	status.Entries = ParseFaillockOutput(string(out), deny)
	return status, nil
}

func (s *securityService) ResetFaillockUser(username string) error {
	username = strings.TrimSpace(username)
	if !validSshUserRe.MatchString(username) {
		return fmt.Errorf("invalid username")
	}
	bin := findFaillockBinary()
	if bin == "" {
		return fmt.Errorf("faillock is not installed")
	}
	if out, err := exec.Command(bin, "--user", username, "--reset").CombinedOutput(); err != nil {
		return fmt.Errorf("faillock reset failed: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func isAuthFailureLine(msg string) bool {
	low := strings.ToLower(msg)
	return strings.Contains(low, "failed password") ||
		strings.Contains(low, "invalid user") ||
		strings.Contains(low, "authentication failure") ||
		strings.Contains(low, "maximum authentication attempts") ||
		strings.Contains(low, "account locked") ||
		strings.Contains(low, "faillock")
}

// ParseAuthFailureEvents extracts auth failure events from journalctl short-iso lines, newest first.
func ParseAuthFailureEvents(lines []string, limit int) []model.AuthFailureEvent {
	if limit <= 0 {
		limit = defaultAuthEventsLimit
	}
	if limit > maxAuthEventsLimit {
		limit = maxAuthEventsLimit
	}

	parsed := make([]model.AuthFailureEvent, 0)
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		m := authSyslogLineRe.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		ts, svc, msg := m[1], m[2], strings.TrimSpace(m[3])
		if !isAuthFailureLine(msg) {
			continue
		}

		evt := model.AuthFailureEvent{
			Timestamp: ts,
			Service:   svc,
			Message:   msg,
		}
		if sm := authFailedForRe.FindStringSubmatch(msg); len(sm) == 2 {
			evt.User = sm[1]
		} else if sm := authInvalidUserRe.FindStringSubmatch(msg); len(sm) == 2 {
			evt.User = sm[1]
		} else if sm := authPamUserRe.FindStringSubmatch(msg); len(sm) == 2 {
			evt.User = sm[1]
		} else if sm := authLockedUserRe.FindStringSubmatch(msg); len(sm) == 2 && sm[1] != "" {
			evt.User = sm[1]
		}

		if sm := authFromIPRe.FindStringSubmatch(msg); len(sm) == 2 {
			evt.SourceIP = sm[1]
		} else if sm := authRhostRe.FindStringSubmatch(msg); len(sm) == 2 {
			evt.SourceIP = sm[1]
		}

		parsed = append(parsed, evt)
	}

	// Reverse so newest events appear first.
	for i, j := 0, len(parsed)-1; i < j; i, j = i+1, j-1 {
		parsed[i], parsed[j] = parsed[j], parsed[i]
	}

	if len(parsed) > limit {
		parsed = parsed[:limit]
	}
	return parsed
}

func (s *securityService) GetAuthFailureEvents(limit int) ([]model.AuthFailureEvent, error) {
	if limit <= 0 {
		limit = defaultAuthEventsLimit
	}
	if limit > maxAuthEventsLimit {
		limit = maxAuthEventsLimit
	}

	if _, err := exec.LookPath("journalctl"); err != nil {
		return []model.AuthFailureEvent{}, nil
	}

	out, err := exec.Command(
		"journalctl",
		"--no-pager",
		"-n", "250",
		"-o", "short-iso",
		"SYSLOG_IDENTIFIER=sshd",
		"+",
		"SYSLOG_IDENTIFIER=pwauth",
		"+",
		"SYSLOG_IDENTIFIER=toast-authd",
	).Output()
	if err != nil {
		return []model.AuthFailureEvent{}, nil
	}

	lines := strings.Split(string(out), "\n")
	return ParseAuthFailureEvents(lines, limit), nil
}
