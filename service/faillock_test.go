// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"testing"
)

func TestParseFaillockOutput(t *testing.T) {
	raw := `operador:
When                Type  Source                                           Valid
2026-12-21 04:10:01 RHOST 192.168.1.10                                         V
2026-12-21 04:10:05 RHOST 192.168.1.10                                         V
2026-12-21 04:10:09 RHOST 192.168.1.10                                         V
2026-12-21 04:10:12 RHOST 192.168.1.10                                         V
2026-12-21 04:10:15 RHOST 192.168.1.15                                         V
invitado:
When                Type  Source                                           Valid
2026-12-21 03:00:00 RHOST 10.0.0.5                                             I
2026-12-21 03:05:00 RHOST 10.0.0.5                                             V
vacio:
When                Type  Source                                           Valid
`
	entries := ParseFaillockOutput(raw, 5)
	if len(entries) != 2 {
		t.Fatalf("expected 2 entries with valid attempts, got %d: %+v", len(entries), entries)
	}
	if entries[0].Username != "operador" || entries[0].Attempts != 5 || !entries[0].Locked {
		t.Fatalf("unexpected first entry: %+v", entries[0])
	}
	if entries[0].Source != "192.168.1.10" && entries[0].Source != "192.168.1.15" {
		t.Fatalf("unexpected source: %s", entries[0].Source)
	}
	if entries[1].Username != "invitado" || entries[1].Attempts != 1 || entries[1].Locked {
		t.Fatalf("unexpected second entry: %+v", entries[1])
	}
}

func TestParseAuthFailureEvents(t *testing.T) {
	lines := []string{
		"2026-12-21T04:00:00+0000 toastbox sshd[101]: Accepted publickey for admin from 192.168.66.10 port 51234 ssh2",
		"2026-12-21T04:01:00+0000 toastbox sshd[102]: Failed password for invalid user root from 10.20.30.40 port 55555 ssh2",
		"2026-12-21T04:02:00+0000 toastbox pwauth[201]: pam_unix(pwauth:auth): authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=192.168.66.50 user=operador",
		"2026-12-21T04:03:00+0000 toastbox toast-authd[301]: Account locked for operador after repeated failures",
	}

	events := ParseAuthFailureEvents(lines, 10)
	if len(events) != 3 {
		t.Fatalf("expected 3 failure events, got %d: %+v", len(events), events)
	}
	// Newest first.
	if events[0].Service != "toast-authd" || events[0].User != "operador" {
		t.Fatalf("unexpected newest event: %+v", events[0])
	}
	if events[1].Service != "pwauth" || events[1].User != "operador" || events[1].SourceIP != "192.168.66.50" {
		t.Fatalf("unexpected pwauth event: %+v", events[1])
	}
	if events[2].Service != "sshd" || events[2].User != "root" || events[2].SourceIP != "10.20.30.40" {
		t.Fatalf("unexpected sshd event: %+v", events[2])
	}

	limited := ParseAuthFailureEvents(lines, 2)
	if len(limited) != 2 {
		t.Fatalf("expected limit 2, got %d", len(limited))
	}
}

func TestIsFaillockMissingTallyOutput(t *testing.T) {
	if !isFaillockMissingTallyOutput("") {
		t.Fatal("expected empty output to be treated as missing tally directory")
	}
	if !isFaillockMissingTallyOutput("   \n\t ") {
		t.Fatal("expected whitespace output to be treated as missing tally directory")
	}
	if !isFaillockMissingTallyOutput("faillock: Error opening the tally directory: No such file or directory") {
		t.Fatal("expected 'No such file or directory' output to be treated as missing tally directory")
	}
	if isFaillockMissingTallyOutput("faillock: permission denied") {
		t.Fatal("expected permission denied to return false")
	}
}
