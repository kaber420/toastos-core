// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestRenderSshdDropInDefaultsAndVariants(t *testing.T) {
	def := RenderSshdDropIn(defaultSshdConfig())
	for _, want := range []string{
		SshdManagedHeader,
		"Port 22",
		"PermitRootLogin prohibit-password",
		"PasswordAuthentication yes",
		"PubkeyAuthentication yes",
		"AllowGroups toastssh root",
		"KbdInteractiveAuthentication no",
	} {
		if !strings.Contains(def, want) {
			t.Errorf("expected %q in default drop-in:\n%s", want, def)
		}
	}

	strict := RenderSshdDropIn(SshdConfig{
		Port:            2222,
		PasswordAuth:    false,
		PermitRootLogin: "no",
		RestrictGroup:   true,
		TwoFAEnabled:    true,
	})
	for _, want := range []string{
		"Port 2222",
		"PermitRootLogin no",
		"PasswordAuthentication no",
		"AllowGroups toastssh\n",
		"UsePAM yes",
		"KbdInteractiveAuthentication yes",
		"AuthenticationMethods publickey,keyboard-interactive\n",
	} {
		if !strings.Contains(strict, want) {
			t.Errorf("expected %q in strict drop-in:\n%s", want, strict)
		}
	}

	twoFAWithPass := RenderSshdDropIn(SshdConfig{
		Port:            22,
		PasswordAuth:    true,
		PermitRootLogin: "no",
		RestrictGroup:   false,
		TwoFAEnabled:    true,
	})
	if !strings.Contains(twoFAWithPass, "AuthenticationMethods publickey,keyboard-interactive password,keyboard-interactive") {
		t.Errorf("expected dual auth methods in:\n%s", twoFAWithPass)
	}
	if strings.Contains(twoFAWithPass, "AllowGroups") {
		t.Errorf("did not expect AllowGroups when RestrictGroup is false:\n%s", twoFAWithPass)
	}
}

func TestParseAuthorizedKeyLine(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " operador@laptop"

	kType, kData, comment, fp, ok := ParseAuthorizedKeyLine(line)
	if !ok {
		t.Fatalf("expected valid key line: %s", line)
	}
	if kType != "ssh-ed25519" {
		t.Errorf("unexpected type: %s", kType)
	}
	if comment != "operador@laptop" {
		t.Errorf("unexpected comment: %s", comment)
	}
	if !strings.HasPrefix(fp, "SHA256:") {
		t.Errorf("unexpected fingerprint: %s", fp)
	}
	if kData != line {
		t.Errorf("expected normalized line to match input")
	}

	if _, _, _, _, ok := ParseAuthorizedKeyLine("not-a-valid-key"); ok {
		t.Error("expected invalid key to be rejected")
	}
	if _, _, _, _, ok := ParseAuthorizedKeyLine(line + "\n" + line); ok {
		t.Error("expected multiline key to be rejected")
	}
}

func TestParseSshSessionsFromPS(t *testing.T) {
	psOut := `  PID USER     TT       ELAPSED COMMAND
  501 root     ?        10:00:00 sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups
 1234 root     ?           05:12 sshd: operador [priv]
 1235 operador ?           05:12 sshd: operador@pts/0
 1400 root     ?           01:02 sshd: admin@notty
`
	whoOut := `operador pts/0        2026-12-21 03:00 (192.168.1.50)`
	sessions := ParseSshSessionsFromPS(psOut, whoOut)
	if len(sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d: %+v", len(sessions), sessions)
	}
	if sessions[0].PID != 1235 || sessions[0].User != "operador" || sessions[0].TTY != "pts/0" || sessions[0].Remote != "192.168.1.50" {
		t.Errorf("unexpected first session: %+v", sessions[0])
	}
	if sessions[1].PID != 1400 || sessions[1].User != "admin" || sessions[1].TTY != "notty" {
		t.Errorf("unexpected second session: %+v", sessions[1])
	}
}
