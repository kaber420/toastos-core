// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"strings"
	"testing"

	model2 "github.com/IceWhaleTech/CasaOS/service/model"
)

func TestRenderGlobalConfigDefaults(t *testing.T) {
	cfg := SambaConfig{
		Interfaces: []string{"eth0", "eth0", "lo", "bad iface"},
	}
	out := RenderGlobalConfig(cfg, SambaSharesConfPath, false)

	expected := []string{
		SambaManagedHeader,
		"server min protocol = SMB3",
		"smb encrypt = desired",
		"bind interfaces only = yes",
		"interfaces = lo eth0",
		"security = user",
		"map to guest = never",
		"include = " + SambaSharesConfPath,
	}
	for _, want := range expected {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in generated global config:\n%s", want, out)
		}
	}
}

func TestRenderGlobalConfigWithGuestAndSMB2(t *testing.T) {
	cfg := SambaConfig{
		MinProtocol: "SMB2",
		Encrypt:     "required",
		Interfaces:  []string{"br0"},
	}
	out := RenderGlobalConfig(cfg, "/tmp/smb.toast.conf", true)
	if !strings.Contains(out, "server min protocol = SMB2") {
		t.Fatalf("expected SMB2 in output:\n%s", out)
	}
	if !strings.Contains(out, "smb encrypt = required") {
		t.Fatalf("expected encrypt required in output:\n%s", out)
	}
	if !strings.Contains(out, "map to guest = bad user") {
		t.Fatalf("expected map to guest = bad user when guest share enabled:\n%s", out)
	}
}

func TestRenderSharesConfigHardening(t *testing.T) {
	shares := []model2.SharesDBModel{
		{
			Name:          "data]injected",
			Path:          "/mnt/ssd/data",
			ValidUsers:    "alice, root",
			ReadOnlyUsers: "bob",
			GuestOk:       false,
			ForceUser:     "root",
			ForceGroup:    "root",
		},
		{
			Name:    "default_acl",
			Path:    "/mnt/ssd/shared",
			GuestOk: false,
		},
		{
			Name:          "ro_only",
			Path:          "/mnt/ssd/archive",
			ReadOnlyUsers: "viewer",
			GuestOk:       false,
		},
	}

	out := RenderSharesConfig(shares)
	if strings.Contains(out, "force user = root") {
		t.Fatalf("must never emit force user = root:\n%s", out)
	}
	if strings.Contains(out, "force group = root") {
		t.Fatalf("must never emit force group = root:\n%s", out)
	}
	if strings.Contains(out, "0777") {
		t.Fatalf("must never emit 0777 masks:\n%s", out)
	}
	checks := []string{
		"[datainjected]",
		"guest ok = no",
		"public = no",
		"valid users = alice, bob",
		"write list = alice",
		"read list = bob",
		"create mask = 0660",
		"directory mask = 0770",
		"force group = toastsmb",
		"[default_acl]",
		"valid users = @toastsmb",
		"[ro_only]",
		"read only = yes",
	}
	for _, want := range checks {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in shares config:\n%s", want, out)
		}
	}
}
