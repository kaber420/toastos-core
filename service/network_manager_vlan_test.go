// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"testing"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/godbus/dbus/v5"
)

func TestValidateVlanParentAndID(t *testing.T) {
	physical := []string{"eth0", "eth1"}

	parent, ifName, err := validateVlanParentAndID(" eth0 ", 1, physical)
	if err != nil {
		t.Fatalf("expected valid vlan 1, got err: %v", err)
	}
	if parent != "eth0" || ifName != "eth0.1" {
		t.Fatalf("unexpected result: parent=%q ifName=%q", parent, ifName)
	}

	parent, ifName, err = validateVlanParentAndID("eth1", 4094, physical)
	if err != nil {
		t.Fatalf("expected valid vlan 4094, got err: %v", err)
	}
	if parent != "eth1" || ifName != "eth1.4094" {
		t.Fatalf("unexpected result: parent=%q ifName=%q", parent, ifName)
	}

	for _, id := range []uint32{0, 4095} {
		if _, _, err := validateVlanParentAndID("eth0", id, physical); err == nil {
			t.Fatalf("expected error for vlan_id=%d", id)
		}
	}

	for _, badParent := range []string{"", "lo", "docker0", "zt123456", "eth0.10"} {
		if _, _, err := validateVlanParentAndID(badParent, 100, physical); err == nil {
			t.Fatalf("expected error for parent=%q", badParent)
		}
	}
}

func TestBuildVlanSettings(t *testing.T) {
	// Static mode
	acFalse := false
	settings, ifName, err := buildVlanSettings("eth0", 100, model.CreateVlanReq{
		Parent:      "eth0",
		VlanID:      100,
		Mode:        "static",
		IPAddress:   "192.168.100.2",
		SubnetMask:  "255.255.255.0",
		Gateway:     "192.168.100.1",
		DNS:         "1.1.1.1, 8.8.8.8",
		Autoconnect: &acFalse,
	})
	if err != nil {
		t.Fatalf("unexpected error building static vlan: %v", err)
	}
	if ifName != "eth0.100" {
		t.Fatalf("expected ifName eth0.100, got %q", ifName)
	}
	if variantString(settings["connection"]["type"]) != "vlan" {
		t.Fatalf("expected connection.type=vlan")
	}
	if variantString(settings["connection"]["id"]) != "toast-vlan-eth0.100" {
		t.Fatalf("unexpected connection.id: %q", variantString(settings["connection"]["id"]))
	}
	if variantString(settings["connection"]["interface-name"]) != "eth0.100" {
		t.Fatalf("unexpected interface-name: %q", variantString(settings["connection"]["interface-name"]))
	}
	if ac, ok := settings["connection"]["autoconnect"].Value().(bool); !ok || ac {
		t.Fatalf("expected autoconnect=false")
	}
	if variantString(settings["vlan"]["parent"]) != "eth0" {
		t.Fatalf("expected vlan.parent=eth0")
	}
	if id, ok := variantUint32(settings["vlan"]["id"]); !ok || id != 100 {
		t.Fatalf("expected vlan.id=100, got %d", id)
	}
	if variantString(settings["ipv4"]["method"]) != "manual" {
		t.Fatalf("expected ipv4.method=manual")
	}

	// DHCP mode
	dhcpSettings, _, err := buildVlanSettings("eth0", 200, model.CreateVlanReq{
		Parent: "eth0",
		VlanID: 200,
		Mode:   "dhcp",
	})
	if err != nil {
		t.Fatalf("unexpected error building dhcp vlan: %v", err)
	}
	if variantString(dhcpSettings["ipv4"]["method"]) != "auto" {
		t.Fatalf("expected ipv4.method=auto")
	}

	// Disabled mode
	disabledSettings, _, err := buildVlanSettings("eth0", 300, model.CreateVlanReq{
		Parent: "eth0",
		VlanID: 300,
		Mode:   "disabled",
	})
	if err != nil {
		t.Fatalf("unexpected error building disabled vlan: %v", err)
	}
	if variantString(disabledSettings["ipv4"]["method"]) != "disabled" {
		t.Fatalf("expected ipv4.method=disabled")
	}
}

func TestApplyVlanIPv4Settings(t *testing.T) {
	settings := nmSettings{
		"ipv4": {
			"route-data": dbus.MakeVariant([]map[string]dbus.Variant{
				{"dest": dbus.MakeVariant("10.10.0.0"), "prefix": dbus.MakeVariant(uint32(24))},
			}),
		},
	}

	if err := applyVlanIPv4Settings(settings, "static", "10.0.10.2", "24", "10.0.10.1", "1.1.1.1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := settings["ipv4"]["route-data"]; !ok {
		t.Fatalf("expected route-data to be preserved on static")
	}

	if err := applyVlanIPv4Settings(settings, "dhcp", "", "", "", ""); err != nil {
		t.Fatalf("unexpected error switching to dhcp: %v", err)
	}
	if _, ok := settings["ipv4"]["route-data"]; !ok {
		t.Fatalf("expected route-data to be preserved on dhcp")
	}

	if err := applyVlanIPv4Settings(settings, "disabled", "", "", "", ""); err != nil {
		t.Fatalf("unexpected error switching to disabled: %v", err)
	}
	if _, ok := settings["ipv4"]["route-data"]; ok {
		t.Fatalf("expected route-data to be cleared on disabled")
	}

	if err := applyVlanIPv4Settings(settings, "static", "invalid-ip", "24", "", ""); err == nil {
		t.Fatalf("expected error for invalid IP")
	}
	if err := applyVlanIPv4Settings(settings, "static", "10.0.10.2", "99", "", ""); err == nil {
		t.Fatalf("expected error for invalid CIDR")
	}
	if err := applyVlanIPv4Settings(settings, "static", "10.0.10.2", "24", "bad-gw", ""); err == nil {
		t.Fatalf("expected error for invalid gateway")
	}
	if err := applyVlanIPv4Settings(settings, "static", "10.0.10.2", "24", "", "bad-dns"); err == nil {
		t.Fatalf("expected error for invalid DNS")
	}
}
