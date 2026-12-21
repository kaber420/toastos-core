// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/godbus/dbus/v5"
	"github.com/google/uuid"
)

const nmVlanFlagReorderHeaders uint32 = 1

type nmVlanEntry struct {
	connPath dbus.ObjectPath
	settings nmSettings
	connID   string
	ifName   string
	parent   string
	vlanID   uint32
}

func validateVlanParentAndID(parent string, vlanID uint32, physicalNets []string) (string, string, error) {
	parent = strings.TrimSpace(parent)
	if parent == "" || strings.Contains(parent, ".") || !isPhysicalIface(parent, physicalNets) {
		return "", "", fmt.Errorf("parent %q is not a recognized physical network interface", parent)
	}
	if vlanID < 1 || vlanID > 4094 {
		return "", "", fmt.Errorf("invalid vlan_id %d: must be between 1 and 4094", vlanID)
	}
	return parent, fmt.Sprintf("%s.%d", parent, vlanID), nil
}

func normalizeVlanMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return "dhcp", nil
	}
	switch mode {
	case "dhcp", "static", "disabled":
		return mode, nil
	default:
		return "", fmt.Errorf("invalid mode %q: must be 'dhcp', 'static', or 'disabled'", raw)
	}
}

func applyVlanIPv4Settings(settings nmSettings, mode, ipAddr, subnetMask, gateway, dns string) error {
	ipv4Sec, ok := settings["ipv4"]
	if !ok {
		ipv4Sec = map[string]dbus.Variant{}
	}

	delete(ipv4Sec, "addresses")
	delete(ipv4Sec, "dns")

	switch mode {
	case "dhcp":
		ipv4Sec["method"] = dbus.MakeVariant("auto")
		delete(ipv4Sec, "address-data")
		delete(ipv4Sec, "gateway")
		delete(ipv4Sec, "dns-data")
	case "disabled":
		ipv4Sec["method"] = dbus.MakeVariant("disabled")
		delete(ipv4Sec, "address-data")
		delete(ipv4Sec, "gateway")
		delete(ipv4Sec, "dns-data")
		delete(ipv4Sec, "route-data")
	case "static":
		ipAddr = strings.TrimSpace(ipAddr)
		ip := net.ParseIP(ipAddr)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("invalid IPv4 address: %s", ipAddr)
		}
		cidr, err := parseSubnetCIDR(subnetMask)
		if err != nil {
			return err
		}
		gateway = strings.TrimSpace(gateway)
		if gateway != "" {
			gwIP := net.ParseIP(gateway)
			if gwIP == nil || gwIP.To4() == nil {
				return fmt.Errorf("invalid gateway IP address: %s", gateway)
			}
			gateway = gwIP.To4().String()
		}
		dnsList, err := parseDNSList(dns)
		if err != nil {
			return err
		}

		ipv4Sec["method"] = dbus.MakeVariant("manual")
		ipv4Sec["address-data"] = dbus.MakeVariant([]map[string]dbus.Variant{
			{
				"address": dbus.MakeVariant(ip.To4().String()),
				"prefix":  dbus.MakeVariant(uint32(cidr)),
			},
		})
		if gateway != "" {
			ipv4Sec["gateway"] = dbus.MakeVariant(gateway)
		} else {
			delete(ipv4Sec, "gateway")
		}
		if len(dnsList) > 0 {
			ipv4Sec["dns-data"] = dbus.MakeVariant(dnsList)
		} else {
			delete(ipv4Sec, "dns-data")
		}
	default:
		return fmt.Errorf("invalid mode %q: must be 'dhcp', 'static', or 'disabled'", mode)
	}

	settings["ipv4"] = ipv4Sec
	return nil
}

func buildVlanSettings(parent string, vlanID uint32, req model.CreateVlanReq) (nmSettings, string, error) {
	mode, err := normalizeVlanMode(req.Mode)
	if err != nil {
		return nil, "", err
	}
	ifName := fmt.Sprintf("%s.%d", parent, vlanID)
	connID := "toast-vlan-" + ifName

	autoconnect := true
	if req.Autoconnect != nil {
		autoconnect = *req.Autoconnect
	}

	settings := nmSettings{
		"connection": {
			"id":             dbus.MakeVariant(connID),
			"uuid":           dbus.MakeVariant(uuid.NewString()),
			"type":           dbus.MakeVariant("vlan"),
			"interface-name": dbus.MakeVariant(ifName),
			"autoconnect":    dbus.MakeVariant(autoconnect),
		},
		"vlan": {
			"parent": dbus.MakeVariant(parent),
			"id":     dbus.MakeVariant(vlanID),
			"flags":  dbus.MakeVariant(nmVlanFlagReorderHeaders),
		},
		"ipv4": {},
		"ipv6": {
			"method": dbus.MakeVariant("ignore"),
		},
	}

	if err := applyVlanIPv4Settings(settings, mode, req.IPAddress, req.SubnetMask, req.Gateway, req.DNS); err != nil {
		return nil, "", err
	}

	return settings, ifName, nil
}

func readIfaceOperState(ifName string) string {
	raw, err := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/operstate", ifName))
	if err != nil {
		return "down"
	}
	state := strings.ToLower(strings.TrimSpace(string(raw)))
	if state == "" {
		return "unknown"
	}
	return state
}

func nmListVlanConnections(conn *dbus.Conn) ([]nmVlanEntry, error) {
	var connPaths []dbus.ObjectPath
	if err := conn.Object(nmDest, nmSettingsPath).Call(nmSettingsIface+".ListConnections", 0).Store(&connPaths); err != nil {
		return nil, fmt.Errorf("failed to list NetworkManager connections: %w", err)
	}

	entries := make([]nmVlanEntry, 0)
	for _, cp := range connPaths {
		settings, err := nmGetConnectionSettings(conn, cp)
		if err != nil {
			continue
		}
		conSec, ok := settings["connection"]
		if !ok || variantString(conSec["type"]) != "vlan" {
			continue
		}
		vlanSec, ok := settings["vlan"]
		if !ok {
			continue
		}
		parent := strings.TrimSpace(variantString(vlanSec["parent"]))
		vlanID, ok := variantUint32(vlanSec["id"])
		if parent == "" || !ok || vlanID < 1 || vlanID > 4094 {
			continue
		}
		ifName := strings.TrimSpace(variantString(conSec["interface-name"]))
		if ifName == "" {
			ifName = fmt.Sprintf("%s.%d", parent, vlanID)
		}
		entries = append(entries, nmVlanEntry{
			connPath: cp,
			settings: settings,
			connID:   variantString(conSec["id"]),
			ifName:   ifName,
			parent:   parent,
			vlanID:   vlanID,
		})
	}
	return entries, nil
}

func nmManagedVlanNames(conn *dbus.Conn) []string {
	entries, err := nmListVlanConnections(conn)
	if err != nil {
		return nil
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.ifName)
	}
	return names
}

func nmGetVlans() ([]model.VlanConfig, error) {
	conn, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	entries, err := nmListVlanConnections(conn)
	if err != nil {
		return nil, err
	}

	vlans := make([]model.VlanConfig, 0, len(entries))
	for _, entry := range entries {
		mode := "dhcp"
		if ipv4Sec, ok := entry.settings["ipv4"]; ok {
			switch variantString(ipv4Sec["method"]) {
			case "manual":
				mode = "static"
			case "disabled":
				mode = "disabled"
			}
		}

		autoconnect := true
		if conSec, ok := entry.settings["connection"]; ok {
			if acVar, exists := conSec["autoconnect"]; exists {
				if ac, ok := acVar.Value().(bool); ok {
					autoconnect = ac
				}
			}
		}

		cfg := model.VlanConfig{
			Name:         entry.ifName,
			ConnectionID: entry.connID,
			Parent:       entry.parent,
			VlanID:       entry.vlanID,
			Mode:         mode,
			Autoconnect:  autoconnect,
			State:        readIfaceOperState(entry.ifName),
			Managed:      true,
		}

		var dnsList []string
		if devPath, err := nmGetDeviceByIface(conn, entry.ifName); err == nil {
			if ip4Var, err := nmGetProp(conn, devPath, nmDeviceIface, "Ip4Config"); err == nil {
				if ip4Path, ok := ip4Var.Value().(dbus.ObjectPath); ok && ip4Path != "" && ip4Path != "/" {
					if addrVar, err := nmGetProp(conn, ip4Path, nmIP4ConfigIface, "AddressData"); err == nil {
						if addrs, ok := addrVar.Value().([]map[string]dbus.Variant); ok && len(addrs) > 0 {
							cfg.IPAddress = variantString(addrs[0]["address"])
							if prefix, ok := variantUint32(addrs[0]["prefix"]); ok && prefix > 0 && prefix <= 32 {
								cfg.CIDR = int(prefix)
								cfg.SubnetMask = net.IP(net.CIDRMask(int(prefix), 32)).String()
							}
						}
					}
					if gwVar, err := nmGetProp(conn, ip4Path, nmIP4ConfigIface, "Gateway"); err == nil {
						cfg.Gateway = variantString(gwVar)
					}
					if nsVar, err := nmGetProp(conn, ip4Path, nmIP4ConfigIface, "NameserverData"); err == nil {
						if nsList, ok := nsVar.Value().([]map[string]dbus.Variant); ok {
							for _, ns := range nsList {
								if addr := variantString(ns["address"]); addr != "" {
									dnsList = append(dnsList, addr)
								}
							}
						}
					}
				}
			}
		}

		if cfg.IPAddress == "" && mode != "disabled" {
			if ipv4Sec, ok := entry.settings["ipv4"]; ok {
				if addrs, ok := ipv4Sec["address-data"].Value().([]map[string]dbus.Variant); ok && len(addrs) > 0 {
					cfg.IPAddress = variantString(addrs[0]["address"])
					if prefix, ok := variantUint32(addrs[0]["prefix"]); ok && prefix > 0 && prefix <= 32 {
						cfg.CIDR = int(prefix)
						cfg.SubnetMask = net.IP(net.CIDRMask(int(prefix), 32)).String()
					}
				}
				if cfg.Gateway == "" {
					cfg.Gateway = variantString(ipv4Sec["gateway"])
				}
				if len(dnsList) == 0 {
					if dnsArr, ok := ipv4Sec["dns-data"].Value().([]string); ok {
						dnsList = append(dnsList, dnsArr...)
					}
				}
			}
		}

		cfg.DNS = strings.Join(dnsList, ",")
		vlans = append(vlans, cfg)
	}

	sort.Slice(vlans, func(i, j int) bool {
		if vlans[i].Parent != vlans[j].Parent {
			return vlans[i].Parent < vlans[j].Parent
		}
		return vlans[i].VlanID < vlans[j].VlanID
	})

	return vlans, nil
}

func nmCreateVlan(req model.CreateVlanReq, physicalNets []string) ([]model.VlanConfig, error) {
	parent, ifName, err := validateVlanParentAndID(req.Parent, req.VlanID, physicalNets)
	if err != nil {
		return nil, err
	}

	conn, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	existing, err := nmListVlanConnections(conn)
	if err != nil {
		return nil, err
	}
	for _, e := range existing {
		if e.ifName == ifName || (e.parent == parent && e.vlanID == req.VlanID) {
			return nil, fmt.Errorf("VLAN %s already exists", ifName)
		}
	}

	settings, _, err := buildVlanSettings(parent, req.VlanID, req)
	if err != nil {
		return nil, err
	}

	var connPath dbus.ObjectPath
	if err := conn.Object(nmDest, nmSettingsPath).Call(nmSettingsIface+".AddConnection", 0, settings).Store(&connPath); err != nil {
		return nil, fmt.Errorf("failed to create VLAN profile %s: %w", ifName, err)
	}

	var activePath dbus.ObjectPath
	if err := conn.Object(nmDest, nmPath).Call(nmIface+".ActivateConnection", 0, connPath, dbus.ObjectPath("/"), dbus.ObjectPath("/")).Store(&activePath); err != nil {
		_ = conn.Object(nmDest, connPath).Call(nmConnIface+".Delete", 0).Err
		return nil, fmt.Errorf("failed to activate VLAN %s: %w", ifName, err)
	}

	return nmGetVlans()
}

func nmUpdateVlan(name string, req model.UpdateVlanReq) ([]model.VlanConfig, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("VLAN interface name is required")
	}
	mode, err := normalizeVlanMode(req.Mode)
	if err != nil {
		return nil, err
	}

	conn, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	entries, err := nmListVlanConnections(conn)
	if err != nil {
		return nil, err
	}
	var target *nmVlanEntry
	for i := range entries {
		if entries[i].ifName == name {
			target = &entries[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("VLAN %s not found", name)
	}

	if req.Autoconnect != nil {
		if conSec, ok := target.settings["connection"]; ok {
			conSec["autoconnect"] = dbus.MakeVariant(*req.Autoconnect)
		}
	}

	if err := applyVlanIPv4Settings(target.settings, mode, req.IPAddress, req.SubnetMask, req.Gateway, req.DNS); err != nil {
		return nil, err
	}

	if devPath, err := nmGetDeviceByIface(conn, name); err == nil {
		if err := nmUpdateAndApply(conn, devPath, target.connPath, target.settings); err != nil {
			return nil, err
		}
	} else {
		sanitizeSettingsForUpdate(target.settings)
		if err := conn.Object(nmDest, target.connPath).Call(nmConnIface+".Update", 0, target.settings).Err; err != nil {
			return nil, fmt.Errorf("failed to update VLAN %s: %w", name, err)
		}
		if req.Autoconnect == nil || *req.Autoconnect {
			var activePath dbus.ObjectPath
			_ = conn.Object(nmDest, nmPath).Call(nmIface+".ActivateConnection", 0, target.connPath, dbus.ObjectPath("/"), dbus.ObjectPath("/")).Store(&activePath)
		}
	}

	return nmGetVlans()
}

func nmDeleteVlan(name string) ([]model.VlanConfig, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("VLAN interface name is required")
	}

	conn, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	entries, err := nmListVlanConnections(conn)
	if err != nil {
		return nil, err
	}
	var target *nmVlanEntry
	for i := range entries {
		if entries[i].ifName == name {
			target = &entries[i]
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("VLAN %s not found", name)
	}

	if devPath, err := nmGetDeviceByIface(conn, name); err == nil {
		if activeVar, err := nmGetProp(conn, devPath, nmDeviceIface, "ActiveConnection"); err == nil {
			if activePath, ok := activeVar.Value().(dbus.ObjectPath); ok && activePath != "" && activePath != "/" {
				_ = conn.Object(nmDest, nmPath).Call(nmIface+".DeactivateConnection", 0, activePath).Err
			}
		}
	}

	if err := conn.Object(nmDest, target.connPath).Call(nmConnIface+".Delete", 0).Err; err != nil {
		return nil, fmt.Errorf("failed to delete VLAN %s: %w", name, err)
	}

	return nmGetVlans()
}
