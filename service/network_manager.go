// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/godbus/dbus/v5"
	"github.com/google/uuid"
)

const (
	nmDest           = "org.freedesktop.NetworkManager"
	nmPath           = dbus.ObjectPath("/org/freedesktop/NetworkManager")
	nmSettingsPath   = dbus.ObjectPath("/org/freedesktop/NetworkManager/Settings")
	nmIface          = "org.freedesktop.NetworkManager"
	nmSettingsIface  = "org.freedesktop.NetworkManager.Settings"
	nmConnIface      = "org.freedesktop.NetworkManager.Settings.Connection"
	nmDeviceIface    = "org.freedesktop.NetworkManager.Device"
	nmActiveConnIface = "org.freedesktop.NetworkManager.Connection.Active"
	nmIP4ConfigIface = "org.freedesktop.NetworkManager.IP4Config"
)

type nmSettings map[string]map[string]dbus.Variant

type ipRouteJSON struct {
	Dst      string `json:"dst"`
	Gateway  string `json:"gateway"`
	Dev      string `json:"dev"`
	Protocol string `json:"protocol"`
	Scope    string `json:"scope"`
	Metric   uint32 `json:"metric"`
}

func nmConnect() (*dbus.Conn, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, fmt.Errorf("failed to connect to system D-Bus (is NetworkManager running?): %w", err)
	}
	return conn, nil
}

func nmGetDeviceByIface(conn *dbus.Conn, iface string) (dbus.ObjectPath, error) {
	var devPath dbus.ObjectPath
	obj := conn.Object(nmDest, nmPath)
	if err := obj.Call(nmIface+".GetDeviceByIpIface", 0, iface).Store(&devPath); err != nil {
		return "", fmt.Errorf("NetworkManager device not found for %s: %w", iface, err)
	}
	if devPath == "" || devPath == "/" {
		return "", fmt.Errorf("empty NetworkManager device path for %s", iface)
	}
	return devPath, nil
}

func nmGetProp(conn *dbus.Conn, path dbus.ObjectPath, iface, prop string) (dbus.Variant, error) {
	return conn.Object(nmDest, path).GetProperty(iface + "." + prop)
}

func nmGetConnectionSettings(conn *dbus.Conn, connPath dbus.ObjectPath) (nmSettings, error) {
	var settings nmSettings
	obj := conn.Object(nmDest, connPath)
	if err := obj.Call(nmConnIface+".GetSettings", 0).Store(&settings); err != nil {
		return nil, fmt.Errorf("failed to read connection settings: %w", err)
	}
	return settings, nil
}

func nmFindConnectionForIface(conn *dbus.Conn, devPath dbus.ObjectPath, iface string) (dbus.ObjectPath, nmSettings, error) {
	if devPath != "" && devPath != "/" {
		if activeVar, err := nmGetProp(conn, devPath, nmDeviceIface, "ActiveConnection"); err == nil {
			if activePath, ok := activeVar.Value().(dbus.ObjectPath); ok && activePath != "" && activePath != "/" {
				if connVar, err := nmGetProp(conn, activePath, nmActiveConnIface, "Connection"); err == nil {
					if connPath, ok := connVar.Value().(dbus.ObjectPath); ok && connPath != "" && connPath != "/" {
						if settings, err := nmGetConnectionSettings(conn, connPath); err == nil {
							return connPath, settings, nil
						}
					}
				}
			}
		}
	}

	var connPaths []dbus.ObjectPath
	if err := conn.Object(nmDest, nmSettingsPath).Call(nmSettingsIface+".ListConnections", 0).Store(&connPaths); err != nil {
		return "", nil, fmt.Errorf("failed to list NetworkManager connections: %w", err)
	}

	preferredID := "toast-" + iface
	var fallbackPath dbus.ObjectPath
	var fallbackSettings nmSettings

	for _, cp := range connPaths {
		settings, err := nmGetConnectionSettings(conn, cp)
		if err != nil {
			continue
		}
		conSec, ok := settings["connection"]
		if !ok {
			continue
		}
		ifName := variantString(conSec["interface-name"])
		if ifName != iface {
			continue
		}
		if variantString(conSec["id"]) == preferredID {
			return cp, settings, nil
		}
		if fallbackPath == "" {
			fallbackPath = cp
			fallbackSettings = settings
		}
	}

	if fallbackPath != "" {
		return fallbackPath, fallbackSettings, nil
	}
	return "", nil, nil
}

func nmFindOrCreateConnection(conn *dbus.Conn, devPath dbus.ObjectPath, iface string) (dbus.ObjectPath, nmSettings, error) {
	connPath, settings, err := nmFindConnectionForIface(conn, devPath, iface)
	if err != nil {
		return "", nil, err
	}
	if connPath != "" {
		return connPath, settings, nil
	}

	newSettings := nmSettings{
		"connection": {
			"id":             dbus.MakeVariant("toast-" + iface),
			"uuid":           dbus.MakeVariant(uuid.NewString()),
			"type":           dbus.MakeVariant("802-3-ethernet"),
			"interface-name": dbus.MakeVariant(iface),
			"autoconnect":    dbus.MakeVariant(true),
		},
		"802-3-ethernet": {},
		"ipv4": {
			"method": dbus.MakeVariant("auto"),
		},
		"ipv6": {
			"method": dbus.MakeVariant("auto"),
		},
	}

	var createdPath dbus.ObjectPath
	if err := conn.Object(nmDest, nmSettingsPath).Call(nmSettingsIface+".AddConnection", 0, newSettings).Store(&createdPath); err != nil {
		return "", nil, fmt.Errorf("failed to create NetworkManager profile for %s: %w", iface, err)
	}
	return createdPath, newSettings, nil
}

func sanitizeSettingsForUpdate(settings nmSettings) {
	if ipv4, ok := settings["ipv4"]; ok {
		delete(ipv4, "addresses")
		delete(ipv4, "routes")
		delete(ipv4, "dns")
	}
	if ipv6, ok := settings["ipv6"]; ok {
		delete(ipv6, "addresses")
		delete(ipv6, "routes")
	}
}

func nmUpdateAndApply(conn *dbus.Conn, devPath, connPath dbus.ObjectPath, settings nmSettings) error {
	sanitizeSettingsForUpdate(settings)
	if err := conn.Object(nmDest, connPath).Call(nmConnIface+".Update", 0, settings).Err; err != nil {
		return fmt.Errorf("failed to update NetworkManager connection: %w", err)
	}

	emptySettings := map[string]map[string]dbus.Variant{}
	if err := conn.Object(nmDest, devPath).Call(nmDeviceIface+".Reapply", 0, emptySettings, uint64(0), uint32(0)).Err; err != nil {
		var activePath dbus.ObjectPath
		if actErr := conn.Object(nmDest, nmPath).Call(nmIface+".ActivateConnection", 0, connPath, devPath, dbus.ObjectPath("/")).Store(&activePath); actErr != nil {
			return fmt.Errorf("connection saved but failed to apply on interface (reapply: %v, activate: %v)", err, actErr)
		}
	}
	return nil
}

func nmGetNetInterfacesConfig(physicalNets []string) ([]model.NetInterfaceConfig, error) {
	conn, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	configs := make([]model.NetInterfaceConfig, 0, len(physicalNets))
	for _, iface := range physicalNets {
		iface = strings.TrimSpace(iface)
		if iface == "" {
			continue
		}

		cfg := model.NetInterfaceConfig{
			Interface: iface,
			Mode:      "dhcp",
		}

		devPath, err := nmGetDeviceByIface(conn, iface)
		if err != nil {
			configs = append(configs, cfg)
			continue
		}

		if hwVar, err := nmGetProp(conn, devPath, nmDeviceIface, "HwAddress"); err == nil {
			cfg.MAC = variantString(hwVar)
		}

		_, settings, _ := nmFindConnectionForIface(conn, devPath, iface)
		if settings != nil {
			if ipv4Sec, ok := settings["ipv4"]; ok {
				if variantString(ipv4Sec["method"]) == "manual" {
					cfg.Mode = "static"
				}
			}
		}

		var dnsList []string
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

		// Fallback a los settings guardados si la interfaz está caída sin Ip4Config activo
		if cfg.IPAddress == "" && settings != nil {
			if ipv4Sec, ok := settings["ipv4"]; ok {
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
		configs = append(configs, cfg)
	}

	return configs, nil
}

func nmUpdateNetInterfaceConfig(req model.UpdateNetInterfaceConfigReq, physicalNets []string) (model.NetInterfaceConfig, error) {
	req.Interface = strings.TrimSpace(req.Interface)
	req.Mode = strings.ToLower(strings.TrimSpace(req.Mode))

	if !isPhysicalIface(req.Interface, physicalNets) {
		return model.NetInterfaceConfig{}, fmt.Errorf("interface %s is not a recognized physical network interface", req.Interface)
	}
	if req.Mode != "dhcp" && req.Mode != "static" {
		return model.NetInterfaceConfig{}, fmt.Errorf("invalid mode %s: must be 'dhcp' or 'static'", req.Mode)
	}

	conn, err := nmConnect()
	if err != nil {
		return model.NetInterfaceConfig{}, err
	}
	defer conn.Close()

	devPath, err := nmGetDeviceByIface(conn, req.Interface)
	if err != nil {
		return model.NetInterfaceConfig{}, err
	}

	connPath, settings, err := nmFindOrCreateConnection(conn, devPath, req.Interface)
	if err != nil {
		return model.NetInterfaceConfig{}, err
	}

	ipv4Sec, ok := settings["ipv4"]
	if !ok {
		ipv4Sec = map[string]dbus.Variant{}
	}

	// Limpiar campos legacy para no entrar en conflicto con address-data / dns-data
	delete(ipv4Sec, "addresses")
	delete(ipv4Sec, "dns")
	// Nota: route-data se conserva intacto en ipv4Sec al cambiar entre DHCP y Static

	if req.Mode == "dhcp" {
		ipv4Sec["method"] = dbus.MakeVariant("auto")
		delete(ipv4Sec, "address-data")
		delete(ipv4Sec, "gateway")
		delete(ipv4Sec, "dns-data")
	} else {
		req.IPAddress = strings.TrimSpace(req.IPAddress)
		ip := net.ParseIP(req.IPAddress)
		if ip == nil || ip.To4() == nil {
			return model.NetInterfaceConfig{}, fmt.Errorf("invalid IPv4 address: %s", req.IPAddress)
		}

		cidr, err := parseSubnetCIDR(req.SubnetMask)
		if err != nil {
			return model.NetInterfaceConfig{}, err
		}

		req.Gateway = strings.TrimSpace(req.Gateway)
		if req.Gateway != "" {
			gwIP := net.ParseIP(req.Gateway)
			if gwIP == nil || gwIP.To4() == nil {
				return model.NetInterfaceConfig{}, fmt.Errorf("invalid gateway IP address: %s", req.Gateway)
			}
		}

		dnsList, err := parseDNSList(req.DNS)
		if err != nil {
			return model.NetInterfaceConfig{}, err
		}

		ipv4Sec["method"] = dbus.MakeVariant("manual")
		ipv4Sec["address-data"] = dbus.MakeVariant([]map[string]dbus.Variant{
			{
				"address": dbus.MakeVariant(ip.To4().String()),
				"prefix":  dbus.MakeVariant(uint32(cidr)),
			},
		})
		if req.Gateway != "" {
			ipv4Sec["gateway"] = dbus.MakeVariant(req.Gateway)
		} else {
			delete(ipv4Sec, "gateway")
		}
		if len(dnsList) > 0 {
			ipv4Sec["dns-data"] = dbus.MakeVariant(dnsList)
		} else {
			delete(ipv4Sec, "dns-data")
		}
	}

	settings["ipv4"] = ipv4Sec
	if err := nmUpdateAndApply(conn, devPath, connPath, settings); err != nil {
		return model.NetInterfaceConfig{}, err
	}

	configs, err := nmGetNetInterfacesConfig(physicalNets)
	if err != nil {
		return model.NetInterfaceConfig{}, err
	}
	for _, cfg := range configs {
		if cfg.Interface == req.Interface {
			return cfg, nil
		}
	}
	return model.NetInterfaceConfig{Interface: req.Interface, Mode: req.Mode}, nil
}

func nmAllowedRouteIfaces(physicalNets []string) []string {
	allowed := make([]string, 0, len(physicalNets))
	seen := make(map[string]bool, len(physicalNets))
	for _, p := range physicalNets {
		p = strings.TrimSpace(p)
		if p != "" && !seen[p] {
			seen[p] = true
			allowed = append(allowed, p)
		}
	}
	conn, err := nmConnect()
	if err != nil {
		return allowed
	}
	defer conn.Close()
	for _, vlanName := range nmManagedVlanNames(conn) {
		if vlanName != "" && !seen[vlanName] {
			seen[vlanName] = true
			allowed = append(allowed, vlanName)
		}
	}
	return allowed
}

func nmGetSystemRoutes(physicalNets []string) ([]model.SystemRoute, error) {
	allowedIfaces := nmAllowedRouteIfaces(physicalNets)
	out, err := exec.Command("ip", "-4", "-j", "route", "show").Output()
	if err != nil {
		return nil, fmt.Errorf("failed to read kernel routing table: %w", err)
	}

	var kernelRoutes []ipRouteJSON
	if err := json.Unmarshal(out, &kernelRoutes); err != nil {
		return nil, fmt.Errorf("failed to parse kernel routes: %w", err)
	}

	managedMap := map[string]bool{}
	var nmOnlyRoutes []model.SystemRoute

	if conn, err := nmConnect(); err == nil {
		defer conn.Close()
		for _, iface := range allowedIfaces {
			iface = strings.TrimSpace(iface)
			if iface == "" {
				continue
			}
			devPath, err := nmGetDeviceByIface(conn, iface)
			if err != nil {
				continue
			}
			_, settings, err := nmFindConnectionForIface(conn, devPath, iface)
			if err != nil || settings == nil {
				continue
			}
			for _, rd := range extractRouteData(settings) {
				destCIDR := fmt.Sprintf("%s/%d", rd.dest, rd.prefix)
				key := routeKey(iface, destCIDR, rd.nextHop, rd.metric)
				managedMap[key] = true
				nmOnlyRoutes = append(nmOnlyRoutes, model.SystemRoute{
					Destination: destCIDR,
					Gateway:     rd.nextHop,
					Interface:   iface,
					Metric:      rd.metric,
					Protocol:    "static",
					Scope:       "global",
					Managed:     true,
					Editable:    true,
				})
			}
		}
	}

	seen := map[string]bool{}
	routes := make([]model.SystemRoute, 0, len(kernelRoutes)+len(nmOnlyRoutes))
	for _, kr := range kernelRoutes {
		dest := normalizeKernelDst(kr.Dst)
		key := routeKey(kr.Dev, dest, kr.Gateway, kr.Metric)
		isManaged := managedMap[key]
		isDefault := dest == "default" || dest == "0.0.0.0/0"
		seen[key] = true
		routes = append(routes, model.SystemRoute{
			Destination: dest,
			Gateway:     kr.Gateway,
			Interface:   kr.Dev,
			Metric:      kr.Metric,
			Protocol:    kr.Protocol,
			Scope:       kr.Scope,
			Managed:     isManaged,
			Editable:    isManaged && !isDefault && kr.Protocol != "kernel",
		})
	}

	for _, nr := range nmOnlyRoutes {
		key := routeKey(nr.Interface, nr.Destination, nr.Gateway, nr.Metric)
		if !seen[key] {
			routes = append(routes, nr)
		}
	}

	return routes, nil
}

func nmAddSystemRoute(req model.RouteReq, physicalNets []string) ([]model.SystemRoute, error) {
	allowedIfaces := nmAllowedRouteIfaces(physicalNets)
	norm, err := validateRouteReq(req, allowedIfaces)
	if err != nil {
		return nil, err
	}

	conn, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	devPath, err := nmGetDeviceByIface(conn, norm.Interface)
	if err != nil {
		return nil, err
	}
	connPath, settings, err := nmFindOrCreateConnection(conn, devPath, norm.Interface)
	if err != nil {
		return nil, err
	}

	existing := extractRouteData(settings)
	newEntry := routeEntryFromReq(norm)
	for _, r := range existing {
		if r.equals(newEntry) {
			return nil, fmt.Errorf("route %s on %s already exists", norm.Destination, norm.Interface)
		}
	}

	existing = append(existing, newEntry)
	setRouteData(settings, existing)
	if err := nmUpdateAndApply(conn, devPath, connPath, settings); err != nil {
		return nil, err
	}

	return nmGetSystemRoutes(physicalNets)
}

func nmUpdateSystemRoute(req model.UpdateRouteReq, physicalNets []string) ([]model.SystemRoute, error) {
	allowedIfaces := nmAllowedRouteIfaces(physicalNets)
	oldNorm, err := validateRouteReq(req.Old, allowedIfaces)
	if err != nil {
		return nil, fmt.Errorf("invalid original route: %w", err)
	}
	newNorm, err := validateRouteReq(req.New, allowedIfaces)
	if err != nil {
		return nil, fmt.Errorf("invalid updated route: %w", err)
	}

	conn, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	oldDevPath, err := nmGetDeviceByIface(conn, oldNorm.Interface)
	if err != nil {
		return nil, err
	}
	oldConnPath, oldSettings, err := nmFindOrCreateConnection(conn, oldDevPath, oldNorm.Interface)
	if err != nil {
		return nil, err
	}

	oldEntry := routeEntryFromReq(oldNorm)
	newEntry := routeEntryFromReq(newNorm)
	oldRoutes := extractRouteData(oldSettings)

	idx := -1
	for i, r := range oldRoutes {
		if r.equals(oldEntry) {
			idx = i
			break
		}
	}
	if idx == -1 {
		return nil, fmt.Errorf("original route %s on %s not found in NetworkManager", oldNorm.Destination, oldNorm.Interface)
	}

	if oldNorm.Interface == newNorm.Interface {
		for i, r := range oldRoutes {
			if i != idx && r.equals(newEntry) {
				return nil, fmt.Errorf("target route %s on %s already exists", newNorm.Destination, newNorm.Interface)
			}
		}
		oldRoutes[idx] = newEntry
		setRouteData(oldSettings, oldRoutes)
		if err := nmUpdateAndApply(conn, oldDevPath, oldConnPath, oldSettings); err != nil {
			return nil, err
		}
	} else {
		newDevPath, err := nmGetDeviceByIface(conn, newNorm.Interface)
		if err != nil {
			return nil, err
		}
		newConnPath, newSettings, err := nmFindOrCreateConnection(conn, newDevPath, newNorm.Interface)
		if err != nil {
			return nil, err
		}
		newRoutes := extractRouteData(newSettings)
		for _, r := range newRoutes {
			if r.equals(newEntry) {
				return nil, fmt.Errorf("target route %s on %s already exists", newNorm.Destination, newNorm.Interface)
			}
		}

		updatedOld := append(oldRoutes[:idx], oldRoutes[idx+1:]...)
		setRouteData(oldSettings, updatedOld)
		if err := nmUpdateAndApply(conn, oldDevPath, oldConnPath, oldSettings); err != nil {
			return nil, err
		}

		newRoutes = append(newRoutes, newEntry)
		setRouteData(newSettings, newRoutes)
		if err := nmUpdateAndApply(conn, newDevPath, newConnPath, newSettings); err != nil {
			return nil, err
		}
	}

	return nmGetSystemRoutes(physicalNets)
}

func nmDeleteSystemRoute(req model.RouteReq, physicalNets []string) ([]model.SystemRoute, error) {
	allowedIfaces := nmAllowedRouteIfaces(physicalNets)
	norm, err := validateRouteReq(req, allowedIfaces)
	if err != nil {
		return nil, err
	}

	conn, err := nmConnect()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	devPath, err := nmGetDeviceByIface(conn, norm.Interface)
	if err != nil {
		return nil, err
	}
	connPath, settings, err := nmFindOrCreateConnection(conn, devPath, norm.Interface)
	if err != nil {
		return nil, err
	}

	target := routeEntryFromReq(norm)
	routes := extractRouteData(settings)
	filtered := make([]nmRouteEntry, 0, len(routes))
	removed := false
	for _, r := range routes {
		if !removed && r.equals(target) {
			removed = true
			continue
		}
		filtered = append(filtered, r)
	}

	if !removed {
		return nil, fmt.Errorf("route %s on %s not found in NetworkManager", norm.Destination, norm.Interface)
	}

	setRouteData(settings, filtered)
	if err := nmUpdateAndApply(conn, devPath, connPath, settings); err != nil {
		return nil, err
	}

	return nmGetSystemRoutes(physicalNets)
}

type nmRouteEntry struct {
	dest    string
	prefix  uint32
	nextHop string
	metric  uint32
}

func (r nmRouteEntry) equals(other nmRouteEntry) bool {
	return r.dest == other.dest && r.prefix == other.prefix && r.nextHop == other.nextHop && r.metric == other.metric
}

func extractRouteData(settings nmSettings) []nmRouteEntry {
	ipv4Sec, ok := settings["ipv4"]
	if !ok {
		return nil
	}
	rawVar, ok := ipv4Sec["route-data"]
	if !ok {
		return nil
	}
	rawList, ok := rawVar.Value().([]map[string]dbus.Variant)
	if !ok {
		return nil
	}
	entries := make([]nmRouteEntry, 0, len(rawList))
	for _, item := range rawList {
		dest := variantString(item["dest"])
		prefix, ok := variantUint32(item["prefix"])
		if dest == "" || !ok {
			continue
		}
		metric, _ := variantUint32(item["metric"])
		entries = append(entries, nmRouteEntry{
			dest:    dest,
			prefix:  prefix,
			nextHop: variantString(item["next-hop"]),
			metric:  metric,
		})
	}
	return entries
}

func setRouteData(settings nmSettings, entries []nmRouteEntry) {
	ipv4Sec, ok := settings["ipv4"]
	if !ok {
		ipv4Sec = map[string]dbus.Variant{}
		settings["ipv4"] = ipv4Sec
	}
	delete(ipv4Sec, "routes")

	if len(entries) == 0 {
		delete(ipv4Sec, "route-data")
		return
	}

	list := make([]map[string]dbus.Variant, 0, len(entries))
	for _, e := range entries {
		m := map[string]dbus.Variant{
			"dest":   dbus.MakeVariant(e.dest),
			"prefix": dbus.MakeVariant(e.prefix),
		}
		if e.nextHop != "" {
			m["next-hop"] = dbus.MakeVariant(e.nextHop)
		}
		if e.metric > 0 {
			m["metric"] = dbus.MakeVariant(e.metric)
		}
		list = append(list, m)
	}
	ipv4Sec["route-data"] = dbus.MakeVariant(list)
}

func routeEntryFromReq(req model.RouteReq) nmRouteEntry {
	ip, ipNet, _ := net.ParseCIDR(req.Destination)
	ones, _ := ipNet.Mask.Size()
	dest := ip.To4().String()
	if ipNet != nil && ipNet.IP.To4() != nil {
		dest = ipNet.IP.To4().String()
	}
	return nmRouteEntry{
		dest:    dest,
		prefix:  uint32(ones),
		nextHop: req.Gateway,
		metric:  req.Metric,
	}
}

func validateRouteReq(req model.RouteReq, physicalNets []string) (model.RouteReq, error) {
	req.Interface = strings.TrimSpace(req.Interface)
	req.Destination = strings.TrimSpace(req.Destination)
	req.Gateway = strings.TrimSpace(req.Gateway)

	if !isPhysicalIface(req.Interface, physicalNets) {
		return model.RouteReq{}, fmt.Errorf("interface %s is not a recognized physical network interface", req.Interface)
	}
	if req.Destination == "" || strings.EqualFold(req.Destination, "default") || req.Destination == "0.0.0.0/0" {
		return model.RouteReq{}, errors.New("destination cannot be empty or default (0.0.0.0/0)")
	}

	if !strings.Contains(req.Destination, "/") {
		req.Destination += "/32"
	}

	ip, ipNet, err := net.ParseCIDR(req.Destination)
	if err != nil || ip.To4() == nil || ipNet.IP.To4() == nil {
		return model.RouteReq{}, fmt.Errorf("invalid IPv4 CIDR destination: %s", req.Destination)
	}
	ones, _ := ipNet.Mask.Size()
	if ones == 0 {
		return model.RouteReq{}, errors.New("default route 0.0.0.0/0 cannot be managed here")
	}
	req.Destination = ipNet.String()

	if req.Gateway != "" {
		gwIP := net.ParseIP(req.Gateway)
		if gwIP == nil || gwIP.To4() == nil {
			return model.RouteReq{}, fmt.Errorf("invalid IPv4 gateway: %s", req.Gateway)
		}
		req.Gateway = gwIP.To4().String()
	}

	return req, nil
}

func isPhysicalIface(iface string, physicalNets []string) bool {
	if iface == "" {
		return false
	}
	for _, p := range physicalNets {
		if strings.TrimSpace(p) == iface {
			return true
		}
	}
	return false
}

func parseSubnetCIDR(raw string) (int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 24, nil
	}
	trimmed := strings.TrimPrefix(raw, "/")
	if prefix, err := strconv.Atoi(trimmed); err == nil && prefix >= 1 && prefix <= 32 {
		return prefix, nil
	}
	maskIP := net.ParseIP(raw)
	if maskIP != nil && maskIP.To4() != nil {
		ones, bits := net.IPMask(maskIP.To4()).Size()
		if bits == 32 && ones > 0 {
			return ones, nil
		}
	}
	return 0, fmt.Errorf("invalid subnet mask or CIDR: %s", raw)
}

func parseDNSList(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';'
	})
	var res []string
	for _, d := range parts {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		ip := net.ParseIP(d)
		if ip == nil || ip.To4() == nil {
			return nil, fmt.Errorf("invalid DNS IPv4 address: %s", d)
		}
		res = append(res, ip.To4().String())
	}
	return res, nil
}

func normalizeKernelDst(dst string) string {
	if dst == "default" || strings.Contains(dst, "/") {
		return dst
	}
	if ip := net.ParseIP(dst); ip != nil && ip.To4() != nil {
		return ip.To4().String() + "/32"
	}
	return dst
}

func routeKey(iface, dest, gw string, metric uint32) string {
	return fmt.Sprintf("%s|%s|%s|%d", iface, dest, gw, metric)
}

func variantString(v dbus.Variant) string {
	if s, ok := v.Value().(string); ok {
		return s
	}
	return ""
}

func variantUint32(v dbus.Variant) (uint32, bool) {
	switch n := v.Value().(type) {
	case uint32:
		return n, true
	case int32:
		if n >= 0 {
			return uint32(n), true
		}
	case uint64:
		return uint32(n), true
	case int64:
		if n >= 0 {
			return uint32(n), true
		}
	}
	return 0, false
}
