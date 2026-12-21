// SPDX-License-Identifier: GPL-3.0-or-later

package service

import (
	"bufio"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/IceWhaleTech/CasaOS/model"
)

var (
	ssUserProcRe      = regexp.MustCompile(`users:\(\("([^"]+)",pid=(\d+)`)
	dockerPortEntryRe = regexp.MustCompile(`:(\d+)->\d+/(tcp|udp)`)
)

// ClassifyPortExposure classifies a listening socket address into localhost, internal, or all.
func ClassifyPortExposure(addr string) string {
	raw := strings.TrimSpace(addr)
	raw = strings.TrimPrefix(raw, "[")
	raw = strings.TrimSuffix(raw, "]")

	hasZone := strings.Contains(raw, "%")
	host := raw
	if idx := strings.IndexByte(raw, '%'); idx >= 0 {
		host = raw[:idx]
	}

	switch {
	case host == "127.0.0.1" || strings.HasPrefix(host, "127.") || host == "::1" || strings.EqualFold(host, "localhost"):
		return "localhost"
	case (host == "0.0.0.0" || host == "*" || host == "::") && !hasZone:
		return "all"
	default:
		return "internal"
	}
}

// ParseDockerPortsMap parses `docker ps --format "{{.Names}}\t{{.Ports}}"` into proto:port -> container name.
func ParseDockerPortsMap(out string) map[string]string {
	res := make(map[string]string)
	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) < 2 {
			continue
		}
		name := strings.TrimSpace(parts[0])
		ports := parts[1]
		matches := dockerPortEntryRe.FindAllStringSubmatch(ports, -1)
		for _, m := range matches {
			key := m[2] + ":" + m[1]
			if _, exists := res[key]; !exists {
				res[key] = name
			}
		}
	}
	return res
}

func splitHostPortSS(local string) (addr string, port int, ok bool) {
	idx := strings.LastIndexByte(local, ':')
	if idx < 0 || idx == len(local)-1 {
		return "", 0, false
	}
	addr = local[:idx]
	p, err := strconv.Atoi(local[idx+1:])
	if err != nil || p <= 0 || p > 65535 {
		return "", 0, false
	}
	addr = strings.TrimPrefix(addr, "[")
	addr = strings.TrimSuffix(addr, "]")
	return addr, p, true
}

// ParseSSOutput parses `ss -tulnpH` output into deduplicated, sorted OpenPortEntry slices.
func ParseSSOutput(out string, dockerMap map[string]string) []model.OpenPortEntry {
	type dedupKey struct {
		proto   string
		port    int
		address string
		process string
	}
	seen := make(map[dedupKey]bool)
	entries := make([]model.OpenPortEntry, 0)

	scanner := bufio.NewScanner(strings.NewReader(out))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "Netid") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		rawProto := strings.ToLower(fields[0])
		var proto string
		switch {
		case strings.HasPrefix(rawProto, "tcp"):
			proto = "tcp"
		case strings.HasPrefix(rawProto, "udp"):
			proto = "udp"
		default:
			continue
		}

		addr, port, ok := splitHostPortSS(fields[4])
		if !ok {
			continue
		}

		procName := ""
		pid := 0
		if len(fields) >= 7 {
			rest := strings.Join(fields[6:], " ")
			if m := ssUserProcRe.FindStringSubmatch(rest); len(m) == 3 {
				procName = m[1]
				pid, _ = strconv.Atoi(m[2])
			}
		}

		key := dedupKey{proto: proto, port: port, address: addr, process: procName}
		if seen[key] {
			continue
		}
		seen[key] = true

		container := ""
		if dockerMap != nil {
			if cName, exists := dockerMap[proto+":"+strconv.Itoa(port)]; exists && (procName == "docker-proxy" || procName == "") {
				container = cName
			}
		}

		entries = append(entries, model.OpenPortEntry{
			Protocol:  proto,
			Port:      port,
			Address:   addr,
			Exposure:  ClassifyPortExposure(addr),
			PID:       pid,
			Process:   procName,
			Container: container,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Port != entries[j].Port {
			return entries[i].Port < entries[j].Port
		}
		if entries[i].Protocol != entries[j].Protocol {
			return entries[i].Protocol < entries[j].Protocol
		}
		return entries[i].Address < entries[j].Address
	})
	return entries
}

func (c *systemService) GetOpenPorts() ([]model.OpenPortEntry, error) {
	ssOut, err := exec.Command("ss", "-tulnpH").Output()
	if err != nil {
		ssOut, err = exec.Command("ss", "-tulnp").Output()
		if err != nil {
			return nil, err
		}
	}

	var dockerMap map[string]string
	if dockerPath, err := exec.LookPath("docker"); err == nil {
		if dOut, err := exec.Command(dockerPath, "ps", "--format", "{{.Names}}\t{{.Ports}}").Output(); err == nil {
			dockerMap = ParseDockerPortsMap(string(dOut))
		}
	}

	return ParseSSOutput(string(ssOut), dockerMap), nil
}
