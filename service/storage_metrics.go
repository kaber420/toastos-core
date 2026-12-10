// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"bufio"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/IceWhaleTech/CasaOS/pkg/ondemand"
)

// DiskStatus mirrors the sys_disk payload consumed by the UI Storage widget.
type DiskStatus struct {
	Size   uint64 `json:"size"`
	Avail  uint64 `json:"avail"`
	Used   uint64 `json:"used"`
	Health bool   `json:"health"`
}

// USBDriveStatus mirrors the sys_usb item payload consumed by the UI Storage widget.
type USBDriveStatus struct {
	Name  string `json:"name"`
	Model string `json:"model"`
	Size  uint64 `json:"size"`
	Avail uint64 `json:"avail"`
}

// StorageMetricsSnapshot holds native kernel-derived storage and USB metrics.
type StorageMetricsSnapshot struct {
	SysDisk DiskStatus
	SysUSB  []USBDriveStatus
}

type procMount struct {
	Device     string
	MountPoint string
	FSType     string
}

var storageMetricsCache = ondemand.NewCache[StorageMetricsSnapshot](15*time.Second, collectStorageMetrics)

// GetNativeStorageMetrics returns cached native disk and USB usage metrics
// read directly from /proc/mounts, /sys/block, and syscall.Statfs.
func GetNativeStorageMetrics() (StorageMetricsSnapshot, error) {
	return storageMetricsCache.Get()
}

func collectStorageMetrics() (StorageMetricsSnapshot, error) {
	mounts, err := readProcMounts("/proc/mounts")
	if err != nil {
		return StorageMetricsSnapshot{
			SysDisk: DiskStatus{Health: true},
			SysUSB:  []USBDriveStatus{},
		}, err
	}

	seenDev := make(map[string]struct{})
	diskStatus := DiskStatus{Health: true}
	usbByBase := make(map[string]*USBDriveStatus)

	for _, m := range mounts {
		if !strings.HasPrefix(m.Device, "/dev/") {
			continue
		}
		if _, dup := seenDev[m.Device]; dup {
			continue
		}

		devName := filepath.Base(m.Device)
		base := baseBlockDevice(devName)
		if base == "" || isIgnoredBlockDevice(base) {
			continue
		}

		var st syscall.Statfs_t
		if err := syscall.Statfs(m.MountPoint, &st); err != nil {
			continue
		}
		if st.Blocks == 0 {
			continue
		}

		seenDev[m.Device] = struct{}{}

		bsize := uint64(st.Bsize)
		size := st.Blocks * bsize
		avail := st.Bavail * bsize
		var used uint64
		if st.Blocks >= st.Bfree {
			used = (st.Blocks - st.Bfree) * bsize
		}

		if isUSBBlockDevice(base) {
			entry, ok := usbByBase[base]
			if !ok {
				entry = &USBDriveStatus{
					Name:  base,
					Model: readBlockModel(base),
				}
				usbByBase[base] = entry
			}
			entry.Size += size
			entry.Avail += avail
		} else {
			diskStatus.Size += size
			diskStatus.Avail += avail
			diskStatus.Used += used
		}
	}

	usbList := make([]USBDriveStatus, 0, len(usbByBase))
	for _, entry := range usbByBase {
		usbList = append(usbList, *entry)
	}
	sort.Slice(usbList, func(i, j int) bool {
		return usbList[i].Name < usbList[j].Name
	})

	return StorageMetricsSnapshot{
		SysDisk: diskStatus,
		SysUSB:  usbList,
	}, nil
}

func readProcMounts(path string) ([]procMount, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var mounts []procMount
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 3 {
			continue
		}
		mounts = append(mounts, procMount{
			Device:     fields[0],
			MountPoint: unescapeMountField(fields[1]),
			FSType:     fields[2],
		})
	}
	return mounts, scanner.Err()
}

func unescapeMountField(s string) string {
	r := strings.NewReplacer(
		`\040`, " ",
		`\011`, "\t",
		`\012`, "\n",
		`\134`, `\`,
	)
	return r.Replace(s)
}

// baseBlockDevice maps a Linux partition name (e.g. sda1, mmcblk0p2, nvme0n1p1)
// to its parent block device name (sda, mmcblk0, nvme0n1).
func baseBlockDevice(devName string) string {
	if devName == "" {
		return ""
	}
	if strings.HasPrefix(devName, "mmcblk") || strings.HasPrefix(devName, "nvme") || strings.HasPrefix(devName, "loop") {
		if idx := strings.LastIndex(devName, "p"); idx > 0 && isAllDigits(devName[idx+1:]) {
			return devName[:idx]
		}
		return devName
	}
	return strings.TrimRight(devName, "0123456789")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isIgnoredBlockDevice(base string) bool {
	for _, prefix := range []string{"loop", "ram", "zram", "dm-", "sr", "fd", "md"} {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return false
}

func isUSBBlockDevice(base string) bool {
	resolved, err := filepath.EvalSymlinks(filepath.Join("/sys/block", base))
	if err != nil {
		return false
	}
	return strings.Contains(resolved, "/usb")
}

func readBlockModel(base string) string {
	data, err := os.ReadFile(filepath.Join("/sys/block", base, "device", "model"))
	if err == nil {
		if model := strings.TrimSpace(string(data)); model != "" {
			return model
		}
	}
	return base
}
