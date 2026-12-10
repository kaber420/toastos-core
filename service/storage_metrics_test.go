// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBaseBlockDevice(t *testing.T) {
	cases := map[string]string{
		"sda1":      "sda",
		"sdb12":     "sdb",
		"vda2":      "vda",
		"mmcblk0p1": "mmcblk0",
		"mmcblk1p2": "mmcblk1",
		"mmcblk0":   "mmcblk0",
		"nvme0n1p1": "nvme0n1",
		"nvme0n1":   "nvme0n1",
		"loop0p1":   "loop0",
		"":          "",
	}
	for in, want := range cases {
		if got := baseBlockDevice(in); got != want {
			t.Errorf("baseBlockDevice(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadProcMounts(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "mounts")
	content := "/dev/mmcblk0p1 / ext4 rw,relatime 0 0\n" +
		"/dev/sda1 /media/My\\040Drive exfat rw 0 0\n" +
		"tmpfs /run tmpfs rw 0 0\n"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	mounts, err := readProcMounts(tmp)
	if err != nil {
		t.Fatalf("readProcMounts error: %v", err)
	}
	if len(mounts) != 3 {
		t.Fatalf("expected 3 mounts, got %d", len(mounts))
	}
	if mounts[1].MountPoint != "/media/My Drive" {
		t.Fatalf("expected unescaped mountpoint '/media/My Drive', got %q", mounts[1].MountPoint)
	}
}
