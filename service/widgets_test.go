// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestWidgetsCRUDAndWriteOnlyToken(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "widgets.json")
	mgr := NewWidgetsManager(path)

	created, err := mgr.Create(WidgetConfig{
		Title:    "Node API",
		Size:     "2x2",
		Type:     "custom_api",
		URL:      "http://127.0.0.1:8080/stats",
		AuthType: "bearer",
		Token:    "super-secret-token",
		Blocks: []WidgetBlock{
			{Type: "gauge", Label: "CPU", Field: "cpu", Unit: "%", Span: 1},
		},
	})
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if !created.HasToken {
		t.Fatalf("expected HasToken=true")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat failed: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 file perms, got %o", info.Mode().Perm())
	}

	list, err := mgr.List()
	if err != nil || len(list) != 1 || !list[0].HasToken {
		t.Fatalf("unexpected list: %#v err=%v", list, err)
	}

	// Updating with empty token preserves existing secret.
	updated, err := mgr.Update(created.ID, WidgetConfig{
		Title:    "Node API Renamed",
		Size:     "2x2",
		Type:     "custom_api",
		URL:      "http://127.0.0.1:8080/stats",
		AuthType: "bearer",
		Token:    "",
		Blocks: []WidgetBlock{
			{Type: "gauge", Label: "CPU", Field: "cpu", Unit: "%", Span: 1},
		},
	})
	if err != nil {
		t.Fatalf("update failed: %v", err)
	}
	if !updated.HasToken || updated.Title != "Node API Renamed" {
		t.Fatalf("unexpected updated widget: %#v", updated)
	}

	if err := mgr.Delete(created.ID); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
	list, _ = mgr.List()
	if len(list) != 0 {
		t.Fatalf("expected empty list after delete, got %d", len(list))
	}
}

func TestWidgetsCustomAPICacheAndMultiBlock(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"sys":{"cpu":42.4,"ram":68,"disk":85}}`))
	}))
	defer srv.Close()

	warn := 60.0
	crit := 80.0
	mgr := NewWidgetsManager(filepath.Join(t.TempDir(), "widgets.json"))
	w, err := mgr.Create(WidgetConfig{
		Title:      "Server 1",
		Size:       "2x2",
		Type:       "custom_api",
		URL:        srv.URL,
		AuthType:   "bearer",
		Token:      "tok-123",
		RefreshSec: 60,
		Blocks: []WidgetBlock{
			{ID: "cpu", Type: "gauge", Label: "CPU", Field: "sys.cpu", Unit: "%", Span: 1, WarnAbove: &warn, CritAbove: &crit},
			{ID: "ram", Type: "gauge", Label: "RAM", Field: "sys.ram", Unit: "%", Span: 1, WarnAbove: &warn, CritAbove: &crit},
			{ID: "disk", Type: "bar", Label: "Disk", Field: "sys.disk", Unit: "%", Span: 2, WarnAbove: &warn, CritAbove: &crit},
		},
	})
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}

	d1, err := mgr.GetAllData()
	if err != nil {
		t.Fatalf("GetAllData 1 failed: %v", err)
	}
	wd := d1[w.ID]
	if wd.Status != "error" { // disk 85 >= crit 80
		t.Fatalf("expected status error from crit threshold, got %#v", wd)
	}
	if len(wd.Blocks) != 3 || wd.Blocks[0].Severity != "ok" || wd.Blocks[1].Severity != "warn" || wd.Blocks[2].Severity != "crit" {
		t.Fatalf("unexpected block severities: %#v", wd.Blocks)
	}

	// Second read must hit ondemand cache.
	_, err = mgr.GetAllData()
	if err != nil {
		t.Fatalf("GetAllData 2 failed: %v", err)
	}
	if atomic.LoadInt32(&hits) != 1 {
		t.Fatalf("expected 1 HTTP hit due to cache, got %d", hits)
	}
}

func TestWidgetsHostHTTPProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	mgr := NewWidgetsManager(filepath.Join(t.TempDir(), "widgets.json"))
	w, err := mgr.Create(WidgetConfig{
		Title:     "Web Check",
		Size:      "1x1",
		Type:      "host",
		ProbeMode: "http",
		URL:       srv.URL,
		Blocks: []WidgetBlock{
			{ID: "st", Type: "stat", Label: "Status", Field: "status", Span: 1},
			{ID: "lat", Type: "stat", Label: "Latency", Field: "latency_ms", Unit: "ms", Span: 1},
		},
	})
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	data, err := mgr.GetAllData()
	if err != nil {
		t.Fatalf("GetAllData failed: %v", err)
	}
	wd := data[w.ID]
	if wd.Status != "ok" || wd.Blocks[0].Value != "online" {
		t.Fatalf("expected online ok, got %#v", wd)
	}
}
