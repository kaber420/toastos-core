// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/IceWhaleTech/CasaOS/pkg/config"
)

func TestGetNews(t *testing.T) {
	origNews := config.ServerInfo.NewsUrl
	origBase := config.ServerInfo.UpdateBaseUrl
	newsCache.Invalidate()
	t.Cleanup(func() {
		config.ServerInfo.NewsUrl = origNews
		config.ServerInfo.UpdateBaseUrl = origBase
		newsCache.Invalidate()
	})

	t.Run("empty url returns empty slice", func(t *testing.T) {
		newsCache.Invalidate()
		config.ServerInfo.NewsUrl = ""
		config.ServerInfo.UpdateBaseUrl = ""
		got := NewCasaService().GetNews()
		if got == nil || len(got) != 0 {
			t.Fatalf("expected non-nil empty slice, got %#v", got)
		}
	})

	t.Run("pinned first and unsafe url stripped", func(t *testing.T) {
		newsCache.Invalidate()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[
				{"id":"1","title":"Normal item","url":"javascript:alert(1)","tag":"unknown"},
				{"id":"2","title":"Pinned release","url":"https://example.com/release","tag":"release","pinned":true},
				{"id":"3","title":""}
			]}`))
		}))
		defer srv.Close()

		config.ServerInfo.NewsUrl = srv.URL
		config.ServerInfo.UpdateBaseUrl = ""
		got := NewCasaService().GetNews()
		if len(got) != 2 {
			t.Fatalf("expected 2 items, got %d (%#v)", len(got), got)
		}
		if got[0].ID != "2" || !got[0].Pinned || got[0].Tag != "release" {
			t.Fatalf("expected pinned release first, got %#v", got[0])
		}
		if got[1].URL != "" || got[1].Tag != "info" {
			t.Fatalf("expected sanitized url and default info tag, got %#v", got[1])
		}
	})

	t.Run("invalid json returns empty slice", func(t *testing.T) {
		newsCache.Invalidate()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`not-json`))
		}))
		defer srv.Close()

		config.ServerInfo.NewsUrl = srv.URL
		got := NewCasaService().GetNews()
		if got == nil || len(got) != 0 {
			t.Fatalf("expected empty slice on bad json, got %#v", got)
		}
	})
}
