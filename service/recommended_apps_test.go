// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/IceWhaleTech/CasaOS/pkg/config"
)

func TestGetRecommendedApps(t *testing.T) {
	origURL := config.ServerInfo.RecommendedAppsUrl
	origBase := config.ServerInfo.UpdateBaseUrl
	recommendedAppsCache.Invalidate()
	t.Cleanup(func() {
		config.ServerInfo.RecommendedAppsUrl = origURL
		config.ServerInfo.UpdateBaseUrl = origBase
		recommendedAppsCache.Invalidate()
	})

	t.Run("empty url returns default empty feed", func(t *testing.T) {
		recommendedAppsCache.Invalidate()
		config.ServerInfo.RecommendedAppsUrl = ""
		config.ServerInfo.UpdateBaseUrl = ""
		got := NewCasaService().GetRecommendedApps()
		if got.MaxItems != 8 || got.MinRating != 5 {
			t.Fatalf("expected default max=8 min_rating=5, got max=%d min=%d", got.MaxItems, got.MinRating)
		}
		if got.Items == nil || len(got.Items) != 0 {
			t.Fatalf("expected non-nil empty items slice, got %#v", got.Items)
		}
	})

	t.Run("filters, deduplicates, clamps and sorts by rating", func(t *testing.T) {
		recommendedAppsCache.Invalidate()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"max_items": 50,
				"min_rating": 5,
				"items": [
					{"appid": "excluded-flag", "rating": 5, "recommend": false},
					{"appid": "low-rating", "rating": 4},
					{"appid": "rec-three", "rating": 3, "recommend": true, "badge": " Top "},
					{"appid": "five-implicit", "rating": 5},
					{"appid": "FIVE-IMPLICIT", "rating": 5},
					{"appid": "over-rating", "rating": 9},
					{"appid": "  "}
				]
			}`))
		}))
		defer srv.Close()

		config.ServerInfo.RecommendedAppsUrl = srv.URL
		config.ServerInfo.UpdateBaseUrl = ""
		got := NewCasaService().GetRecommendedApps()
		if got.MaxItems != recommendedAppsHardMax {
			t.Fatalf("expected clamped max_items=%d, got %d", recommendedAppsHardMax, got.MaxItems)
		}
		if len(got.Items) != 3 {
			t.Fatalf("expected 3 items, got %d (%#v)", len(got.Items), got.Items)
		}
		if got.Items[0].AppID != "five-implicit" || got.Items[0].Rating != 5 {
			t.Fatalf("expected five-implicit first, got %#v", got.Items[0])
		}
		if got.Items[1].AppID != "over-rating" || got.Items[1].Rating != 5 {
			t.Fatalf("expected over-rating clamped to 5 second, got %#v", got.Items[1])
		}
		if got.Items[2].AppID != "rec-three" || got.Items[2].Badge != "Top" {
			t.Fatalf("expected rec-three third with trimmed badge, got %#v", got.Items[2])
		}
	})

	t.Run("invalid json returns empty feed", func(t *testing.T) {
		recommendedAppsCache.Invalidate()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`not-json`))
		}))
		defer srv.Close()

		config.ServerInfo.RecommendedAppsUrl = srv.URL
		got := NewCasaService().GetRecommendedApps()
		if got.Items == nil || len(got.Items) != 0 {
			t.Fatalf("expected empty slice on bad json, got %#v", got.Items)
		}
	})
}
