// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/IceWhaleTech/CasaOS/pkg/config"
	"github.com/IceWhaleTech/CasaOS/pkg/ondemand"
)

const (
	recommendedAppsCacheTTL         = 15 * time.Minute
	recommendedAppsDefaultMax       = 8
	recommendedAppsHardMax          = 20
	recommendedAppsDefaultMinRating = 5
	recommendedAppsMaxBytes         = 512 << 10
)

var recommendedAppsCache = ondemand.NewCache[RecommendedAppsFeed](recommendedAppsCacheTTL, fetchRecommendedAppsFeed)

// RecommendedAppItem represents a single curated app recommendation entry.
type RecommendedAppItem struct {
	AppID     string `json:"appid"`
	Rating    int    `json:"rating,omitempty"`
	Recommend *bool  `json:"recommend,omitempty"`
	Badge     string `json:"badge,omitempty"`
	Summary   string `json:"summary,omitempty"`
}

// RecommendedAppsFeed is the sanitized feed returned by /v1/sys/recommended-apps.
type RecommendedAppsFeed struct {
	MaxItems  int                  `json:"max_items"`
	MinRating int                  `json:"min_rating"`
	Items     []RecommendedAppItem `json:"items"`
}

func defaultRecommendedAppsFeed() RecommendedAppsFeed {
	return RecommendedAppsFeed{
		MaxItems:  recommendedAppsDefaultMax,
		MinRating: recommendedAppsDefaultMinRating,
		Items:     []RecommendedAppItem{},
	}
}

func resolveRecommendedAppsURL() string {
	if u := strings.TrimSpace(config.ServerInfo.RecommendedAppsUrl); u != "" {
		return u
	}
	if base := strings.TrimSpace(config.ServerInfo.UpdateBaseUrl); base != "" {
		return strings.TrimRight(base, "/") + "/recommended-apps.json"
	}
	return ""
}

func (o *casaService) GetRecommendedApps() RecommendedAppsFeed {
	if resolveRecommendedAppsURL() == "" {
		return defaultRecommendedAppsFeed()
	}

	feed, err := recommendedAppsCache.Get()
	if err != nil {
		return defaultRecommendedAppsFeed()
	}
	if feed.Items == nil {
		feed.Items = []RecommendedAppItem{}
	}
	return feed
}

func fetchRecommendedAppsFeed() (RecommendedAppsFeed, error) {
	feedURL := resolveRecommendedAppsURL()
	if feedURL == "" {
		return defaultRecommendedAppsFeed(), errors.New("recommended apps url not configured")
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(feedURL)
	if err != nil {
		return defaultRecommendedAppsFeed(), err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return defaultRecommendedAppsFeed(), fmt.Errorf("unexpected recommended apps status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, recommendedAppsMaxBytes))
	if err != nil {
		return defaultRecommendedAppsFeed(), err
	}

	return parseAndSanitizeRecommendedApps(body), nil
}

func parseAndSanitizeRecommendedApps(body []byte) RecommendedAppsFeed {
	feed := defaultRecommendedAppsFeed()

	var raw []RecommendedAppItem
	var env struct {
		MaxItems  int                  `json:"max_items"`
		MinRating int                  `json:"min_rating"`
		Items     []RecommendedAppItem `json:"items"`
	}

	if err := json.Unmarshal(body, &env); err == nil && env.Items != nil {
		raw = env.Items
		if env.MaxItems > 0 {
			feed.MaxItems = env.MaxItems
		}
		if env.MinRating > 0 {
			feed.MinRating = env.MinRating
		}
	} else if err := json.Unmarshal(body, &raw); err != nil {
		return feed
	}

	if feed.MaxItems < 1 {
		feed.MaxItems = recommendedAppsDefaultMax
	} else if feed.MaxItems > recommendedAppsHardMax {
		feed.MaxItems = recommendedAppsHardMax
	}

	if feed.MinRating < 1 {
		feed.MinRating = recommendedAppsDefaultMinRating
	} else if feed.MinRating > 5 {
		feed.MinRating = 5
	}

	seen := make(map[string]struct{}, len(raw))
	out := make([]RecommendedAppItem, 0, len(raw))

	for _, item := range raw {
		item.AppID = strings.TrimSpace(item.AppID)
		item.Badge = strings.TrimSpace(item.Badge)
		item.Summary = strings.TrimSpace(item.Summary)
		if item.AppID == "" {
			continue
		}

		key := strings.ToLower(item.AppID)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}

		if item.Rating < 0 {
			item.Rating = 0
		} else if item.Rating > 5 {
			item.Rating = 5
		}

		if item.Recommend != nil && !*item.Recommend {
			continue
		}
		isExplicitlyRecommended := item.Recommend != nil && *item.Recommend
		if !isExplicitlyRecommended && item.Rating < feed.MinRating {
			continue
		}

		out = append(out, item)
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Rating > out[j].Rating
	})

	if len(out) > recommendedAppsHardMax {
		out = out[:recommendedAppsHardMax]
	}

	feed.Items = out
	return feed
}
