// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/IceWhaleTech/CasaOS/pkg/config"
	"github.com/IceWhaleTech/CasaOS/pkg/ondemand"
)

const (
	newsCacheTTL = 15 * time.Minute
	newsMaxItems = 20
	newsMaxBytes = 512 << 10
)

var newsCache = ondemand.NewCache[[]NewsItem](newsCacheTTL, fetchNewsItems)

// NewsItem represents a single ToastOS news entry fetched from NewsUrl or <UpdateBaseUrl>/news.json.
type NewsItem struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary,omitempty"`
	URL     string `json:"url,omitempty"`
	Date    string `json:"date,omitempty"`
	Tag     string `json:"tag,omitempty"`
	Pinned  bool   `json:"pinned,omitempty"`
}

type newsEnvelope struct {
	Items []NewsItem `json:"items"`
}

func resolveNewsURL() string {
	if u := strings.TrimSpace(config.ServerInfo.NewsUrl); u != "" {
		return u
	}
	if base := strings.TrimSpace(config.ServerInfo.UpdateBaseUrl); base != "" {
		return strings.TrimRight(base, "/") + "/news.json"
	}
	return ""
}

func (o *casaService) GetNews() []NewsItem {
	if resolveNewsURL() == "" {
		return []NewsItem{}
	}

	items, err := newsCache.Get()
	if err != nil || items == nil {
		return []NewsItem{}
	}
	return items
}

func fetchNewsItems() ([]NewsItem, error) {
	newsURL := resolveNewsURL()
	if newsURL == "" {
		return nil, errors.New("news url not configured")
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(newsURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected news status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, newsMaxBytes))
	if err != nil {
		return nil, err
	}

	return parseAndSanitizeNews(body), nil
}

func parseAndSanitizeNews(body []byte) []NewsItem {
	var raw []NewsItem
	var env newsEnvelope
	if err := json.Unmarshal(body, &env); err == nil && env.Items != nil {
		raw = env.Items
	} else if err := json.Unmarshal(body, &raw); err != nil {
		return []NewsItem{}
	}

	pinned := make([]NewsItem, 0, len(raw))
	normal := make([]NewsItem, 0, len(raw))

	for _, item := range raw {
		item.ID = strings.TrimSpace(item.ID)
		item.Title = strings.TrimSpace(item.Title)
		item.Summary = strings.TrimSpace(item.Summary)
		item.Date = strings.TrimSpace(item.Date)
		if item.Title == "" {
			continue
		}
		if item.ID == "" {
			item.ID = item.Title
		}
		item.URL = sanitizeNewsURL(item.URL)
		item.Tag = normalizeNewsTag(item.Tag)

		if item.Pinned {
			pinned = append(pinned, item)
		} else {
			normal = append(normal, item)
		}
	}

	out := append(pinned, normal...)
	if len(out) > newsMaxItems {
		out = out[:newsMaxItems]
	}
	if out == nil {
		return []NewsItem{}
	}
	return out
}

func sanitizeNewsURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		if u.Host == "" {
			return ""
		}
		return u.String()
	default:
		return ""
	}
}

func normalizeNewsTag(tag string) string {
	switch strings.ToLower(strings.TrimSpace(tag)) {
	case "release", "security", "info":
		return strings.ToLower(strings.TrimSpace(tag))
	default:
		return "info"
	}
}
