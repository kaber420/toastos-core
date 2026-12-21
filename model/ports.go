// SPDX-License-Identifier: GPL-3.0-or-later

package model

type OpenPortEntry struct {
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	Address   string `json:"address"`
	Exposure  string `json:"exposure"`
	PID       int    `json:"pid"`
	Process   string `json:"process"`
	Container string `json:"container,omitempty"`
}
