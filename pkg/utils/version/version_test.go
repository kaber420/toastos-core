package version

import (
	"testing"

	"github.com/IceWhaleTech/CasaOS/common"
	"github.com/IceWhaleTech/CasaOS/model"
)

func TestIsNeedUpdate(t *testing.T) {
	orig := common.VERSION
	t.Cleanup(func() { common.VERSION = orig })

	tests := []struct {
		name   string
		local  string
		remote string
		want   bool
	}{
		{"empty remote", "0.0.1-dev.1", "", false},
		{"equal dev", "0.0.1-dev.1", "0.0.1-dev.1", false},
		{"newer dev", "0.0.1-dev.1", "0.0.1-dev.2", true},
		{"newer double-digit dev", "0.0.1-dev.2", "0.0.1-dev.10", true},
		{"release newer than dev", "0.0.1-dev.9", "0.0.1", true},
		{"dev older than release", "0.0.1", "0.0.1-dev.1", false},
		{"higher minor prerelease", "0.0.1", "0.1.0-alpha.1", true},
		{"v prefix newer", "v0.0.1-dev.1", "v0.0.1-dev.2", true},
		{"v prefix equal", "0.0.1-dev.1", "v0.0.1-dev.1", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			common.VERSION = tc.local
			got, _ := IsNeedUpdate(model.Version{Version: tc.remote})
			if got != tc.want {
				t.Fatalf("local=%q remote=%q: got %v, want %v", tc.local, tc.remote, got, tc.want)
			}
		})
	}
}
