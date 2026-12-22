/*
 * @Author: LinkLeong link@icewhale.com
 * @Date: 2022-05-13 18:15:46
 * @LastEditors: LinkLeong
 * @LastEditTime: 2022-07-21 15:27:53
 * @FilePath: /CasaOS/pkg/utils/version/version.go
 * @Description:
 * @Website: https://www.casaos.io
 * Copyright (c) 2022 by icewhale, All Rights Reserved.
 */
package version

import (
	"strconv"
	"strings"

	"github.com/IceWhaleTech/CasaOS/common"
	"github.com/IceWhaleTech/CasaOS/model"
)

// Compare compares two semver strings (with optional leading "v" and pre-release).
// It returns 1 if remote > local, -1 if remote < local, and 0 if equal.
func Compare(remote, local string) int {
	return compareSemver(remote, local)
}

func IsNeedUpdate(version model.Version) (bool, model.Version) {
	if strings.TrimSpace(version.Version) == "" {
		return false, version
	}
	return compareSemver(version.Version, common.VERSION) > 0, version
}

func compareSemver(remote, local string) int {
	rCore, rPre := splitVersion(remote)
	lCore, lPre := splitVersion(local)

	for len(rCore) < len(lCore) {
		rCore = append(rCore, "0")
	}
	for len(lCore) < len(rCore) {
		lCore = append(lCore, "0")
	}

	for i := 0; i < len(rCore); i++ {
		a, _ := strconv.Atoi(rCore[i])
		b, _ := strconv.Atoi(lCore[i])
		if a > b {
			return 1
		}
		if a < b {
			return -1
		}
	}

	switch {
	case rPre == "" && lPre == "":
		return 0
	case rPre == "":
		return 1
	case lPre == "":
		return -1
	default:
		return comparePreRelease(rPre, lPre)
	}
}

func splitVersion(v string) ([]string, string) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if idx := strings.IndexByte(v, '+'); idx != -1 {
		v = v[:idx]
	}
	parts := strings.SplitN(v, "-", 2)
	core := strings.Split(parts[0], ".")
	pre := ""
	if len(parts) == 2 {
		pre = parts[1]
	}
	return core, pre
}

func comparePreRelease(rPre, lPre string) int {
	rParts := strings.Split(rPre, ".")
	lParts := strings.Split(lPre, ".")

	minLen := len(rParts)
	if len(lParts) < minLen {
		minLen = len(lParts)
	}

	for i := 0; i < minLen; i++ {
		rNum, rErr := strconv.Atoi(rParts[i])
		lNum, lErr := strconv.Atoi(lParts[i])
		if rErr == nil && lErr == nil && rNum >= 0 && lNum >= 0 {
			if rNum > lNum {
				return 1
			}
			if rNum < lNum {
				return -1
			}
			continue
		}
		if rParts[i] > lParts[i] {
			return 1
		}
		if rParts[i] < lParts[i] {
			return -1
		}
	}

	if len(rParts) > len(lParts) {
		return 1
	}
	if len(rParts) < len(lParts) {
		return -1
	}
	return 0
}
