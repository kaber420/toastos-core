/*
 * @Author: LinkLeong link@icewhale.org
 * @Date: 2022-07-26 11:12:12
 * @LastEditors: LinkLeong
 * @LastEditTime: 2022-07-27 14:58:55
 * @FilePath: /CasaOS/model/share.go
 * @Description:
 * @Website: https://www.casaos.io
 * Copyright (c) 2022 by icewhale, All Rights Reserved.
 */
package model

type Shares struct {
	ID            uint     `json:"id"`
	Name          string   `json:"name"`
	Anonymous     bool     `json:"anonymous"`
	Path          string   `json:"path"`
	ValidUsers    []string `json:"valid_users"`
	ReadOnlyUsers []string `json:"read_only_users"`
	GuestOk       bool     `json:"guest_ok"`
	ForceUser     string   `json:"force_user"`
	ForceGroup    string   `json:"force_group"`
}

type SambaServiceStatus struct {
	Running             bool     `json:"running"`
	Enabled             bool     `json:"enabled"`
	NmbdRunning         bool     `json:"nmbd_running"`
	Version             string   `json:"version"`
	MinProtocol         string   `json:"min_protocol"`
	Encrypt             string   `json:"encrypt"`
	Interfaces          []string `json:"interfaces"`
	AvailableInterfaces []string `json:"available_interfaces"`
	ConfigValid         bool     `json:"config_valid"`
	Managed             bool     `json:"managed"`
}

type SambaServiceConfigRequest struct {
	Enabled     *bool    `json:"enabled"`
	Interfaces  []string `json:"interfaces"`
	MinProtocol string   `json:"min_protocol"`
	Encrypt     string   `json:"encrypt"`
}

type SambaUserInfo struct {
	Username   string `json:"username"`
	UID        int    `json:"uid"`
	InToastSMB bool   `json:"in_toastsmb"`
	SmbEnabled bool   `json:"smb_enabled"`
}

type SambaUserPasswordRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}
