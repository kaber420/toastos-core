/*
 * @Author: LinkLeong link@icewhale.org
 * @Date: 2022-07-26 11:17:17
 * @LastEditors: LinkLeong
 * @LastEditTime: 2022-07-27 15:25:07
 * @FilePath: /CasaOS/service/model/o_shares.go
 * @Description:
 * @Website: https://www.casaos.io
 * Copyright (c) 2022 by icewhale, All Rights Reserved.
 */
package model

type SharesDBModel struct {
	ID            uint   `gorm:"column:id;primary_key" json:"id"`
	Anonymous     bool   `json:"anonymous"`
	Path          string `json:"path"`
	Name          string `json:"name"`
	ValidUsers    string `gorm:"column:valid_users" json:"valid_users"`
	ReadOnlyUsers string `gorm:"column:read_only_users" json:"read_only_users"`
	GuestOk       bool   `gorm:"column:guest_ok;default:false" json:"guest_ok"`
	ForceUser     string `gorm:"column:force_user" json:"force_user"`
	ForceGroup    string `gorm:"column:force_group" json:"force_group"`
	Updated       int64  `gorm:"autoUpdateTime"`
	Created       int64  `gorm:"autoCreateTime"`
}

func (p *SharesDBModel) TableName() string {
	return "o_shares"
}
