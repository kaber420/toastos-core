// SPDX-License-Identifier: GPL-3.0-or-later

package v1

import (
	"net/http"
	"strconv"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/utils/common_err"
	"github.com/IceWhaleTech/CasaOS/service"
	"github.com/labstack/echo/v4"
)

func GetSshServiceStatus(ctx echo.Context) error {
	status, err := service.MyService.Sshd().GetStatus()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{
			Success: common_err.SERVICE_ERROR,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    status,
	})
}

func PutSshServiceConfig(ctx echo.Context) error {
	var req model.SshServiceConfigRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.INVALID_PARAMS,
			Message: err.Error(),
		})
	}
	status, err := service.MyService.Sshd().UpdateConfig(req)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.SERVICE_ERROR,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    status,
	})
}

func GetSshUsers(ctx echo.Context) error {
	users, err := service.MyService.Sshd().ListUsers()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{
			Success: common_err.SERVICE_ERROR,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    users,
	})
}

func GetSshUserKeys(ctx echo.Context) error {
	username := ctx.Param("username")
	keys, err := service.MyService.Sshd().ListKeys(username)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.INVALID_PARAMS,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    keys,
	})
}

func PostSshUserKey(ctx echo.Context) error {
	username := ctx.Param("username")
	var req model.SshAddKeyRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.INVALID_PARAMS,
			Message: err.Error(),
		})
	}
	if err := service.MyService.Sshd().AddKey(username, req.PublicKey); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.SERVICE_ERROR,
			Message: err.Error(),
		})
	}
	keys, _ := service.MyService.Sshd().ListKeys(username)
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    keys,
	})
}

func DeleteSshUserKey(ctx echo.Context) error {
	username := ctx.Param("username")
	index, err := strconv.Atoi(ctx.Param("index"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.INVALID_PARAMS,
			Message: "invalid key index",
		})
	}
	if err := service.MyService.Sshd().DeleteKey(username, index); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.SERVICE_ERROR,
			Message: err.Error(),
		})
	}
	keys, _ := service.MyService.Sshd().ListKeys(username)
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    keys,
	})
}

func GetSshSessions(ctx echo.Context) error {
	sessions, err := service.MyService.Sshd().ListSessions()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{
			Success: common_err.SERVICE_ERROR,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    sessions,
	})
}

func DeleteSshSession(ctx echo.Context) error {
	pid, err := strconv.Atoi(ctx.Param("pid"))
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.INVALID_PARAMS,
			Message: "invalid pid",
		})
	}
	if err := service.MyService.Sshd().TerminateSession(pid); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.SERVICE_ERROR,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    pid,
	})
}
