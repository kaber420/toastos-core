// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package v1

import (
	"errors"
	"net/http"

	"github.com/IceWhaleTech/CasaOS/model"
	"github.com/IceWhaleTech/CasaOS/pkg/utils/common_err"
	"github.com/IceWhaleTech/CasaOS/service"
	"github.com/labstack/echo/v4"
)

func GetWidgets(ctx echo.Context) error {
	list, err := service.Widgets.List()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{
			Success: http.StatusInternalServerError,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    list,
	})
}

func PostWidget(ctx echo.Context) error {
	var cfg service.WidgetConfig
	if err := ctx.Bind(&cfg); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: http.StatusBadRequest,
			Message: err.Error(),
		})
	}
	created, err := service.Widgets.Create(cfg)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, service.ErrWidgetInvalid) {
			code = http.StatusBadRequest
		}
		return ctx.JSON(code, model.Result{Success: code, Message: err.Error()})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    created,
	})
}

func PutWidget(ctx echo.Context) error {
	id := ctx.Param("id")
	var cfg service.WidgetConfig
	if err := ctx.Bind(&cfg); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: http.StatusBadRequest,
			Message: err.Error(),
		})
	}
	updated, err := service.Widgets.Update(id, cfg)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, service.ErrWidgetNotFound) {
			code = http.StatusNotFound
		} else if errors.Is(err, service.ErrWidgetInvalid) {
			code = http.StatusBadRequest
		}
		return ctx.JSON(code, model.Result{Success: code, Message: err.Error()})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    updated,
	})
}

func DeleteWidget(ctx echo.Context) error {
	id := ctx.Param("id")
	if err := service.Widgets.Delete(id); err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, service.ErrWidgetNotFound) {
			code = http.StatusNotFound
		}
		return ctx.JSON(code, model.Result{Success: code, Message: err.Error()})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
	})
}

func PostWidgetTest(ctx echo.Context) error {
	var req service.WidgetTestRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: http.StatusBadRequest,
			Message: err.Error(),
		})
	}
	res, err := service.Widgets.TestWidget(req)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, service.ErrWidgetInvalid) {
			code = http.StatusBadRequest
		}
		return ctx.JSON(code, model.Result{Success: code, Message: err.Error()})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    res,
	})
}

func GetWidgetsData(ctx echo.Context) error {
	data, err := service.Widgets.GetAllData()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{
			Success: http.StatusInternalServerError,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    data,
	})
}

func PostWidgetAction(ctx echo.Context) error {
	id := ctx.Param("id")
	blockID := ctx.Param("blockId")
	result, err := service.Widgets.RunAction(id, blockID)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, service.ErrWidgetNotFound) {
			code = http.StatusNotFound
		} else if errors.Is(err, service.ErrWidgetInvalid) {
			code = http.StatusBadRequest
		}
		return ctx.JSON(code, model.Result{Success: code, Message: err.Error()})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    result,
	})
}

func GetWidgetContainers(ctx echo.Context) error {
	list, err := service.Widgets.ListDockerContainers()
	if err != nil {
		return ctx.JSON(http.StatusInternalServerError, model.Result{
			Success: http.StatusInternalServerError,
			Message: err.Error(),
		})
	}
	return ctx.JSON(common_err.SUCCESS, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    list,
	})
}
