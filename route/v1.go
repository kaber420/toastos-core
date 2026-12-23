package route

import (
	"crypto/ecdsa"
	"net/http"
	"strconv"

	"github.com/IceWhaleTech/CasaOS-Common/external"
	"github.com/IceWhaleTech/CasaOS-Common/utils/jwt"
	"github.com/IceWhaleTech/CasaOS/common"
	"github.com/IceWhaleTech/CasaOS/pkg/config"
	v1 "github.com/IceWhaleTech/CasaOS/route/v1"
	"github.com/labstack/echo/v4"
	echo_middleware "github.com/labstack/echo/v4/middleware"
)

func InitV1Router() http.Handler {
	e := echo.New()

	e.Use((echo_middleware.CORSWithConfig(echo_middleware.CORSConfig{
		AllowOrigins:     []string{"*"},
		AllowMethods:     []string{echo.POST, echo.GET, echo.OPTIONS, echo.PUT, echo.DELETE},
		AllowHeaders:     []string{echo.HeaderAuthorization, echo.HeaderContentLength, echo.HeaderXCSRFToken, echo.HeaderContentType, echo.HeaderAccessControlAllowOrigin, echo.HeaderAccessControlAllowHeaders, echo.HeaderAccessControlAllowMethods, echo.HeaderConnection, echo.HeaderOrigin, echo.HeaderXRequestedWith},
		ExposeHeaders:    []string{echo.HeaderContentLength, echo.HeaderAccessControlAllowOrigin, echo.HeaderAccessControlAllowHeaders},
		MaxAge:           172800,
		AllowCredentials: true,
	})))
	e.Use(echo_middleware.GzipWithConfig(echo_middleware.GzipConfig{
		Skipper: func(c echo.Context) bool {
			return c.Path() == "/v1/sys/utilization/stream" || c.Request().URL.Path == "/v1/sys/utilization/stream"
		},
	}))
	e.Use(echo_middleware.Recover())
	e.Use(echo_middleware.Logger())

	e.GET("/v1/sys/version/check", v1.GetSystemCheckVersion)
	e.GET("/v1/sys/version/current", func(ctx echo.Context) error {
		return ctx.String(200, common.VERSION)
	})
	e.GET("/ping", func(ctx echo.Context) error {
		return ctx.String(200, "pong")
	})
	v1Group := e.Group("/v1")
	//	e.Any("/v1/test", v1.CheckNetwork)
	v1Group.Use(echo_middleware.JWTWithConfig(echo_middleware.JWTConfig{
		ParseTokenFunc: func(token string, c echo.Context) (interface{}, error) {
			valid, claims, err := jwt.Validate(token, func() (*ecdsa.PublicKey, error) { return external.GetPublicKey(config.CommonInfo.RuntimePath) })
			if err != nil || !valid {
				return nil, echo.ErrUnauthorized
			}

			c.Request().Header.Set("user_id", strconv.Itoa(claims.ID))

			return claims, nil
		},
		TokenLookupFuncs: []echo_middleware.ValuesExtractor{
			func(ctx echo.Context) ([]string, error) {
				if len(ctx.Request().Header.Get(echo.HeaderAuthorization)) > 0 {
					return []string{ctx.Request().Header.Get(echo.HeaderAuthorization)}, nil
				}
				return []string{ctx.QueryParam("token")}, nil
			},
		},
	}))
	{
		v1Group.GET("/recover/:type", v1.GetRecoverStorage)

		v1WidgetsGroup := v1Group.Group("/widgets")
		{
			v1WidgetsGroup.GET("", v1.GetWidgets)
			v1WidgetsGroup.POST("", v1.PostWidget)
			v1WidgetsGroup.PUT("/:id", v1.PutWidget)
			v1WidgetsGroup.DELETE("/:id", v1.DeleteWidget)
			v1WidgetsGroup.POST("/test", v1.PostWidgetTest)
			v1WidgetsGroup.GET("/data", v1.GetWidgetsData)
			v1WidgetsGroup.GET("/containers", v1.GetWidgetContainers)
			v1WidgetsGroup.POST("/:id/action/:blockId", v1.PostWidgetAction)
		}

		v1SysGroup := v1Group.Group("/sys")
		v1SysGroup.Use()
		{
			v1SysGroup.GET("/debug", v1.GetSystemConfigDebug)
			v1SysGroup.GET("/version", v1.GetSystemCheckVersion) // version/check
			v1SysGroup.GET("/news", v1.GetSystemNews)
			v1SysGroup.GET("/recommended-apps", v1.GetSystemRecommendedApps)

			v1SysGroup.POST("/update", v1.SystemUpdate)

			v1SysGroup.GET("/hardware", v1.GetSystemHardwareInfo) // hardware/info

			v1SysGroup.GET("/wsssh", v1.WsSsh)
			v1SysGroup.POST("/ssh-login", v1.PostSshLogin)

			v1SysGroup.GET("/ssh/status", v1.GetSshServiceStatus)
			v1SysGroup.PUT("/ssh/config", v1.PutSshServiceConfig)
			v1SysGroup.GET("/ssh/users", v1.GetSshUsers)
			v1SysGroup.GET("/ssh/keys/:username", v1.GetSshUserKeys)
			v1SysGroup.POST("/ssh/keys/:username", v1.PostSshUserKey)
			v1SysGroup.DELETE("/ssh/keys/:username/:index", v1.DeleteSshUserKey)
			v1SysGroup.GET("/ssh/sessions", v1.GetSshSessions)
			v1SysGroup.DELETE("/ssh/sessions/:pid", v1.DeleteSshSession)
			v1SysGroup.GET("/ports/open", v1.GetOpenPorts)
			v1SysGroup.GET("/security/faillock", v1.GetSecurityFaillock)
			v1SysGroup.POST("/security/faillock/:username/reset", v1.PostSecurityFaillockReset)
			v1SysGroup.GET("/security/auth-events", v1.GetSecurityAuthEvents)
			v1SysGroup.GET("/security/firewall", v1.GetSecurityFirewall)
			v1SysGroup.PUT("/security/firewall", v1.PutSecurityFirewall)
			v1SysGroup.POST("/security/firewall/confirm", v1.PostSecurityFirewallConfirm)
			v1SysGroup.POST("/security/firewall/rollback", v1.PostSecurityFirewallRollback)
			// v1SysGroup.GET("/config", v1.GetSystemConfig) //delete
			// v1SysGroup.POST("/config", v1.PostSetSystemConfig)
			v1SysGroup.GET("/logs", v1.GetCasaOSErrorLogs) // error/logs
			// v1SysGroup.GET("/widget/config", v1.GetWidgetConfig)//delete
			// v1SysGroup.POST("/widget/config", v1.PostSetWidgetConfig)//delete

			v1SysGroup.POST("/stop", v1.PostKillCasaOS)

			v1SysGroup.GET("/utilization", v1.GetSystemUtilization)
			v1SysGroup.GET("/utilization/stream", v1.GetSystemUtilizationStream)
			// v1SysGroup.GET("/cpu", v1.GetSystemCupInfo)
			// v1SysGroup.GET("/mem", v1.GetSystemMemInfo)
			// v1SysGroup.GET("/disk", v1.GetSystemDiskInfo)
			// v1SysGroup.GET("/network", v1.GetSystemNetInfo)

			v1SysGroup.GET("/server-info", nil)
			v1SysGroup.PUT("/server-info", nil)
			// v1SysGroup.GET("/port", v1.GetCasaOSPort)
			// v1SysGroup.PUT("/port", v1.PutCasaOSPort)
			v1SysGroup.GET("/proxy", v1.GetSystemProxy)
			v1SysGroup.PUT("/state/:state", v1.PutSystemState)
			v1SysGroup.GET("/entry", v1.GetSystemEntry)
			v1SysGroup.GET("/network-config", v1.GetSystemNetworkConfig)
			v1SysGroup.PUT("/network-config", v1.PutSystemNetworkConfig)
			v1SysGroup.GET("/routes", v1.GetSystemRoutes)
			v1SysGroup.POST("/routes", v1.PostSystemRoute)
			v1SysGroup.PUT("/routes", v1.PutSystemRoute)
			v1SysGroup.DELETE("/routes", v1.DeleteSystemRoute)
			v1SysGroup.GET("/network/vlans", v1.GetSystemVlans)
			v1SysGroup.POST("/network/vlans", v1.PostSystemVlan)
			v1SysGroup.PUT("/network/vlans/:name", v1.PutSystemVlan)
			v1SysGroup.DELETE("/network/vlans/:name", v1.DeleteSystemVlan)
			v1SysGroup.GET("/network-features", v1.GetSystemNetworkFeatures)
			v1SysGroup.PUT("/network-features", v1.PutSystemNetworkFeatures)
			v1SysGroup.GET("/zerotier", v1.GetSystemZeroTier)
			v1SysGroup.POST("/zerotier/install", v1.PostSystemZeroTierInstall)
			v1SysGroup.PUT("/zerotier/service", v1.PutSystemZeroTierService)
			v1SysGroup.POST("/zerotier/network", v1.PostSystemZeroTierJoin)
			v1SysGroup.DELETE("/zerotier/network/:id", v1.DeleteSystemZeroTierLeave)
		}
		v1PortGroup := v1Group.Group("/port")
		v1PortGroup.Use()
		{
			v1PortGroup.GET("/", v1.GetPort)              // app/port
			v1PortGroup.GET("/state/:port", v1.PortCheck) // app/check/:port
		}
		v1FileGroup := v1Group.Group("/file")
		v1FileGroup.Use()
		{
			v1FileGroup.GET("", v1.GetDownloadSingleFile) // download/:path
			v1FileGroup.POST("", v1.PostCreateFile)
			v1FileGroup.PUT("", v1.PutFileContent)
			v1FileGroup.PUT("/name", v1.RenamePath)
			// file/rename
			v1FileGroup.GET("/content", v1.GetFilerContent) // file/read

			// File uploads need to be handled separately, and will not be modified here
			// v1FileGroup.POST("/upload", v1.PostFileUpload)
			v1FileGroup.POST("/upload", v1.PostFileUpload)
			v1FileGroup.GET("/upload", v1.GetFileUpload)
			// v1FileGroup.GET("/download", v1.UserFileDownloadCommonService)
			v1FileGroup.GET("/ws", v1.ConnectWebSocket)
			v1FileGroup.GET("/peers", v1.GetPeers)
		}
		v1CloudGroup := v1Group.Group("/cloud")
		v1CloudGroup.Use()
		{
			v1CloudGroup.GET("", v1.ListStorages)
			v1CloudGroup.DELETE("", v1.UmountStorage)
		}
		v1DriverGroup := v1Group.Group("/driver")
		v1DriverGroup.Use()
		{
			v1DriverGroup.GET("", v1.ListDriverInfo)
		}

		v1FolderGroup := v1Group.Group("/folder")
		v1FolderGroup.Use()
		{
			v1FolderGroup.PUT("/name", v1.RenamePath)
			v1FolderGroup.GET("", v1.DirPath)   ///file/dirpath
			v1FolderGroup.POST("", v1.MkdirAll) ///file/mkdir
			v1FolderGroup.GET("/size", v1.GetSize)
			v1FolderGroup.GET("/count", v1.GetFileCount)
		}
		v1BatchGroup := v1Group.Group("/batch")
		v1BatchGroup.Use()
		{

			v1BatchGroup.DELETE("", v1.DeleteFile) // file/delete
			v1BatchGroup.DELETE("/:id/task", v1.DeleteOperateFileOrDir)
			v1BatchGroup.POST("/task", v1.PostOperateFileOrDir) // file/operate
			v1BatchGroup.GET("", v1.GetDownloadFile)
		}
		v1ImageGroup := v1Group.Group("/image")
		v1ImageGroup.Use()
		{
			v1ImageGroup.GET("", v1.GetFileImage)
		}
		v1SambaGroup := v1Group.Group("/samba")
		v1SambaGroup.Use()
		{
			v1SambaGroup.GET("/service/status", v1.GetSambaServiceStatus)
			v1SambaGroup.PUT("/service/config", v1.PutSambaServiceConfig)
			v1SambaGroup.GET("/users", v1.GetSambaUsers)
			v1SambaGroup.POST("/users", v1.PostSambaUserPassword)
			v1SambaGroup.DELETE("/users/:username", v1.DeleteSambaUser)

			v1ConnectionsGroup := v1SambaGroup.Group("/connections")
			v1ConnectionsGroup.Use()
			{
				v1ConnectionsGroup.GET("", v1.GetSambaConnectionsList)
				v1ConnectionsGroup.POST("", v1.PostSambaConnectionsCreate)
				v1ConnectionsGroup.DELETE("/:id", v1.DeleteSambaConnections)
			}
			v1SharesGroup := v1SambaGroup.Group("/shares")
			v1SharesGroup.Use()
			{
				v1SharesGroup.GET("", v1.GetSambaSharesList)
				v1SharesGroup.POST("", v1.PostSambaSharesCreate)
				v1SharesGroup.PUT("/:id", v1.PutSambaShareUpdate)
				v1SharesGroup.DELETE("/:id", v1.DeleteSambaShares)
				v1SharesGroup.GET("/status", v1.GetSambaStatus)
			}
		}
		v1NotifyGroup := v1Group.Group("/notify")
		v1NotifyGroup.Use()
		{
			v1NotifyGroup.POST("/:path", v1.PostNotifyMessage)
			// merge to system
			v1NotifyGroup.POST("/system_status", v1.PostSystemStatusNotify)
		}

		v1OtherGroup := v1Group.Group("/other")
		v1OtherGroup.Use()
		{
			v1OtherGroup.GET("/search", v1.GetSearchResult)
		}
		v1ZerotierGroup := v1Group.Group("/zt")
		v1ZerotierGroup.Use()
		{
			v1ZerotierGroup.Any("/*url", v1.ZerotierProxy)
		}
	}

	return e
}
