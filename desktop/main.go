package main

import (
	"embed"
	"encoding/json"
	"log"
	"strings"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/wucongkai/uu-remote-macos-network-fix/desktop/internal/updater"
)

//go:embed all:frontend
var assets embed.FS

//go:embed wails.json
var wailsConfigRaw []byte

// appVersion can optionally be overridden at build time via -ldflags "-X main.appVersion=...".
var appVersion string

func resolveAppVersion() string {
	if v := strings.TrimSpace(appVersion); v != "" {
		return updater.NormalizeVersion(v)
	}
	var meta struct {
		Info struct {
			ProductVersion string `json:"productVersion"`
		} `json:"info"`
	}
	if err := json.Unmarshal(wailsConfigRaw, &meta); err == nil && strings.TrimSpace(meta.Info.ProductVersion) != "" {
		return updater.NormalizeVersion(meta.Info.ProductVersion)
	}
	return "v0.0.0"
}

func main() {
	version := resolveAppVersion()
	app := NewApp(version)

	err := wails.Run(&options.App{
		Title:             "UU 连接助手",
		Width:             560,
		Height:            495,
		MinWidth:          520,
		MinHeight:         480,
		HideWindowOnClose: true,
		BackgroundColour:  &options.RGBA{R: 245, G: 245, B: 247, A: 1},
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "io.github.wucongkai.uuhduproxy",
			OnSecondInstanceLaunch: func(secondInstanceData options.SecondInstanceData) {
				app.ShowWindow()
			},
		},
		OnStartup:  app.startup,
		OnShutdown: app.shutdown,
		Bind: []interface{}{
			app,
		},
		Mac: &mac.Options{
			TitleBar:             mac.TitleBarDefault(),
			Appearance:           mac.DefaultAppearance,
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			About: &mac.AboutInfo{
				Title:   "UU 连接助手 " + version,
				Message: "为杭州电子科技大学（HDU）校园网提供稳定的本机连接适配\n\n仅在本地 127.0.0.1 监听，保持端到端 TLS 加密与证书校验。",
			},
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			Theme:                windows.SystemDefault,
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
