package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/wucongkai/uu-remote-macos-network-fix/desktop/internal/autostart"
	"github.com/wucongkai/uu-remote-macos-network-fix/desktop/internal/config"
	"github.com/wucongkai/uu-remote-macos-network-fix/desktop/internal/logger"
	"github.com/wucongkai/uu-remote-macos-network-fix/desktop/internal/proxy"
	"github.com/wucongkai/uu-remote-macos-network-fix/desktop/internal/tray"
	"github.com/wucongkai/uu-remote-macos-network-fix/desktop/internal/updater"
)

// AppState is the full snapshot exposed to the frontend UI.
type AppState struct {
	Version       string               `json:"version"`
	Running       bool                 `json:"running"`
	Port          int                  `json:"port"`
	ListenAddr    string               `json:"listenAddr"`
	ActiveConns   int64                `json:"activeConns"`
	TotalConns    int64                `json:"totalConns"`
	AutoStartCore bool                 `json:"autoStartCore"`
	EnableP2P     bool                 `json:"enableP2P"`
	LoginStart    bool                 `json:"loginStart"`
	LogDir        string               `json:"logDir"`
	Platform      string               `json:"platform"`
	LastError     string               `json:"lastError"`
	Update        *updater.CheckResult `json:"update,omitempty"`
}

// App binds backend proxy control, connectivity testing, logs, and settings to Wails.
type App struct {
	ctx       context.Context
	mu        sync.Mutex
	version   string
	cfg       config.Config
	log       *logger.Logger
	server    *proxy.Server
	updater   *updater.Checker
	update    *updater.CheckResult
	updating  atomic.Bool
	lastError string
}

// NewApp initializes the application controller and proxy core.
func NewApp(version string) *App {
	cfg := config.Load()
	logDir := ""
	if cfgDir, err := config.Dir(); err == nil {
		logDir = filepath.Join(cfgDir, "logs")
	}
	l := logger.New(logDir)
	srv := proxy.NewServer(l)
	srv.SetEnableP2P(cfg.EnableP2P)

	app := &App{
		version: updater.NormalizeVersion(version),
		cfg:     cfg,
		log:     l,
		server:  srv,
		updater: updater.NewChecker(goruntime.GOOS),
	}
	srv.SetStatsHook(func() {
		app.emitState()
	})
	l.SetListener(func(entry logger.Entry) {
		app.mu.Lock()
		ctx := app.ctx
		app.mu.Unlock()
		if ctx != nil {
			runtime.EventsEmit(ctx, "log:entry", entry)
		}
	})
	return app
}

func (a *App) startup(ctx context.Context) {
	updater.CleanupPreviousUpdate()

	a.mu.Lock()
	a.ctx = ctx
	autoStartCore := a.cfg.AutoStartCore
	port := a.cfg.Port
	loginInit := a.cfg.LoginStartInitialized
	a.mu.Unlock()

	tray.Start(tray.Callbacks{
		OnShow:        a.ShowWindow,
		OnToggleProxy: a.ToggleProxy,
		OnQuit:        a.QuitApp,
	})

	a.log.Info("应用已启动（平台: %s/%s）", goruntime.GOOS, goruntime.GOARCH)
	if !loginInit {
		if !autostart.IsEnabled() {
			if err := autostart.Set(true); err != nil {
				a.log.Warn("首次默认启用开机自启失败: %v", err)
			} else {
				a.log.Info("已默认启用开机自动启动")
			}
		}
		if autostart.IsEnabled() {
			a.mu.Lock()
			a.cfg.LoginStartInitialized = true
			_ = config.Save(a.cfg)
			a.mu.Unlock()
		}
	}
	if autoStartCore {
		if err := a.StartProxy(port); err != nil {
			a.log.Error("自动启动代理失败: %v", err)
		}
	}
	a.emitState()
	go a.checkUpdatesSilently(ctx)
}

func (a *App) checkUpdatesSilently(ctx context.Context) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}

	reqCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	res, err := a.updater.Check(reqCtx, a.version)
	if err != nil {
		a.log.Info("启动自动检查更新未完成（已忽略）: %v", err)
		return
	}
	a.mu.Lock()
	copyRes := res
	a.update = &copyRes
	a.mu.Unlock()
	if res.HasUpdate {
		a.log.Info("检测到新版本：%s（当前 %s）", res.LatestVersion, res.CurrentVersion)
	}
	a.emitState()
}

func (a *App) shutdown(ctx context.Context) {
	tray.Stop()
	_ = a.server.Stop()
}

// ShowWindow restores and focuses the main window from background/tray.
func (a *App) ShowWindow() {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return
	}
	tray.Activate()
	// On Windows, WindowShow restores and focuses on the Wails UI thread.
	if goruntime.GOOS != "windows" {
		runtime.WindowUnminimise(ctx)
	}
	runtime.WindowShow(ctx)
}

// ToggleProxy starts or stops the local proxy from the tray menu.
func (a *App) ToggleProxy() {
	if a.server.Stats().Running {
		_ = a.StopProxy()
		return
	}
	a.mu.Lock()
	port := a.cfg.Port
	a.mu.Unlock()
	if err := a.StartProxy(port); err != nil {
		a.log.Error("托盘启动代理失败: %v", err)
	}
}

// QuitApp terminates the background proxy and exits the application cleanly.
func (a *App) QuitApp() {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	tray.Stop()
	if ctx != nil {
		runtime.Quit(ctx)
	}
}

func (a *App) emitState() {
	state := a.GetState()
	tray.UpdateStatus(state.Running, state.ListenAddr)
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		runtime.EventsEmit(ctx, "state:changed", state)
	}
}

// GetState returns the current proxy state and user settings.
func (a *App) GetState() AppState {
	stats := a.server.Stats()
	a.mu.Lock()
	cfg := a.cfg
	lastErr := a.lastError
	var updateCopy *updater.CheckResult
	if a.update != nil {
		u := *a.update
		updateCopy = &u
	}
	a.mu.Unlock()

	port := cfg.Port
	if stats.Running && stats.Port > 0 {
		port = stats.Port
	}
	return AppState{
		Version:       a.version,
		Running:       stats.Running,
		Port:          port,
		ListenAddr:    fmt.Sprintf("127.0.0.1:%d", port),
		ActiveConns:   stats.ActiveConns,
		TotalConns:    stats.TotalConns,
		AutoStartCore: cfg.AutoStartCore,
		EnableP2P:     stats.EnableP2P,
		LoginStart:    autostart.IsEnabled(),
		LogDir:        a.log.LogDir(),
		Platform:      goruntime.GOOS,
		LastError:     lastErr,
		Update:        updateCopy,
	}
}

// StartProxy starts the local SOCKS5/HTTP proxy on the specified port.
func (a *App) StartProxy(port int) error {
	if port < 1024 || port > 65535 {
		return fmt.Errorf("端口号必须在 1024 到 65535 之间")
	}

	a.mu.Lock()
	a.cfg.Port = port
	_ = config.Save(a.cfg)
	a.mu.Unlock()

	if err := a.server.Start(port); err != nil {
		a.mu.Lock()
		a.lastError = err.Error()
		a.mu.Unlock()
		a.emitState()
		return err
	}

	a.mu.Lock()
	a.lastError = ""
	a.mu.Unlock()
	a.emitState()
	return nil
}

// StopProxy stops the running proxy server.
func (a *App) StopProxy() error {
	err := a.server.Stop()
	a.mu.Lock()
	if err != nil {
		a.lastError = err.Error()
	} else {
		a.lastError = ""
	}
	a.mu.Unlock()
	a.emitState()
	return err
}

// SavePort updates the configured port and restarts the proxy if it is currently running.
func (a *App) SavePort(port int) error {
	if port < 1024 || port > 65535 {
		return fmt.Errorf("端口号必须在 1024 到 65535 之间")
	}
	wasRunning := a.server.Stats().Running
	if wasRunning {
		_ = a.server.Stop()
	}

	a.mu.Lock()
	a.cfg.Port = port
	err := config.Save(a.cfg)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	a.log.Info("已更新监听端口为 %d", port)

	if wasRunning {
		return a.StartProxy(port)
	}
	a.emitState()
	return nil
}

// SetAutoStartCore toggles whether the proxy starts automatically when the app launches.
func (a *App) SetAutoStartCore(enabled bool) error {
	a.mu.Lock()
	a.cfg.AutoStartCore = enabled
	err := config.Save(a.cfg)
	a.mu.Unlock()
	if err == nil {
		a.emitState()
	}
	return err
}

// SetEnableP2P toggles opt-in SOCKS5 UDP / P2P forwarding at runtime and persists the preference.
func (a *App) SetEnableP2P(enabled bool) error {
	a.mu.Lock()
	next := a.cfg
	next.EnableP2P = enabled
	if err := config.Save(next); err != nil {
		a.mu.Unlock()
		a.log.Warn("保存 SOCKS5 UDP / P2P 模式设置失败: %v", err)
		return err
	}
	a.cfg = next
	a.mu.Unlock()

	// Call SetEnableP2P outside a.mu because its stats hook synchronously invokes emitState -> GetState (which locks a.mu).
	a.server.SetEnableP2P(enabled)
	if enabled {
		a.log.Info("已开启 SOCKS5 UDP / P2P 转发模式（允许 UDP 与局域网/公网 P2P 端口）")
	} else {
		a.log.Info("已关闭 SOCKS5 UDP / P2P 转发模式（恢复仅 TCP 443 严格模式）")
	}
	return nil
}

// SetLoginStart toggles OS login auto-start (macOS LaunchAgents / Windows HKCU Run).
func (a *App) SetLoginStart(enabled bool) error {
	if err := autostart.Set(enabled); err != nil {
		a.log.Warn("设置开机自启失败: %v", err)
		return err
	}
	a.mu.Lock()
	if !a.cfg.LoginStartInitialized {
		a.cfg.LoginStartInitialized = true
		_ = config.Save(a.cfg)
	}
	a.mu.Unlock()
	if enabled {
		a.log.Info("已启用开机自动启动")
	} else {
		a.log.Info("已关闭开机自动启动")
	}
	a.emitState()
	return nil
}

// TestConnectivity probes https://api.nrd.nie.163.com/ through the local SOCKS5 proxy.
func (a *App) TestConnectivity() proxy.ConnectivityResult {
	stats := a.server.Stats()
	if !stats.Running {
		return proxy.ConnectivityResult{
			OK:      false,
			Target:  "https://api.nrd.nie.163.com/",
			Message: "代理尚未启动，请先点击“启动代理”后再测试。",
		}
	}

	a.log.Info("开始通过 127.0.0.1:%d 检测 UU 服务器连通性...", stats.Port)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res := proxy.TestConnectivity(ctx, stats.Port)
	if res.OK {
		a.log.Info("连通性检测通过：%s", res.Message)
	} else {
		a.log.Warn("连通性检测失败：%s", res.Message)
	}
	return res
}

// CheckForUpdates manually checks GitHub Releases for a newer desktop version.
func (a *App) CheckForUpdates() updater.CheckResult {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	res, err := a.updater.Check(ctx, a.version)
	if err != nil {
		a.log.Warn("检查更新失败: %v", err)
		return res
	}
	a.mu.Lock()
	copyRes := res
	a.update = &copyRes
	a.mu.Unlock()
	a.log.Info("检查更新：%s", res.Message)
	a.emitState()
	return res
}

// OpenUpdateURL opens the verified GitHub Release or download page in the default browser.
func (a *App) OpenUpdateURL(targetURL string) error {
	dest := a.updater.ReleasesPageURL()
	if updater.IsSafeReleaseURL(targetURL) {
		dest = targetURL
	}
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		runtime.BrowserOpenURL(ctx, dest)
		return nil
	}
	return fmt.Errorf("应用上下文尚未就绪")
}

func (a *App) emitUpdateProgress(p updater.Progress) {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		runtime.EventsEmit(ctx, "update:progress", p)
	}
}

// InstallUpdate downloads the latest verified release package, verifies its SHA256 digest,
// replaces the running app bundle/executable, and restarts into the new version.
func (a *App) InstallUpdate() error {
	if !a.updating.CompareAndSwap(false, true) {
		return fmt.Errorf("更新正在进行中，请稍候")
	}
	defer a.updating.Store(false)

	a.mu.Lock()
	var cached *updater.CheckResult
	if a.update != nil {
		u := *a.update
		cached = &u
	}
	ctx := a.ctx
	a.mu.Unlock()

	var info updater.CheckResult
	if cached != nil && cached.Checked && cached.HasUpdate {
		info = *cached
	} else {
		a.emitUpdateProgress(updater.Progress{Stage: "checking", Message: "正在检查最新版本..."})
		chkCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		res, err := a.updater.Check(chkCtx, a.version)
		cancel()
		if err != nil {
			a.emitUpdateProgress(updater.Progress{Stage: "error", Message: res.Message})
			return fmt.Errorf("%s", res.Message)
		}
		a.mu.Lock()
		copyRes := res
		a.update = &copyRes
		a.mu.Unlock()
		a.emitState()
		info = res
	}

	if !info.HasUpdate {
		a.emitUpdateProgress(updater.Progress{Stage: "uptodate", Message: info.Message})
		return fmt.Errorf("%s", info.Message)
	}
	if !info.CanAutoInstall {
		msg := "当前环境不支持自动覆盖安装，请点击手动下载更新"
		a.emitUpdateProgress(updater.Progress{Stage: "error", Message: msg})
		return fmt.Errorf("%s", msg)
	}

	a.log.Info("开始下载并校验更新 %s (%s)...", info.LatestVersion, info.AssetName)
	dlCtx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	filePath, workDir, err := a.updater.DownloadAndVerify(dlCtx, info, a.emitUpdateProgress)
	if err != nil {
		a.log.Warn("下载或校验更新失败: %v", err)
		a.emitUpdateProgress(updater.Progress{Stage: "error", Message: err.Error()})
		return err
	}

	a.emitUpdateProgress(updater.Progress{Stage: "installing", Percent: 100, Message: "SHA256 校验通过，正在替换并重启..."})
	a.log.Info("SHA256 校验通过，开始替换并重启至 %s", info.LatestVersion)

	if err := updater.ApplyDownloadedUpdate(filePath, workDir, os.Getpid(), func() {
		tray.Stop()
		_ = a.server.Stop()
	}); err != nil {
		_ = os.RemoveAll(workDir)
		a.log.Warn("自动安装更新失败: %v", err)
		a.emitUpdateProgress(updater.Progress{Stage: "error", Message: err.Error()})
		return err
	}

	a.emitUpdateProgress(updater.Progress{Stage: "restarting", Percent: 100, Message: "更新已就绪，正在重启应用..."})
	if ctx != nil {
		go func() {
			time.Sleep(150 * time.Millisecond)
			runtime.Quit(ctx)
		}()
	}
	return nil
}

// GetLogs returns all buffered log entries.
func (a *App) GetLogs() []logger.Entry {
	return a.log.Entries()
}

// ClearLogs clears the in-memory log buffer displayed in the UI.
func (a *App) ClearLogs() {
	a.log.Clear()
}

// OpenLogDir opens the log folder in Finder (macOS) or Explorer (Windows).
func (a *App) OpenLogDir() error {
	dir := a.log.LogDir()
	if dir == "" {
		return fmt.Errorf("未配置日志目录")
	}
	switch goruntime.GOOS {
	case "darwin":
		return exec.Command("open", dir).Start()
	case "windows":
		return exec.Command("explorer", dir).Start()
	default:
		return exec.Command("xdg-open", dir).Start()
	}
}

// OpenUURemote tries to launch the NetEase UU Remote client on macOS or Windows.
func (a *App) OpenUURemote() error {
	switch goruntime.GOOS {
	case "darwin":
		bundleIDs := []string{"com.netease.uuremote", "com.netease.gameviewer"}
		for _, id := range bundleIDs {
			if err := exec.Command("open", "-b", id).Run(); err == nil {
				a.log.Info("已打开应用：%s", id)
				return nil
			}
		}
		appNames := []string{"UURemote", "UU远程", "UU 远程", "UU Remote", "GameViewer"}
		for _, name := range appNames {
			if err := exec.Command("open", "-a", name).Run(); err == nil {
				a.log.Info("已打开应用：%s", name)
				return nil
			}
		}
		return fmt.Errorf("未在“应用程序”中找到 UU 远程，请手动打开")
	case "windows":
		baseDirs := []string{
			os.Getenv("ProgramFiles(x86)"),
			os.Getenv("ProgramFiles"),
			os.Getenv("LocalAppData"),
		}
		relPaths := [][]string{
			{"NetEase", "UURemote", "UURemote.exe"},
			{"NetEase", "UU远程", "UURemote.exe"},
			{"Netease", "GameViewer", "GameViewer.exe"},
		}
		for _, base := range baseDirs {
			if base == "" {
				continue
			}
			for _, rel := range relPaths {
				p := filepath.Join(append([]string{base}, rel...)...)
				if _, err := os.Stat(p); err == nil {
					if err := exec.Command(p).Start(); err == nil {
						a.log.Info("已打开 UU 远程：%s", p)
						return nil
					}
				}
			}
		}
		return fmt.Errorf("未自动检测到 UU 远程安装路径，请从桌面或开始菜单手动打开")
	default:
		return fmt.Errorf("请手动打开 UU 远程客户端")
	}
}
