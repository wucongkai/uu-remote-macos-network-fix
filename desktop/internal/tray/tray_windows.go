//go:build windows

package tray

import (
	_ "embed"
	"fmt"
	"runtime"
	"sync"

	"github.com/energye/systray"
)

//go:embed tray_windows.ico
var windowsTrayIcon []byte

var (
	mu           sync.Mutex
	started      bool
	ready        bool
	statusItem   *systray.MenuItem
	toggleItem   *systray.MenuItem
	lastRunning  bool
	lastAddr     string
	winCallbacks Callbacks
)

// Start launches the Windows system tray icon on its own message-loop goroutine.
func Start(cb Callbacks) {
	mu.Lock()
	if started {
		mu.Unlock()
		return
	}
	started = true
	winCallbacks = cb
	mu.Unlock()

	go func() {
		// Win32 delivers tray messages to the thread that created its window.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		systray.Run(onReady, onExit)
	}()
}

func onReady() {
	if len(windowsTrayIcon) > 0 {
		systray.SetIcon(windowsTrayIcon)
	}
	systray.SetTitle("UU 连接助手")
	systray.SetTooltip("UU 连接助手 - 后台运行中")

	systray.SetOnClick(func(menu systray.IMenu) {
		mu.Lock()
		fn := winCallbacks.OnShow
		mu.Unlock()
		if fn != nil {
			fn()
		}
	})
	systray.SetOnDClick(func(menu systray.IMenu) {
		mu.Lock()
		fn := winCallbacks.OnShow
		mu.Unlock()
		if fn != nil {
			fn()
		}
	})
	systray.SetOnRClick(func(menu systray.IMenu) {
		_ = menu.ShowMenu()
	})

	mShow := systray.AddMenuItem("显示主窗口", "打开 UU 连接助手主窗口")
	mShow.Click(func() {
		mu.Lock()
		fn := winCallbacks.OnShow
		mu.Unlock()
		if fn != nil {
			fn()
		}
	})

	systray.AddSeparator()

	mStatus := systray.AddMenuItem("适配服务：准备中", "当前本机代理状态")
	mStatus.Disable()

	mToggle := systray.AddMenuItem("停止适配服务", "启动或停止本机适配服务")
	mToggle.Click(func() {
		mu.Lock()
		fn := winCallbacks.OnToggleProxy
		mu.Unlock()
		if fn != nil {
			fn()
		}
	})

	systray.AddSeparator()

	mQuit := systray.AddMenuItem("退出 UU 连接助手", "停止服务并彻底退出程序")
	mQuit.Click(func() {
		mu.Lock()
		fn := winCallbacks.OnQuit
		mu.Unlock()
		if fn != nil {
			fn()
		}
	})

	mu.Lock()
	statusItem = mStatus
	toggleItem = mToggle
	ready = true
	running := lastRunning
	addr := lastAddr
	mu.Unlock()

	if addr != "" {
		UpdateStatus(running, addr)
	}
}

func onExit() {}

// UpdateStatus refreshes the Windows tray tooltip and menu items.
func UpdateStatus(running bool, addr string) {
	mu.Lock()
	lastRunning = running
	lastAddr = addr
	isReady := ready
	sItem := statusItem
	tItem := toggleItem
	mu.Unlock()

	if !isReady || sItem == nil || tItem == nil {
		return
	}

	if running {
		sItem.SetTitle(fmt.Sprintf("适配服务运行中 (%s)", addr))
		tItem.SetTitle("停止适配服务")
		systray.SetTooltip(fmt.Sprintf("UU 连接助手 - 运行中 (%s)", addr))
	} else {
		sItem.SetTitle("适配服务：已停止")
		tItem.SetTitle("启动适配服务")
		systray.SetTooltip("UU 连接助手 - 已停止")
	}
}

// Activate is a no-op on Windows because Wails WindowShow handles activation.
func Activate() {}

// Stop closes the Windows system tray icon.
func Stop() {
	mu.Lock()
	isStarted := started
	started = false
	ready = false
	mu.Unlock()
	if isStarted {
		systray.Quit()
	}
}
