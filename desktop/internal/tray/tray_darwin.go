//go:build darwin

package tray

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa

#include <stdlib.h>

void uuTrayStart(const void *iconBytes, int iconLen);
void uuTrayUpdate(const char *statusTitle, const char *toggleTitle);
void uuTrayActivateApp(void);
void uuTrayStop(void);
*/
import "C"

import (
	_ "embed"
	"fmt"
	"sync"
	"unsafe"
)

//go:embed tray_darwin_template.png
var darwinTemplateIcon []byte

var (
	cbMu      sync.RWMutex
	callbacks Callbacks
)

//export goTrayOnShow
func goTrayOnShow() {
	cbMu.RLock()
	fn := callbacks.OnShow
	cbMu.RUnlock()
	if fn != nil {
		go fn()
	}
}

//export goTrayOnToggle
func goTrayOnToggle() {
	cbMu.RLock()
	fn := callbacks.OnToggleProxy
	cbMu.RUnlock()
	if fn != nil {
		go fn()
	}
}

//export goTrayOnQuit
func goTrayOnQuit() {
	cbMu.RLock()
	fn := callbacks.OnQuit
	cbMu.RUnlock()
	if fn != nil {
		go fn()
	}
}

// Start creates the native macOS menu bar status item without overriding NSApp.delegate.
func Start(cb Callbacks) {
	cbMu.Lock()
	callbacks = cb
	cbMu.Unlock()

	if len(darwinTemplateIcon) > 0 {
		C.uuTrayStart(unsafe.Pointer(&darwinTemplateIcon[0]), C.int(len(darwinTemplateIcon)))
	} else {
		C.uuTrayStart(nil, 0)
	}
}

// UpdateStatus refreshes the status and toggle labels in the menu bar menu.
func UpdateStatus(running bool, addr string) {
	statusText := "适配服务：已停止"
	toggleText := "启动适配服务"
	if running {
		statusText = fmt.Sprintf("适配服务运行中 (%s)", addr)
		toggleText = "停止适配服务"
	}
	cStatus := C.CString(statusText)
	cToggle := C.CString(toggleText)
	defer C.free(unsafe.Pointer(cStatus))
	defer C.free(unsafe.Pointer(cToggle))
	C.uuTrayUpdate(cStatus, cToggle)
}

// Activate brings the macOS application back from hidden state to foreground.
func Activate() {
	C.uuTrayActivateApp()
}

// Stop removes the menu bar status item.
func Stop() {
	C.uuTrayStop()
}
