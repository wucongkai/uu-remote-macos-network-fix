//go:build !darwin && !windows

package updater

import "errors"

// CleanupPreviousUpdate is a no-op on non-desktop platforms.
func CleanupPreviousUpdate() {}

// ApplyDownloadedUpdate is not supported on non-desktop platforms.
func ApplyDownloadedUpdate(filePath, workDir string, currentPID int, onBeforeExit func()) error {
	return errors.New("当前平台暂不支持自动安装更新，请前往下载页手动更新")
}
