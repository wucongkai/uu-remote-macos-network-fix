//go:build windows

package updater

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

var (
	shell32DLL         = syscall.NewLazyDLL("shell32.dll")
	procSHChangeNotify = shell32DLL.NewProc("SHChangeNotify")
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	procMoveFileExW    = kernel32DLL.NewProc("MoveFileExW")
)

const (
	shcneUpdateItem   = 0x00002000
	shcneAssocChanged = 0x08000000
	shcnfIDList       = 0x0000
	shcnfPathW        = 0x0005
	shcnfFlush        = 0x1000

	movefileDelayUntilReboot = 0x00000004
)

// CleanupPreviousUpdate asynchronously cleans up leftover .old/.new binaries from prior
// Windows self-updates with retries, falls back to delete-on-reboot if still locked, and
// refreshes the Windows Explorer icon cache if any prior update artifact was cleaned.
func CleanupPreviousUpdate() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	tempDir := os.TempDir()

	go func() {
		targets := collectWindowsCleanupTargets(exe, tempDir)
		if len(targets) == 0 {
			return
		}
		removed := cleanupFilesWithRetry(targets, 20, 500*time.Millisecond, os.Remove, scheduleDeleteOnReboot)
		if removed > 0 {
			notifyWindowsShellIconUpdated(exe)
		}
	}()
}

// ApplyDownloadedUpdate verifies the downloaded PE executable, swaps it into place on the
// same volume (keeping temp files out of the user's Desktop when %TEMP% shares the same drive),
// refreshes Windows Shell icon cache, calls onBeforeExit to release ports/tray, and schedules
// a PID-aware cleanup + relaunch after the current process exits.
func ApplyDownloadedUpdate(newExePath, workDir string, currentPID int, onBeforeExit func()) error {
	if currentPID <= 0 {
		currentPID = os.Getpid()
	}
	if err := verifyWindowsPEHeader(newExePath); err != nil {
		return err
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取当前程序路径失败: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	plan := planWindowsUpdatePaths(exePath, os.TempDir(), currentPID)

	if err := copyFile(newExePath, plan.StagedPath, 0o755); err != nil {
		_ = os.Remove(plan.StagedPath)
		return fmt.Errorf("当前目录无写入权限，请手动下载替换: %w", err)
	}
	if !plan.InTemp {
		setFileHidden(plan.StagedPath)
	}

	_ = os.Remove(plan.BackupPath)
	if err := os.Rename(exePath, plan.BackupPath); err != nil {
		_ = os.Remove(plan.StagedPath)
		return fmt.Errorf("无法替换当前程序文件，请手动下载更新: %w", err)
	}
	if !plan.InTemp {
		setFileHidden(plan.BackupPath)
	}

	if err := os.Rename(plan.StagedPath, exePath); err != nil {
		_ = os.Rename(plan.BackupPath, exePath)
		if !plan.InTemp {
			clearFileHidden(exePath)
		}
		_ = os.Remove(plan.StagedPath)
		return fmt.Errorf("写入新版本失败，已自动回滚: %w", err)
	}
	if !plan.InTemp {
		clearFileHidden(exePath)
	} else {
		_ = os.Remove(exePath + ".old")
	}

	now := time.Now()
	_ = os.Chtimes(exePath, now, now)
	notifyWindowsShellIconUpdated(exePath)

	if onBeforeExit != nil {
		onBeforeExit()
	}

	_ = os.RemoveAll(workDir)

	// Wait for currentPID to exit before deleting the old binary and starting the new executable.
	cmd := exec.Command("cmd.exe")
	cmd.Env = append(
		os.Environ(),
		"UU_OLD_PID="+strconv.Itoa(currentPID),
		"UU_OLD_EXE="+plan.BackupPath,
		"UU_RELAUNCH_EXE="+exePath,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow: true,
		CmdLine:    buildWindowsRelaunchCmdLine(currentPID),
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("新版本已替换，但自动重启失败，请手动重新打开程序: %w", err)
	}
	return nil
}

func setFileHidden(path string) {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	attrs, err := syscall.GetFileAttributes(ptr)
	if err != nil {
		return
	}
	_ = syscall.SetFileAttributes(ptr, attrs|syscall.FILE_ATTRIBUTE_HIDDEN)
}

func clearFileHidden(path string) {
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	attrs, err := syscall.GetFileAttributes(ptr)
	if err != nil {
		return
	}
	_ = syscall.SetFileAttributes(ptr, attrs&^syscall.FILE_ATTRIBUTE_HIDDEN)
}

func scheduleDeleteOnReboot(path string) {
	if path == "" || procMoveFileExW.Find() != nil {
		return
	}
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	_, _, _ = procMoveFileExW.Call(
		uintptr(unsafe.Pointer(ptr)),
		0,
		uintptr(movefileDelayUntilReboot),
	)
}

func notifyWindowsShellIconUpdated(exePath string) {
	if procSHChangeNotify.Find() != nil {
		return
	}
	if exePath != "" {
		if ptr, err := syscall.UTF16PtrFromString(exePath); err == nil {
			_, _, _ = procSHChangeNotify.Call(
				uintptr(shcneUpdateItem),
				uintptr(shcnfPathW|shcnfFlush),
				uintptr(unsafe.Pointer(ptr)),
				0,
			)
		}
	}
	_, _, _ = procSHChangeNotify.Call(
		uintptr(shcneAssocChanged),
		uintptr(shcnfIDList|shcnfFlush),
		0,
		0,
	)
}

func verifyWindowsPEHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("读取更新文件失败: %w", err)
	}
	defer f.Close()
	var magic [2]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return errors.New("更新文件为空或已损坏")
	}
	if magic[0] != 'M' || magic[1] != 'Z' {
		return errors.New("下载的文件不是有效的 Windows 可执行程序")
	}
	return nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
