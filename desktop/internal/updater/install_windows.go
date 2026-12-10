//go:build windows

package updater

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// CleanupPreviousUpdate removes the .old executable left over from a prior Windows self-update.
func CleanupPreviousUpdate() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	_ = os.Remove(exe + ".old")
}

// ApplyDownloadedUpdate verifies the downloaded PE executable, swaps it into place on the same volume,
// calls onBeforeExit to release ports/tray, and schedules a delayed relaunch after the current process exits.
func ApplyDownloadedUpdate(newExePath, workDir string, currentPID int, onBeforeExit func()) error {
	_ = currentPID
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

	stagedPath := exePath + ".new"
	backupPath := exePath + ".old"

	if err := copyFile(newExePath, stagedPath, 0o755); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("当前目录无写入权限，请手动下载替换: %w", err)
	}

	if onBeforeExit != nil {
		onBeforeExit()
	}

	_ = os.Remove(backupPath)
	if err := os.Rename(exePath, backupPath); err != nil {
		_ = os.Remove(stagedPath)
		return fmt.Errorf("无法替换当前程序文件，请手动下载更新: %w", err)
	}
	if err := os.Rename(stagedPath, exePath); err != nil {
		_ = os.Rename(backupPath, exePath)
		_ = os.Remove(stagedPath)
		return fmt.Errorf("写入新版本失败，已自动回滚: %w", err)
	}

	_ = os.RemoveAll(workDir)

	// Wait briefly for the current process to release the single-instance lock before starting the new exe.
	cmd := exec.Command("cmd.exe", "/C", `ping -n 3 127.0.0.1 >nul & start "" "%UU_RELAUNCH_EXE%"`)
	cmd.Env = append(os.Environ(), "UU_RELAUNCH_EXE="+exePath)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("新版本已替换，但自动重启失败，请手动重新打开程序: %w", err)
	}
	return nil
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
