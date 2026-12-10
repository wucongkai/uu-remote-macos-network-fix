//go:build darwin

package updater

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// CleanupPreviousUpdate is a no-op on macOS (the helper cleans up immediately after replacing the .app).
func CleanupPreviousUpdate() {}

// ResolveAppBundlePath locates the enclosing writable .app bundle for exePath.
func ResolveAppBundlePath(exePath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(exePath)
	if err != nil {
		return "", fmt.Errorf("无法定位当前应用路径: %w", err)
	}
	// Expected layout: /Applications/UU-HDU-Fix.app/Contents/MacOS/UU-HDU-Fix
	macOSDir := filepath.Dir(resolved)
	contentsDir := filepath.Dir(macOSDir)
	appDir := filepath.Dir(contentsDir)
	if filepath.Base(macOSDir) != "MacOS" || filepath.Base(contentsDir) != "Contents" || !strings.HasSuffix(strings.ToLower(appDir), ".app") {
		return "", errors.New("当前并非从 .app 应用包运行，请前往下载页手动更新")
	}
	if strings.HasPrefix(appDir, "/Volumes/") {
		return "", errors.New("当前正在 DMG 磁盘镜像中运行，请先拖入“应用程序”后再使用自动更新")
	}
	if err := checkDirWritable(filepath.Dir(appDir)); err != nil {
		return "", fmt.Errorf("当前应用目录无写入权限（%s），请前往下载页手动更新", filepath.Dir(appDir))
	}
	return appDir, nil
}

func checkDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".uu-update-probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

// ApplyDownloadedUpdate unpacks the verified macOS .zip archive, prepares atomic .app replacement,
// calls onBeforeExit to release ports/tray, and spawns a detached helper to swap and relaunch the app.
func ApplyDownloadedUpdate(archivePath, workDir string, currentPID int, onBeforeExit func()) error {
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("获取当前程序路径失败: %w", err)
	}
	targetApp, err := ResolveAppBundlePath(exePath)
	if err != nil {
		return err
	}

	stageDir := filepath.Join(workDir, "extracted")
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return fmt.Errorf("创建解压目录失败: %w", err)
	}
	if out, err := exec.Command("ditto", "-xk", archivePath, stageDir).CombinedOutput(); err != nil {
		return fmt.Errorf("解压更新包失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	stagedApp, err := findExtractedApp(stageDir)
	if err != nil {
		return err
	}
	// Best-effort clear quarantine flags on the freshly extracted bundle.
	_ = exec.Command("xattr", "-cr", stagedApp).Run()

	if onBeforeExit != nil {
		onBeforeExit()
	}

	const script = `
pid="$1"
target="$2"
staged="$3"
workdir="$4"
i=0
while kill -0 "$pid" 2>/dev/null && [ "$i" -lt 60 ]; do
  sleep 0.2
  i=$((i + 1))
done
backup="${target}.old.$$"
rm -rf "$backup"
if mv "$target" "$backup"; then
  if mv "$staged" "$target"; then
    rm -rf "$backup"
    open -n "$target"
  else
    mv "$backup" "$target"
  fi
fi
rm -rf "$workdir"
`
	cmd := exec.Command("/bin/sh", "-c", script, "uu-updater", strconv.Itoa(currentPID), targetApp, stagedApp, workDir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("启动更新替换进程失败: %w", err)
	}
	return nil
}

func findExtractedApp(stageDir string) (string, error) {
	entries, err := os.ReadDir(stageDir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if entry.IsDir() && strings.HasSuffix(strings.ToLower(entry.Name()), ".app") {
			candidate := filepath.Join(stageDir, entry.Name())
			if st, err := os.Stat(filepath.Join(candidate, "Contents", "MacOS")); err == nil && st.IsDir() {
				return candidate, nil
			}
		}
	}
	return "", errors.New("更新包中未找到有效的 .app 应用包")
}
