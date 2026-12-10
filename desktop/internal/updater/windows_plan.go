package updater

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	windowsOldTempPrefix = "uu-hdu-fix-old-"
	windowsNewTempPrefix = "uu-hdu-fix-new-"
)

type windowsUpdatePaths struct {
	StagedPath string
	BackupPath string
	InTemp     bool
}

// windowsVolumeName extracts a normalized Windows drive (e.g. "C:") or UNC share
// (e.g. "\\server\share") regardless of the host OS running the code/tests.
func windowsVolumeName(p string) string {
	p = strings.TrimSpace(p)
	if len(p) >= 2 && p[1] == ':' {
		drive := p[0]
		if (drive >= 'a' && drive <= 'z') || (drive >= 'A' && drive <= 'Z') {
			return strings.ToUpper(p[:2])
		}
	}
	norm := strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(norm, `\\`) {
		rest := strings.TrimPrefix(norm, `\\`)
		parts := strings.Split(rest, `\`)
		if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return `\\` + strings.ToLower(parts[0]) + `\` + strings.ToLower(parts[1])
		}
	}
	return ""
}

func sameWindowsVolume(a, b string) bool {
	va := windowsVolumeName(a)
	vb := windowsVolumeName(b)
	return va != "" && va == vb
}

func joinWindowsAware(dir, name string) string {
	if strings.Contains(dir, `\`) {
		return strings.TrimRight(dir, `\`) + `\` + name
	}
	return filepath.Join(dir, name)
}

// planWindowsUpdatePaths keeps temporary .new/.old files inside tempDir whenever exePath
// and tempDir live on the same Windows volume so the user's Desktop/install folder never
// displays transient update files. Cross-volume installs fall back to sibling files.
func planWindowsUpdatePaths(exePath, tempDir string, pid int) windowsUpdatePaths {
	if pid <= 0 {
		pid = 1
	}
	if tempDir != "" && sameWindowsVolume(exePath, tempDir) {
		return windowsUpdatePaths{
			StagedPath: joinWindowsAware(tempDir, fmt.Sprintf("%s%d.exe", windowsNewTempPrefix, pid)),
			BackupPath: joinWindowsAware(tempDir, fmt.Sprintf("%s%d.exe", windowsOldTempPrefix, pid)),
			InTemp:     true,
		}
	}
	return windowsUpdatePaths{
		StagedPath: exePath + ".new",
		BackupPath: exePath + ".old",
		InTemp:     false,
	}
}

// buildWindowsRelaunchCmdLine builds a raw cmd.exe command line (passed via SysProcAttr.CmdLine
// to avoid EscapeArg quote mangling). Dynamic values are injected via environment variables:
// UU_OLD_PID, UU_OLD_EXE, UU_RELAUNCH_EXE.
func buildWindowsRelaunchCmdLine(pid int) string {
	if pid > 0 {
		return `cmd.exe /C "for /L %i in (1,1,20) do (tasklist /FI "PID eq %UU_OLD_PID%" /FO CSV /NH 2>nul | find "%UU_OLD_PID%" >nul && ping -n 2 127.0.0.1 >nul) & del /f /q /a "%UU_OLD_EXE%" >nul 2>&1 & start "" "%UU_RELAUNCH_EXE%""`
	}
	return `cmd.exe /C "ping -n 3 127.0.0.1 >nul & del /f /q /a "%UU_OLD_EXE%" >nul 2>&1 & start "" "%UU_RELAUNCH_EXE%""`
}

func isWindowsTempUpdateFile(name string) bool {
	lower := strings.ToLower(name)
	if !strings.HasSuffix(lower, ".exe") {
		return false
	}
	return strings.HasPrefix(lower, windowsOldTempPrefix) || strings.HasPrefix(lower, windowsNewTempPrefix)
}

// collectWindowsCleanupTargets returns sibling .old/.new leftovers plus any updater temp files in tempDir.
func collectWindowsCleanupTargets(exePath, tempDir string) []string {
	seen := make(map[string]struct{})
	var targets []string
	add := func(p string) {
		if p == "" {
			return
		}
		key := strings.ToLower(p)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		targets = append(targets, p)
	}

	if exePath != "" {
		add(exePath + ".old")
		add(exePath + ".new")
	}
	if tempDir != "" {
		if entries, err := os.ReadDir(tempDir); err == nil {
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				if isWindowsTempUpdateFile(entry.Name()) {
					add(filepath.Join(tempDir, entry.Name()))
				}
			}
		}
	}
	return targets
}

// cleanupFilesWithRetry attempts to remove each path across multiple retries to ride out
// transient handle locks (exiting process, WebView2, antivirus, Explorer). Any path still
// locked after all attempts is passed to onStillLocked (e.g. MoveFileExW delete-on-reboot).
func cleanupFilesWithRetry(
	paths []string,
	attempts int,
	interval time.Duration,
	removeFn func(string) error,
	onStillLocked func(string),
) int {
	if attempts < 1 {
		attempts = 1
	}
	if removeFn == nil {
		removeFn = os.Remove
	}

	pending := append([]string(nil), paths...)
	removed := 0

	for attempt := 0; attempt < attempts && len(pending) > 0; attempt++ {
		next := pending[:0]
		for _, p := range pending {
			err := removeFn(p)
			if err == nil {
				removed++
				continue
			}
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			next = append(next, p)
		}
		pending = next
		if len(pending) > 0 && attempt+1 < attempts && interval > 0 {
			time.Sleep(interval)
		}
	}

	if onStillLocked != nil {
		for _, p := range pending {
			onStillLocked(p)
		}
	}
	return removed
}
