package updater

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestWindowsVolumeNameAndSameVolume(t *testing.T) {
	cases := []struct {
		a, b string
		same bool
	}{
		{`C:\Users\kai\Desktop\UU-HDU-Fix.exe`, `c:\Users\kai\AppData\Local\Temp`, true},
		{`C:/Users/kai/Desktop/UU-HDU-Fix.exe`, `C:\Temp`, true},
		{`D:\Apps\UU-HDU-Fix.exe`, `C:\Users\kai\AppData\Local\Temp`, false},
		{`\\Files\Share\UU-HDU-Fix.exe`, `\\files\share\tmp`, true},
		{`\\Files\ShareA\UU-HDU-Fix.exe`, `\\Files\ShareB\tmp`, false},
		{`/Applications/UU-HDU-Fix.app`, `/tmp`, false},
	}

	for _, tc := range cases {
		if got := sameWindowsVolume(tc.a, tc.b); got != tc.same {
			t.Errorf("sameWindowsVolume(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.same)
		}
	}
}

func TestPlanWindowsUpdatePaths(t *testing.T) {
	sameDrive := planWindowsUpdatePaths(
		`C:\Users\kai\Desktop\UU-HDU-Fix.exe`,
		`C:\Users\kai\AppData\Local\Temp`,
		4321,
	)
	if !sameDrive.InTemp {
		t.Fatal("expected same-drive update to stage and back up inside tempDir")
	}
	if sameDrive.StagedPath != `C:\Users\kai\AppData\Local\Temp\uu-hdu-fix-new-4321.exe` {
		t.Fatalf("unexpected staged path: %q", sameDrive.StagedPath)
	}
	if sameDrive.BackupPath != `C:\Users\kai\AppData\Local\Temp\uu-hdu-fix-old-4321.exe` {
		t.Fatalf("unexpected backup path: %q", sameDrive.BackupPath)
	}

	crossDrive := planWindowsUpdatePaths(
		`D:\Portable\UU-HDU-Fix.exe`,
		`C:\Users\kai\AppData\Local\Temp`,
		4321,
	)
	if crossDrive.InTemp {
		t.Fatal("expected cross-drive update to fall back to sibling directory")
	}
	if crossDrive.StagedPath != `D:\Portable\UU-HDU-Fix.exe.new` {
		t.Fatalf("unexpected cross-drive staged path: %q", crossDrive.StagedPath)
	}
	if crossDrive.BackupPath != `D:\Portable\UU-HDU-Fix.exe.old` {
		t.Fatalf("unexpected cross-drive backup path: %q", crossDrive.BackupPath)
	}

	zeroPID := planWindowsUpdatePaths(`C:\Apps\UU-HDU-Fix.exe`, `C:\Temp\`, 0)
	if zeroPID.BackupPath != `C:\Temp\uu-hdu-fix-old-1.exe` {
		t.Fatalf("expected non-positive PID to normalize to 1, got %q", zeroPID.BackupPath)
	}
}

func TestBuildWindowsRelaunchCmdLine(t *testing.T) {
	withPID := buildWindowsRelaunchCmdLine(12345)
	for _, want := range []string{
		`tasklist /FI "PID eq %UU_OLD_PID%"`,
		`del /f /q /a "%UU_OLD_EXE%"`,
		`start "" "%UU_RELAUNCH_EXE%"`,
	} {
		if !strings.Contains(withPID, want) {
			t.Fatalf("relaunch command %q missing %q", withPID, want)
		}
	}

	withoutPID := buildWindowsRelaunchCmdLine(0)
	if strings.Contains(withoutPID, "tasklist") {
		t.Fatalf("expected fallback command without tasklist when pid<=0, got %q", withoutPID)
	}
	if !strings.Contains(withoutPID, `del /f /q /a "%UU_OLD_EXE%"`) {
		t.Fatalf("expected fallback command to delete hidden/normal old exe, got %q", withoutPID)
	}
}

func TestCollectWindowsCleanupTargets(t *testing.T) {
	tmp := t.TempDir()
	oldTemp := filepath.Join(tmp, "uu-hdu-fix-old-1001.exe")
	newTemp := filepath.Join(tmp, "UU-HDU-FIX-NEW-1002.EXE")
	unrelated := filepath.Join(tmp, "other-app.exe")
	subDir := filepath.Join(tmp, "uu-hdu-fix-old-dir.exe")

	for _, f := range []string{oldTemp, newTemp, unrelated} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatalf("WriteFile(%q) failed: %v", f, err)
		}
	}
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("Mkdir failed: %v", err)
	}

	exePath := filepath.Join(tmp, "UU-HDU-Fix.exe")
	targets := collectWindowsCleanupTargets(exePath, tmp)

	for _, want := range []string{exePath + ".old", exePath + ".new", oldTemp, newTemp} {
		if !slices.Contains(targets, want) {
			t.Fatalf("expected cleanup target %q in %v", want, targets)
		}
	}
	for _, unwanted := range []string{unrelated, subDir} {
		if slices.Contains(targets, unwanted) {
			t.Fatalf("did not expect %q in cleanup targets %v", unwanted, targets)
		}
	}
}

func TestCleanupFilesWithRetry(t *testing.T) {
	errLocked := errors.New("sharing violation")
	attemptsByPath := make(map[string]int)
	var lockedFallback []string

	removed := cleanupFilesWithRetry(
		[]string{"transient.old", "missing.old", "stuck.old"},
		4,
		0,
		func(p string) error {
			attemptsByPath[p]++
			switch p {
			case "transient.old":
				if attemptsByPath[p] < 3 {
					return errLocked
				}
				return nil
			case "missing.old":
				return os.ErrNotExist
			case "stuck.old":
				return errLocked
			default:
				return nil
			}
		},
		func(p string) {
			lockedFallback = append(lockedFallback, p)
		},
	)

	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	if attemptsByPath["transient.old"] != 3 {
		t.Fatalf("transient.old attempts = %d, want 3", attemptsByPath["transient.old"])
	}
	if attemptsByPath["missing.old"] != 1 {
		t.Fatalf("missing.old attempts = %d, want 1", attemptsByPath["missing.old"])
	}
	if attemptsByPath["stuck.old"] != 4 {
		t.Fatalf("stuck.old attempts = %d, want 4", attemptsByPath["stuck.old"])
	}
	if !slices.Equal(lockedFallback, []string{"stuck.old"}) {
		t.Fatalf("lockedFallback = %v, want [stuck.old]", lockedFallback)
	}
}
