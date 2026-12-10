//go:build darwin

package updater

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveAppBundlePath(t *testing.T) {
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "UU-HDU-Fix.app", "Contents", "MacOS", "UU-HDU-Fix")
	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	if err := os.WriteFile(binPath, []byte("bin"), 0o755); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	got, err := ResolveAppBundlePath(binPath)
	if err != nil {
		t.Fatalf("expected valid .app path, got err: %v", err)
	}
	want, _ := filepath.EvalSymlinks(filepath.Join(tmp, "UU-HDU-Fix.app"))
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Plain binary outside .app should be rejected.
	plain := filepath.Join(tmp, "plain-bin")
	if err := os.WriteFile(plain, []byte("bin"), 0o755); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	if _, err := ResolveAppBundlePath(plain); err == nil {
		t.Fatal("expected non-.app binary to be rejected")
	}
}
