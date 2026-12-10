package config

import (
	"os"
	"path/filepath"
	"testing"
)

func useTempConfigEnv(t *testing.T) string {
	t.Helper()
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", tmp)
	t.Setenv("AppData", tmp)
	return tmp
}

func TestDefaultEnablesP2PAndAutoStart(t *testing.T) {
	cfg := Default()
	if cfg.Port != DefaultPort {
		t.Fatalf("expected default port %d, got %d", DefaultPort, cfg.Port)
	}
	if !cfg.AutoStartCore {
		t.Fatal("expected AutoStartCore=true by default")
	}
	if !cfg.EnableP2P {
		t.Fatal("expected EnableP2P=true by default")
	}
	if cfg.LoginStartInitialized {
		t.Fatal("expected LoginStartInitialized=false by default")
	}
}

func TestLoadAbsentAndLegacyConfigPreservesNewDefaults(t *testing.T) {
	useTempConfigEnv(t)

	// Missing config.json -> Default()
	cfg := Load()
	if !cfg.EnableP2P || !cfg.AutoStartCore || cfg.LoginStartInitialized {
		t.Fatalf("unexpected defaults for missing config: %+v", cfg)
	}

	// Legacy config.json without enableP2P / loginStartInitialized
	dir, err := Dir()
	if err != nil {
		t.Fatalf("Dir failed: %v", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll failed: %v", err)
	}
	legacy := []byte(`{"port": 18000, "autoStartCore": true}`)
	if err := os.WriteFile(filepath.Join(dir, "config.json"), legacy, 0o644); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	loaded := Load()
	if loaded.Port != 18000 {
		t.Fatalf("expected port 18000, got %d", loaded.Port)
	}
	if !loaded.EnableP2P {
		t.Fatal("expected legacy config without enableP2P to inherit EnableP2P=true")
	}
	if loaded.LoginStartInitialized {
		t.Fatal("expected legacy config without loginStartInitialized to be false")
	}
}

func TestSaveAndLoadRespectsExplicitOptOut(t *testing.T) {
	useTempConfigEnv(t)

	want := Config{
		Port:                  17891,
		AutoStartCore:         true,
		EnableP2P:             false,
		LoginStartInitialized: true,
	}
	if err := Save(want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	got := Load()
	if got != want {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", got, want)
	}
}
