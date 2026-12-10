package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

const (
	DefaultPort = 17891
	appDirName  = "UUHDUProxy"
)

// Config holds persisted user settings for the desktop application.
type Config struct {
	Port                  int  `json:"port"`
	AutoStartCore         bool `json:"autoStartCore"`
	EnableP2P             bool `json:"enableP2P"`
	LoginStartInitialized bool `json:"loginStartInitialized"`
}

// Default returns the default application configuration.
func Default() Config {
	return Config{
		Port:          DefaultPort,
		AutoStartCore: true,
		EnableP2P:     true,
	}
}

// Dir returns the per-user configuration directory.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, appDirName), nil
}

// Load reads config.json from disk, falling back to defaults if absent.
func Load() Config {
	cfg := Default()
	dir, err := Dir()
	if err != nil {
		return cfg
	}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return cfg
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Default()
	}
	if cfg.Port < 1024 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	return cfg
}

// Save writes cfg to config.json in the user's configuration directory.
func Save(cfg Config) error {
	if cfg.Port < 1024 || cfg.Port > 65535 {
		return errors.New("端口号必须在 1024 到 65535 之间")
	}
	dir, err := Dir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "config.json"), data, 0o644)
}
