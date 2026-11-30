//go:build !darwin && !windows

package autostart

import "errors"

// IsEnabled always returns false on unsupported platforms.
func IsEnabled() bool {
	return false
}

// Set returns an error on unsupported platforms.
func Set(enabled bool) error {
	return errors.New("当前系统暂不支持自动配置开机自启")
}
