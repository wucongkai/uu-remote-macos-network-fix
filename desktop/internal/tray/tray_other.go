//go:build !darwin && !windows

package tray

// Start is a no-op on non-macOS/non-Windows platforms.
func Start(cb Callbacks) {}

// UpdateStatus is a no-op on non-macOS/non-Windows platforms.
func UpdateStatus(running bool, addr string) {}

// Activate is a no-op on non-macOS/non-Windows platforms.
func Activate() {}

// Stop is a no-op on non-macOS/non-Windows platforms.
func Stop() {}
