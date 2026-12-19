//go:build !linux

package cmd

import (
	"fmt"
	"runtime"
)

func runServiceInstall(confPath, certPath, keyPath string) error {
	return fmt.Errorf("systemd service installation is only supported on Linux (detected OS: %s)", runtime.GOOS)
}

func runServiceStatus() error {
	return fmt.Errorf("systemd service management is only supported on Linux (detected OS: %s)", runtime.GOOS)
}

func runServiceStart() error {
	return fmt.Errorf("systemd service management is only supported on Linux (detected OS: %s)", runtime.GOOS)
}

func runServiceStop() error {
	return fmt.Errorf("systemd service management is only supported on Linux (detected OS: %s)", runtime.GOOS)
}

func runServiceRestart() error {
	return fmt.Errorf("systemd service management is only supported on Linux (detected OS: %s)", runtime.GOOS)
}

func runServiceLogs() error {
	return fmt.Errorf("systemd service management is only supported on Linux (detected OS: %s)", runtime.GOOS)
}

func runServiceUninstall() error {
	return fmt.Errorf("systemd service management is only supported on Linux (detected OS: %s)", runtime.GOOS)
}
