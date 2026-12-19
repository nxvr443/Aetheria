//go:build linux

package cmd

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const (
	systemdUnitPath = "/etc/systemd/system/aetheria.service"
	targetBinPath   = "/usr/local/bin/aetheria"
	targetConfigDir = "/etc/aetheria"
	targetConfFile  = "/etc/aetheria/server.yaml"
	targetCertFile  = "/etc/aetheria/server.crt"
	targetKeyFile   = "/etc/aetheria/server.key"
)

func copyFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}

func runServiceInstall(confPath, certPath, keyPath string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges required to install systemd service. Please run with 'sudo'")
	}

	if _, err := exec.LookPath("systemctl"); err != nil {
		return fmt.Errorf("systemctl not found. Is this a systemd-based Linux distribution?")
	}

	// 1. Locate and install binary to /usr/local/bin/aetheria
	selfPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to determine executable path: %w", err)
	}
	if evalPath, err := filepath.EvalSymlinks(selfPath); err == nil {
		selfPath = evalPath
	}

	if selfPath != targetBinPath {
		fmt.Printf("[*] Installing binary %s -> %s\n", selfPath, targetBinPath)
		if err := copyFile(selfPath, targetBinPath, 0o755); err != nil {
			return fmt.Errorf("failed to copy binary to %s: %w", targetBinPath, err)
		}
	} else {
		_ = os.Chmod(targetBinPath, 0o755)
	}

	// 2. Locate configuration files
	if confPath == "" {
		if _, err := os.Stat("server.yaml"); err == nil {
			confPath = "server.yaml"
		} else if _, err := os.Stat(targetConfFile); err == nil {
			confPath = targetConfFile
		} else {
			return fmt.Errorf("server.yaml not found. Run 'aetheria quick-setup --preset webrtc' first or specify -c <path>")
		}
	}

	if err := os.MkdirAll(targetConfigDir, 0o755); err != nil {
		return fmt.Errorf("failed to create %s: %w", targetConfigDir, err)
	}

	// 3. Copy server.yaml if not already in /etc/aetheria
	absConf, _ := filepath.Abs(confPath)
	if absConf != targetConfFile {
		fmt.Printf("[*] Copying configuration %s -> %s\n", confPath, targetConfFile)
		if err := copyFile(confPath, targetConfFile, 0o644); err != nil {
			return fmt.Errorf("failed to copy server config: %w", err)
		}
	}

	// 4. Locate and copy TLS certificate and key if present
	confDir := filepath.Dir(absConf)
	if certPath == "" {
		candidateCert := filepath.Join(confDir, "server.crt")
		if _, err := os.Stat(candidateCert); err == nil {
			certPath = candidateCert
		}
	}
	if keyPath == "" {
		candidateKey := filepath.Join(confDir, "server.key")
		if _, err := os.Stat(candidateKey); err == nil {
			keyPath = candidateKey
		}
	}

	if certPath != "" {
		absCert, _ := filepath.Abs(certPath)
		if absCert != targetCertFile {
			fmt.Printf("[*] Copying TLS cert %s -> %s\n", certPath, targetCertFile)
			_ = copyFile(certPath, targetCertFile, 0o644)
		}
	}
	if keyPath != "" {
		absKey, _ := filepath.Abs(keyPath)
		if absKey != targetKeyFile {
			fmt.Printf("[*] Copying TLS key %s -> %s\n", keyPath, targetKeyFile)
			_ = copyFile(keyPath, targetKeyFile, 0o600)
		}
	}

	// 5. Generate and install systemd service unit
	unitContent := `[Unit]
Description=Aetheria Stealth QUIC Protocol Server
Documentation=https://github.com/nxvr443/Aetheria
After=network.target network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/etc/aetheria
ExecStart=/usr/local/bin/aetheria server -c /etc/aetheria/server.yaml
Restart=always
RestartSec=3s
LimitNOFILE=65535
LimitNPROC=65535
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
`
	fmt.Printf("[*] Writing systemd unit -> %s\n", systemdUnitPath)
	if err := os.WriteFile(systemdUnitPath, []byte(unitContent), 0o644); err != nil {
		return fmt.Errorf("failed to write %s: %w", systemdUnitPath, err)
	}

	// 6. Reload daemon and enable + start service
	fmt.Println("[*] Reloading systemd and enabling aetheria.service...")
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}

	if out, err := exec.Command("systemctl", "enable", "--now", "aetheria.service").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable --now failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}

	// 7. Verify active state
	activeOut, _ := exec.Command("systemctl", "is-active", "aetheria.service").Output()
	state := strings.TrimSpace(string(activeOut))

	fmt.Println("==================================================================")
	fmt.Println("  ⚡ Aetheria Systemd Service Successfully Installed & Active!    ")
	fmt.Println("==================================================================")
	fmt.Printf(" Service Unit:  %s\n", systemdUnitPath)
	fmt.Printf(" Binary:        %s\n", targetBinPath)
	fmt.Printf(" Config:        %s\n", targetConfFile)
	fmt.Printf(" Service State: %s\n", state)
	fmt.Println("------------------------------------------------------------------")
	fmt.Println(" Quick Service Controls:")
	fmt.Println("   sudo aetheria service status      # View status")
	fmt.Println("   sudo aetheria service restart     # Restart service")
	fmt.Println("   sudo aetheria service logs        # Stream real-time logs")
	fmt.Println("   sudo aetheria service stop        # Stop service")
	fmt.Println("   sudo aetheria service uninstall   # Completely remove service")
	fmt.Println("==================================================================")
	return nil
}

func runServiceStatus() error {
	cmd := exec.Command("systemctl", "status", "aetheria.service")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runServiceStart() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges required. Please run with 'sudo'")
	}
	cmd := exec.Command("systemctl", "start", "aetheria.service")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	fmt.Println("[✓] Aetheria service started.")
	return nil
}

func runServiceStop() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges required. Please run with 'sudo'")
	}
	cmd := exec.Command("systemctl", "stop", "aetheria.service")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	fmt.Println("[✓] Aetheria service stopped.")
	return nil
}

func runServiceRestart() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges required. Please run with 'sudo'")
	}
	cmd := exec.Command("systemctl", "restart", "aetheria.service")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return err
	}
	fmt.Println("[✓] Aetheria service restarted.")
	return nil
}

func runServiceLogs() error {
	cmd := exec.Command("journalctl", "-u", "aetheria.service", "-f", "-n", "50")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runServiceUninstall() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("root privileges required. Please run with 'sudo'")
	}
	fmt.Println("[*] Stopping and disabling aetheria.service...")
	_ = exec.Command("systemctl", "disable", "--now", "aetheria.service").Run()
	_ = os.Remove(systemdUnitPath)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	fmt.Println("[✓] Aetheria systemd service uninstalled successfully.")
	return nil
}
