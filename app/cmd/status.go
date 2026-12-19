package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check Aetheria server and service status",
	Long:  "Inspect the current status of Aetheria systemd service, running processes, listening ports, and traffic statistics.",
	Run:   runStatusCmd,
}

func init() {
	rootCmd.AddCommand(statusCmd)
}

func runStatusCmd(cmd *cobra.Command, args []string) {
	fmt.Println("======================================================")
	fmt.Println("       ⚡ AETHERIA SERVER STATUS INSPECTOR")
	fmt.Println("======================================================")
	fmt.Printf("OS: %s / %s | Core: %s\n\n", runtime.GOOS, runtime.GOARCH, appVersion)

	if runtime.GOOS == "linux" {
		checkLinuxStatus()
	} else if runtime.GOOS == "windows" {
		checkWindowsStatus()
	}

	checkTrafficLoggerAPI()
	fmt.Println("======================================================")
}

func checkLinuxStatus() {
	// 1. Check systemd services
	services := []string{"aetheria-server.service", "hysteria-server.service", "hysteria.service"}
	var activeService string
	for _, s := range services {
		out, err := exec.Command("systemctl", "is-active", s).Output()
		if err == nil && strings.TrimSpace(string(out)) == "active" {
			activeService = s
			break
		}
	}

	if activeService != "" {
		fmt.Printf("[✓] Systemd Service: ACTIVE (%s)\n", activeService)
		out, _ := exec.Command("systemctl", "status", activeService, "--no-pager", "-n", "5").CombinedOutput()
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "Loaded:") || strings.HasPrefix(line, "Active:") || strings.HasPrefix(line, "Main PID:") || strings.HasPrefix(line, "Tasks:") || strings.HasPrefix(line, "Memory:") {
				fmt.Printf("    %s\n", line)
			}
		}
	} else {
		fmt.Println("[!] Systemd Service: INACTIVE or NOT REGISTERED")
	}

	// 2. Check running processes
	pidsOut, err := exec.Command("pgrep", "-a", "aetheria").CombinedOutput()
	if err != nil || len(strings.TrimSpace(string(pidsOut))) == 0 {
		pidsOut, _ = exec.Command("pgrep", "-a", "hysteria").CombinedOutput()
	}
	pidsTrimmed := strings.TrimSpace(string(pidsOut))
	if len(pidsTrimmed) > 0 {
		fmt.Printf("\n[✓] Running Process(es):\n")
		for _, p := range strings.Split(pidsTrimmed, "\n") {
			if strings.TrimSpace(p) != "" {
				fmt.Printf("    PID %s\n", strings.TrimSpace(p))
			}
		}
	} else {
		fmt.Println("\n[!] No running aetheria/hysteria process detected.")
	}

	// 3. Check UDP listening sockets
	ssOut, err := exec.Command("sh", "-c", "ss -ulpn | grep -E 'aetheria|hysteria' 2>/dev/null").CombinedOutput()
	if err == nil && len(strings.TrimSpace(string(ssOut))) > 0 {
		fmt.Printf("\n[✓] Listening UDP Sockets:\n")
		for _, line := range strings.Split(strings.TrimSpace(string(ssOut)), "\n") {
			if strings.TrimSpace(line) != "" {
				fmt.Printf("    %s\n", strings.TrimSpace(line))
			}
		}
	}
}

func checkWindowsStatus() {
	out, err := exec.Command("tasklist", "/FI", "IMAGENAME eq aetheria.exe").CombinedOutput()
	if err == nil && strings.Contains(string(out), "aetheria.exe") {
		fmt.Println("[✓] Process: aetheria.exe is RUNNING")
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "aetheria.exe") {
				fmt.Printf("    %s\n", strings.TrimSpace(line))
			}
		}
	} else {
		outHy, _ := exec.Command("tasklist", "/FI", "IMAGENAME eq hysteria.exe").CombinedOutput()
		if strings.Contains(string(outHy), "hysteria.exe") {
			fmt.Println("[✓] Process: hysteria.exe is RUNNING")
		} else {
			fmt.Println("[!] Process: aetheria.exe is NOT RUNNING")
		}
	}
}

func checkTrafficLoggerAPI() {
	ports := []string{"19090", "9090"}
	for _, port := range ports {
		client := &http.Client{Timeout: 800 * time.Millisecond}
		resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%s/traffic", port))
		if err == nil && resp.StatusCode == http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var stats map[string]interface{}
			if json.Unmarshal(body, &stats) == nil {
				fmt.Printf("\n[✓] Traffic Monitor API: ONLINE (127.0.0.1:%s)\n", port)
				for k, v := range stats {
					fmt.Printf("    %-20s: %v\n", k, v)
				}
				return
			}
		}
	}
}
