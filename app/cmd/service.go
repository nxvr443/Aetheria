package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var (
	srvConfigPath string
)

var serviceCmd = &cobra.Command{
	Use:   "service",
	Short: "Manage Aetheria systemd background service",
	Long:  "Install, start, stop, restart, monitor, or remove Aetheria as a persistent 24/7 background systemd service on Linux.",
}

var serviceInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install and enable Aetheria as a 24/7 systemd service",
	Run: func(cmd *cobra.Command, args []string) {
		if err := runServiceInstall(srvConfigPath, "", ""); err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
	},
}

var serviceStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Display status of Aetheria service",
	Run: func(cmd *cobra.Command, args []string) {
		if err := runServiceStatus(); err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
	},
}

var serviceStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start Aetheria service",
	Run: func(cmd *cobra.Command, args []string) {
		if err := runServiceStart(); err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
	},
}

var serviceStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop Aetheria service",
	Run: func(cmd *cobra.Command, args []string) {
		if err := runServiceStop(); err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
	},
}

var serviceRestartCmd = &cobra.Command{
	Use:   "restart",
	Short: "Restart Aetheria service",
	Run: func(cmd *cobra.Command, args []string) {
		if err := runServiceRestart(); err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
	},
}

var serviceLogsCmd = &cobra.Command{
	Use:     "logs",
	Aliases: []string{"log"},
	Short:   "Stream real-time Aetheria service logs",
	Run: func(cmd *cobra.Command, args []string) {
		if err := runServiceLogs(); err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
	},
}

var serviceUninstallCmd = &cobra.Command{
	Use:   "uninstall",
	Short: "Stop, disable, and remove Aetheria systemd service",
	Run: func(cmd *cobra.Command, args []string) {
		if err := runServiceUninstall(); err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
	},
}

func init() {
	serviceInstallCmd.Flags().StringVarP(&srvConfigPath, "config", "c", "", "path to server.yaml (auto-detected if omitted)")

	serviceCmd.AddCommand(serviceInstallCmd)
	serviceCmd.AddCommand(serviceStatusCmd)
	serviceCmd.AddCommand(serviceStartCmd)
	serviceCmd.AddCommand(serviceStopCmd)
	serviceCmd.AddCommand(serviceRestartCmd)
	serviceCmd.AddCommand(serviceLogsCmd)
	serviceCmd.AddCommand(serviceUninstallCmd)

	rootCmd.AddCommand(serviceCmd)
}
