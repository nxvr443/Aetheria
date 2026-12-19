package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/apernet/hysteria/app/v2/internal/utils"
	"github.com/spf13/cobra"
)

var (
	qsIP           string
	qsPort         int
	qsSNI          string
	qsAuth         string
	qsObfs         string
	qsPorts        string
	qsPreset       string
	qsDir          string
	qsQR           bool
	qsOverwrite    bool
	qsService      bool
	qsStrict       bool
)

var quickSetupCmd = &cobra.Command{
	Use:     "quick-setup",
	Aliases: []string{"init-pair"},
	Short:   "Quickly generate paired server & client configs, TLS certs, and share link",
	Long: `Generate self-signed TLS certificates, paired server.yaml & client.yaml configs
masquerading as any domain (default: bing.com), calculate pinSHA256, and output
an importable aetheria:// link with a terminal QR code.`,
	Run: runQuickSetupCmd,
}

func init() {
	quickSetupCmd.Flags().StringVar(&qsIP, "ip", "", "server IP address or hostname (leave empty for automatic public IPv4 detection)")
	quickSetupCmd.Flags().IntVar(&qsPort, "port", 443, "server listen port")
	quickSetupCmd.Flags().StringVar(&qsSNI, "sni", "bing.com", "SNI and masquerade target domain")
	quickSetupCmd.Flags().StringVar(&qsAuth, "auth", "", "client authentication password (leave empty to auto-generate)")
	quickSetupCmd.Flags().StringVar(&qsObfs, "obfs", "webrtc", "obfuscation type: webrtc or none")
	quickSetupCmd.Flags().StringVar(&qsPorts, "ports", "", "port hopping range for anti-DPI (e.g. 20000-20050)")
	quickSetupCmd.Flags().StringVar(&qsPreset, "preset", "", "evasion preset: webrtc or voice (defaults to WebRTC on single UDP port 3478)")
	quickSetupCmd.Flags().StringVar(&qsDir, "dir", ".", "output directory for generated files")
	quickSetupCmd.Flags().BoolVar(&qsQR, "qr", true, "display terminal QR code for instant mobile import")
	quickSetupCmd.Flags().BoolVar(&qsOverwrite, "overwrite", false, "overwrite existing files")
	quickSetupCmd.Flags().BoolVar(&qsService, "service", false, "automatically install and start as a systemd background service (Linux, requires sudo)")
	quickSetupCmd.Flags().BoolVar(&qsStrict, "strict", true, "strictly drop plain unmasked QUIC packets to prevent active probing (default: true)")

	rootCmd.AddCommand(quickSetupCmd)
}

func randomHex(n int) string {
	bytes := make([]byte, n)
	_, _ = rand.Read(bytes)
	return hex.EncodeToString(bytes)
}

func detectPublicIPv4() string {
	urls := []string{
		"https://api.ipify.org",
		"https://icanhazip.com",
		"https://ifconfig.me/ip",
		"https://api.my-ip.io/v2/ip.txt",
	}

	client := &http.Client{
		Timeout: 3 * time.Second,
	}

	for _, u := range urls {
		resp, err := client.Get(u)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		ipStr := strings.TrimSpace(string(body))
		parsed := net.ParseIP(ipStr)
		if parsed != nil && parsed.To4() != nil && !parsed.IsPrivate() && !parsed.IsLoopback() {
			return ipStr
		}
	}
	return ""
}

func runQuickSetupCmd(cmd *cobra.Command, args []string) {
	serverIP := strings.TrimSpace(qsIP)
	if serverIP == "" {
		fmt.Print("[*] Auto-detecting server public IPv4 address... ")
		if detected := detectPublicIPv4(); detected != "" {
			serverIP = detected
			fmt.Printf("found %s\n", serverIP)
		} else {
			fmt.Println("failed (no internet or timeout). Using 'YOUR_SERVER_IP'")
			serverIP = "YOUR_SERVER_IP"
		}
	} else {
		fmt.Printf("[*] Using specified server address: %s\n", serverIP)
	}
	sni := strings.TrimSpace(qsSNI)
	if sni == "" {
		sni = "bing.com"
	}
	authPass := strings.TrimSpace(qsAuth)
	if authPass == "" {
		authPass = randomHex(12) // 24-character hex password
	}

	obfsType := strings.ToLower(strings.TrimSpace(qsObfs))
	preset := strings.ToLower(strings.TrimSpace(qsPreset))
	if preset == "webrtc" || preset == "voice" {
		if !cmd.Flags().Changed("obfs") {
			obfsType = "webrtc"
		}
		if !cmd.Flags().Changed("port") && qsPort == 443 {
			qsPort = 3478
		}
	}
	if obfsType != "webrtc" && obfsType != "none" {
		fmt.Printf("Error: unsupported obfs type %q (use 'webrtc' or 'none')\n", obfsType)
		os.Exit(1)
	}

	outDir := filepath.Clean(qsDir)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fmt.Printf("Error: failed to create output directory: %v\n", err)
		os.Exit(1)
	}

	certPath := filepath.Join(outDir, "server.crt")
	keyPath := filepath.Join(outDir, "server.key")
	serverConfPath := filepath.Join(outDir, "server.yaml")
	clientConfPath := filepath.Join(outDir, "client.yaml")

	if !qsOverwrite {
		for _, f := range []string{certPath, keyPath, serverConfPath, clientConfPath} {
			if _, err := os.Stat(f); err == nil {
				fmt.Printf("Error: file %s already exists. Use --overwrite to replace it.\n", f)
				os.Exit(1)
			}
		}
	}

	// 1. Generate TLS self-signed certificate with 10 years validity
	certHostsList := sni
	if serverIP != "YOUR_SERVER_IP" {
		certHostsList = fmt.Sprintf("%s,%s", sni, serverIP)
	}
	hosts, err := parseCertHosts(certHostsList)
	if err != nil {
		fmt.Printf("Error: failed to parse certificate hosts: %v\n", err)
		os.Exit(1)
	}

	certPEM, keyPEM, certDER, err := generateSelfSignedCert(hosts, 10*365*24*time.Hour)
	if err != nil {
		fmt.Printf("Error: failed to generate self-signed certificate: %v\n", err)
		os.Exit(1)
	}

	if err := writeCertFile(certPath, certPEM, 0o644, qsOverwrite); err != nil {
		fmt.Printf("Error: failed to write %s: %v\n", certPath, err)
		os.Exit(1)
	}
	if err := writeCertFile(keyPath, keyPEM, 0o600, qsOverwrite); err != nil {
		fmt.Printf("Error: failed to write %s: %v\n", keyPath, err)
		os.Exit(1)
	}

	pinSHA := certPinSHA256(certDER)

	// Determine listen address (with explicit port hopping only if --ports was provided)
	listenSpec := fmt.Sprintf(":%d", qsPort)
	clientServerSpec := fmt.Sprintf("%s:%d", serverIP, qsPort)
	cleanPorts := strings.TrimSpace(qsPorts)
	if cleanPorts != "" {
		if !strings.HasPrefix(cleanPorts, fmt.Sprintf("%d", qsPort)) && !strings.Contains(cleanPorts, fmt.Sprintf(":%d", qsPort)) {
			listenSpec = fmt.Sprintf(":%d,%s", qsPort, cleanPorts)
			clientServerSpec = fmt.Sprintf("%s:%d,%s", serverIP, qsPort, cleanPorts)
		} else {
			listenSpec = fmt.Sprintf(":%s", cleanPorts)
			clientServerSpec = fmt.Sprintf("%s:%s", serverIP, cleanPorts)
		}
	}

	// 2. Build server.yaml
	var serverSB strings.Builder
	serverSB.WriteString(fmt.Sprintf(`# Aetheria Server Configuration (Auto-generated)
listen: %s

tls:
  cert: %s
  key: %s
  sniGuard: disable

auth:
  type: password
  password: %s

masquerade:
  type: proxy
  proxy:
    url: https://%s/
    rewriteHost: true
`, listenSpec, filepath.Base(certPath), filepath.Base(keyPath), authPass, sni))

	if obfsType == "webrtc" {
		serverSB.WriteString(fmt.Sprintf(`
obfs:
  type: webrtc
  strict: %t
`, qsStrict))
	}

	statsSecret := randomHex(8)

	serverSB.WriteString(fmt.Sprintf(`
trafficStats:
  listen: 127.0.0.1:9090
  secret: %s

bandwidth:
  up: 100 mbps
  down: 100 mbps

quic:
  initStreamReceiveWindow: 8388608
  maxStreamReceiveWindow: 8388608
  initConnReceiveWindow: 20971520
  maxConnReceiveWindow: 20971520
  keepAlivePeriod: 10s
  disablePathMTUDiscovery: true
  disableGSO: true
`, statsSecret))

	if err := os.WriteFile(serverConfPath, []byte(serverSB.String()), 0o600); err != nil {
		fmt.Printf("Error: failed to write %s: %v\n", serverConfPath, err)
		os.Exit(1)
	}

	// 3. Build client.yaml
	var clientSB strings.Builder
	clientSB.WriteString(fmt.Sprintf(`# Aetheria Client Configuration (Auto-generated)
server: %s

auth: %s

tls:
  sni: %s
  insecure: true
  pinSHA256: %s
`, clientServerSpec, authPass, sni, pinSHA))

	if obfsType == "webrtc" {
		clientSB.WriteString(`
obfs:
  type: webrtc
`)
	}

	clientSB.WriteString(`
bandwidth:
  up: 50 mbps
  down: 100 mbps

socks5:
  listen: 127.0.0.1:1080

http:
  listen: 127.0.0.1:8080
`)

	if err := os.WriteFile(clientConfPath, []byte(clientSB.String()), 0o600); err != nil {
		fmt.Printf("Error: failed to write %s: %v\n", clientConfPath, err)
		os.Exit(1)
	}

	// 4. Build aetheria:// URI
	q := url.Values{}
	q.Set("sni", sni)
	q.Set("insecure", "1")
	q.Set("pinSHA256", pinSHA)
	if obfsType == "webrtc" {
		q.Set("obfs", "webrtc")
	}
	if cleanPorts != "" {
		q.Set("mport", cleanPorts)
	}

	shareURL := url.URL{
		Scheme:   "aetheria",
		User:     url.User(authPass),
		Host:     fmt.Sprintf("%s:%d", serverIP, qsPort),
		Path:     "/",
		RawQuery: q.Encode(),
		Fragment: fmt.Sprintf("%s-Aetheria", sni),
	}
	uriStr := shareURL.String()

	// 5. Output Summary
	fmt.Println("==================================================================")
	fmt.Println("        ⚡ Aetheria Quick Setup Generated Successfully!           ")
	fmt.Println("==================================================================")
	fmt.Printf(" Masquerade Target (SNI): %s\n", sni)
	fmt.Printf(" Server Endpoint:         %s:%d\n", serverIP, qsPort)
	if cleanPorts != "" {
		fmt.Printf(" Port Hopping (mport):    %s\n", cleanPorts)
	}
	fmt.Printf(" Auth Password:           %s\n", authPass)
	if obfsType == "webrtc" {
		fmt.Printf(" Obfuscation:             WebRTC (Dynamic STUN + DTLS + RTP)\n")
		if qsStrict {
			fmt.Printf(" Active-Probe Defense:    Strict Stealth [ON] (unmasked QUIC dropped)\n")
		} else {
			fmt.Printf(" Active-Probe Defense:    Compatibility Mode [OFF] (plain QUIC allowed)\n")
		}
	}
	fmt.Printf(" Certificate pinSHA256:   %s\n", pinSHA)
	fmt.Printf(" Web Monitor Dashboard:   http://127.0.0.1:9090/?auth=%s\n", statsSecret)
	fmt.Println("------------------------------------------------------------------")
	fmt.Println(" Generated Files:")
	fmt.Printf("   [TLS Cert]   %s\n", certPath)
	fmt.Printf("   [TLS Key]    %s\n", keyPath)
	fmt.Printf("   [Server]     %s\n", serverConfPath)
	fmt.Printf("   [Client]     %s\n", clientConfPath)
	fmt.Println("------------------------------------------------------------------")
	fmt.Println(" Share Link (Mobile & GUI Clients):")
	fmt.Printf(" %s\n", uriStr)
	fmt.Println("------------------------------------------------------------------")

	if qsQR {
		fmt.Println(" Scan QR code with Aetheria / Sing-box / Nekobox / Shadowrocket / V2RayNG:")
		fmt.Println()
		utils.PrintQR(uriStr)
		fmt.Println()
	}

	if serverIP == "YOUR_SERVER_IP" {
		fmt.Println("[!] Reminder: Remember to replace 'YOUR_SERVER_IP' in client.yaml with your actual VPS IP address!")
	}

	if qsService {
		fmt.Println("\n[*] Auto-installing Aetheria as a systemd 24/7 service...")
		if err := runServiceInstall(serverConfPath, certPath, keyPath); err != nil {
			fmt.Printf("[!] Note: Could not auto-install systemd service: %v\n", err)
			fmt.Println("[!] You can install it manually anytime using: sudo aetheria service install")
		}
	}
}
