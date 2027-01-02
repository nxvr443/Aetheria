#!/usr/bin/env bash
#
# Aetheria Stealth QUIC Node Automated Installer & Systemd Service Setup
# https://github.com/nxvr443/Aetheria
#
set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${CYAN}==================================================================${NC}"
echo -e "${GREEN}${BOLD}   ⚡ Aetheria Stealth QUIC Node Automated Installer   ${NC}"
echo -e "${CYAN}==================================================================${NC}"

# 1. Check Root Privileges
if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}[!] Error: Root privileges required. Please run: sudo bash $0${NC}"
  exit 1
fi

# 2. Check Systemd
if ! command -v systemctl >/dev/null 2>&1; then
  echo -e "${RED}[!] Error: systemctl not found. Aetheria requires a systemd-based Linux distribution.${NC}"
  exit 1
fi

# 3. Detect Architecture
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)
    TARGET_ARCH="linux-amd64"
    ;;
  aarch64|arm64)
    TARGET_ARCH="linux-arm64"
    ;;
  armv7l|armhf)
    TARGET_ARCH="linux-arm"
    ;;
  *)
    echo -e "${RED}[!] Error: Unsupported architecture: $ARCH${NC}"
    exit 1
    ;;
esac

echo -e "[*] Detected System: Linux / ${BOLD}$TARGET_ARCH${NC}"

INSTALL_DIR="/usr/local/bin"
AETHERIA_BIN="$INSTALL_DIR/aetheria"

# 4. Check if local binary exists or download from GitHub Releases
if [ -f "./aetheria" ]; then
  echo -e "[*] Using local Aetheria binary from current directory..."
  cp -f ./aetheria "$AETHERIA_BIN"
elif [ -f "./build/aetheria-$TARGET_ARCH" ]; then
  echo -e "[*] Using built binary ./build/aetheria-$TARGET_ARCH..."
  cp -f "./build/aetheria-$TARGET_ARCH" "$AETHERIA_BIN"
elif command -v go >/dev/null 2>&1 && [ -d "./app" ]; then
  echo -e "[*] Building Aetheria binary from source with Go..."
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$AETHERIA_BIN" ./app
else
  echo -e "[*] Downloading latest prebuilt binary from GitHub Releases..."
  RELEASE_URL="https://github.com/nxvr443/Aetheria/releases/latest/download/aetheria-$TARGET_ARCH"
  SHA256_URL="https://github.com/nxvr443/Aetheria/releases/latest/download/aetheria-$TARGET_ARCH.sha256"
  CHECKSUM_URL="https://github.com/nxvr443/Aetheria/releases/latest/download/checksums.txt"
  TMP_DIR=$(mktemp -d)
  TMP_BIN="$TMP_DIR/aetheria-$TARGET_ARCH"
  TMP_SUMS="$TMP_DIR/checksums.sha256"

  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$RELEASE_URL" -o "$TMP_BIN"
    curl -fsSL "$SHA256_URL" -o "$TMP_SUMS" 2>/dev/null || curl -fsSL "$CHECKSUM_URL" -o "$TMP_SUMS" 2>/dev/null || true
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$TMP_BIN" "$RELEASE_URL"
    wget -qO "$TMP_SUMS" "$SHA256_URL" 2>/dev/null || wget -qO "$TMP_SUMS" "$CHECKSUM_URL" 2>/dev/null || true
  else
    echo -e "${RED}[!] Error: curl or wget is required to download prebuilt binaries.${NC}"
    rm -rf "$TMP_DIR"
    exit 1
  fi

  if [ -s "$TMP_SUMS" ]; then
    echo -e "[*] Verifying SHA-256 release checksum..."
    EXPECTED_HASH=$(grep "aetheria-$TARGET_ARCH" "$TMP_SUMS" 2>/dev/null | awk '{print $1}')
    if [ -z "$EXPECTED_HASH" ]; then
      EXPECTED_HASH=$(awk '{print $1}' "$TMP_SUMS" | head -n 1)
    fi
    if [ -n "$EXPECTED_HASH" ]; then
      ACTUAL_HASH=$(sha256sum "$TMP_BIN" | awk '{print $1}')
      if [ "$EXPECTED_HASH" != "$ACTUAL_HASH" ]; then
        echo -e "${RED}[!] Security check failed: SHA-256 mismatch!${NC}"
        echo -e "${RED}    Expected: $EXPECTED_HASH${NC}"
        echo -e "${RED}    Got:      $ACTUAL_HASH${NC}"
        rm -rf "$TMP_DIR"
        exit 1
      fi
      echo -e "${GREEN}[✓] Cryptographic integrity verified.${NC}"
    fi
  fi

  mv "$TMP_BIN" "$AETHERIA_BIN"
  rm -rf "$TMP_DIR"
fi

chmod +x "$AETHERIA_BIN"
echo -e "${GREEN}[✓] Aetheria binary installed to $AETHERIA_BIN${NC}"

# 5. Run Quick Setup with Automated Systemd Service Integration
echo -e "\n[*] Running automated zero-touch setup with WebRTC anti-DPI preset and Systemd service..."
"$AETHERIA_BIN" quick-setup --preset webrtc --service "$@"

echo -e "\n${GREEN}${BOLD}⚡ Deployment Complete! Aetheria server is running 24/7 in the background.${NC}"
echo -e "${CYAN}Management commands:${NC}"
echo -e "  sudo aetheria service status      # View status"
echo -e "  sudo aetheria service logs        # Real-time log stream"
echo -e "  sudo aetheria service restart     # Restart service"
echo -e "  sudo aetheria service stop        # Stop service\n"
echo -e "${CYAN}Docs & feedback:${NC}"
echo -e "  https://nxvr.shop/feedback.html"
echo -e "  https://github.com/nxvr443/Aetheria/issues\n"
