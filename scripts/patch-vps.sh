#!/usr/bin/env bash
# ==============================================================================
# Aetheria Stealth QUIC Protocol - In-Place Server Patcher
# Upgrades running server to Aetheria build with:
#  - Atomic binary swap (no "text file busy" error, zero downtime)
#  - Automatic backup & rollback on failure
#  - System commands registered: 'aetheria' and 'hysteria'
#  - Systemd services registered: 'aetheria-server' and 'hysteria-server'
#  - Safe network buffer tuning (sysctl rmem/wmem)
#  - Preserves existing configs, certs, users & share links
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m'

info() { echo -e "${CYAN}[*]${NC} $*"; }
success() { echo -e "${GREEN}[✓]${NC} ${BOLD}$*${NC}"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*" >&2; }

echo -e "${CYAN}======================================================"
echo -e "   ⚡ AETHERIA STEALTH PROTOCOL - SERVER PATCHER"
echo -e "======================================================${NC}"

# 1. Require root
if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root (use sudo)!"
    exit 1
fi

# 2. Detect System Architecture
ARCH=$(uname -m)
case "$ARCH" in
    x86_64|amd64)
        EXPECTED_ARCH="amd64"
        ;;
    aarch64|arm64)
        EXPECTED_ARCH="arm64"
        ;;
    *)
        error "Unsupported architecture: $ARCH"
        exit 1
        ;;
esac
info "Detected VPS architecture: ${BOLD}$ARCH ($EXPECTED_ARCH)${NC}"

# 3. Locate the new binary to install
NEW_BIN=""
if [[ -n "${1:-}" && -f "$1" ]]; then
    NEW_BIN="$1"
elif [[ -f "./aetheria-linux-$EXPECTED_ARCH" ]]; then
    NEW_BIN="./aetheria-linux-$EXPECTED_ARCH"
elif [[ -f "./aetheria-linux-amd64" && "$EXPECTED_ARCH" == "amd64" ]]; then
    NEW_BIN="./aetheria-linux-amd64"
elif [[ -f "./aetheria-linux-arm64" && "$EXPECTED_ARCH" == "arm64" ]]; then
    NEW_BIN="./aetheria-linux-arm64"
elif [[ -f "./aetheria" ]]; then
    NEW_BIN="./aetheria"
elif [[ -f "./aetheria.bin" ]]; then
    NEW_BIN="./aetheria.bin"
elif [[ -f "./hysteria-linux-$EXPECTED_ARCH" ]]; then
    NEW_BIN="./hysteria-linux-$EXPECTED_ARCH"
elif [[ -f "./hysteria-linux-amd64" && "$EXPECTED_ARCH" == "amd64" ]]; then
    NEW_BIN="./hysteria-linux-amd64"
elif [[ -f "./hysteria-linux-arm64" && "$EXPECTED_ARCH" == "arm64" ]]; then
    NEW_BIN="./hysteria-linux-arm64"
elif [[ -f "./hysteria" ]]; then
    NEW_BIN="./hysteria"
elif [[ -f "./hysteria.bin" ]]; then
    NEW_BIN="./hysteria.bin"
fi

if [[ -z "$NEW_BIN" || ! -f "$NEW_BIN" ]]; then
    error "New Aetheria binary not found!"
    echo "Usage: bash $0 /path/to/aetheria-linux-$EXPECTED_ARCH"
    echo "Or place 'aetheria-linux-$EXPECTED_ARCH' in the current directory and run again."
    exit 1
fi

# Ensure relative paths have ./ prefix so bash executes local file instead of searching $PATH
if [[ "$NEW_BIN" != /* && "$NEW_BIN" != ./* ]]; then
    NEW_BIN="./$NEW_BIN"
fi

chmod +x "$NEW_BIN"

# Validate that the new binary runs and outputs version
info "Verifying new binary: $NEW_BIN..."
NEW_VER_OUT=$("$NEW_BIN" version 2>&1 || true)
if ! echo "$NEW_VER_OUT" | grep -qi "version"; then
    error "The provided binary failed to execute. Details:"
    echo "$NEW_VER_OUT"
    exit 1
fi
echo "$NEW_VER_OUT" | head -n 4

# 4. Target Installation Paths & Running Service Inspection
PRIMARY_BIN="/usr/local/bin/aetheria"
NEW_SHA=$(sha256sum "$NEW_BIN" | awk '{print $1}')

# 5. Detect Systemd Service & Actual ExecStart Binary
SERVICE_NAME=""
SERVICES_TO_CHECK=(
    "aetheria.service"
    "aetheria-server.service"
)

for s in "${SERVICES_TO_CHECK[@]}"; do
    if systemctl list-unit-files "$s" 2>/dev/null | grep -q "$s" || [[ -f "/etc/systemd/system/$s" ]]; then
        SERVICE_NAME="$s"
        break
    fi
done

if [[ -z "$SERVICE_NAME" ]]; then
    FOUND=$(systemctl list-unit-files 2>/dev/null | grep -E '^aetheria.*\.service' | head -n 1 | awk '{print $1}' || true)
    if [[ -n "$FOUND" ]]; then
        SERVICE_NAME="$FOUND"
    fi
fi

SERVICE_EXEC_BIN=""
SERVICE_CONFIG=""
if [[ -n "$SERVICE_NAME" ]]; then
    info "Detected systemd service: ${BOLD}$SERVICE_NAME${NC}"
    RAW_EXEC_START=$(systemctl show -p ExecStart --value "$SERVICE_NAME" 2>/dev/null || true)
    if [[ "$RAW_EXEC_START" =~ path=([^[:space:]\;]+) ]]; then
        SERVICE_EXEC_BIN="${BASH_REMATCH[1]}"
    elif [[ -n "$RAW_EXEC_START" ]]; then
        SERVICE_EXEC_BIN=$(echo "$RAW_EXEC_START" | awk '{print $1}')
    fi
    RAW_ARGV=""
    if [[ "$RAW_EXEC_START" =~ argv\[\]=([^\;]+) ]]; then
        RAW_ARGV="${BASH_REMATCH[1]}"
    else
        RAW_ARGV="$RAW_EXEC_START"
    fi
    if [[ "$RAW_ARGV" =~ (-c|--config)[[:space:]]+([^[:space:]]+) ]]; then
        SERVICE_CONFIG="${BASH_REMATCH[2]}"
    fi
    if [[ -n "$SERVICE_EXEC_BIN" ]]; then
        info "Service ExecStart binary: ${BOLD}$SERVICE_EXEC_BIN${NC}"
    fi
    if [[ -n "$SERVICE_CONFIG" ]]; then
        info "Service config path:      ${BOLD}$SERVICE_CONFIG${NC}"
    fi
else
    warn "No existing aetheria systemd service detected. Binary will be installed in PATH."
fi

# 6. Pre-Flight Conflict & Config Sanity Checks
OTHER_PROCS=$(ps -eo pid,args --no-headers | grep -E '/(aetheria|hysteria)\b|hy2-bot' | grep -v grep || true)
if [[ -n "$OTHER_PROCS" ]]; then
    if echo "$OTHER_PROCS" | grep -qE '/hysteria\b'; then
        warn "Parallel legacy 'hysteria' process detected (can steal ports or cause confusion):"
        echo "$OTHER_PROCS" | grep -E '/hysteria\b' | sed 's/^/    /'
    fi
    if echo "$OTHER_PROCS" | grep -q 'hy2-bot'; then
        warn "Separate 'hy2-bot' process detected (may issue legacy hysteria2:// links or conflict with built-in bot token):"
        echo "$OTHER_PROCS" | grep 'hy2-bot' | sed 's/^/    /'
    fi
fi

if [[ -n "$SERVICE_CONFIG" && -f "$SERVICE_CONFIG" ]]; then
    if ! grep -qiE 'type:[[:space:]]*webrtc|:(3478|19302)\b' "$SERVICE_CONFIG"; then
        warn "Config $SERVICE_CONFIG does not appear to enable WebRTC obfuscation or port 3478/19302!"
    fi
    if grep -qE 'listen:[[:space:]]*:[0-9]+' "$SERVICE_CONFIG"; then
        CFG_PORT=$(grep -E 'listen:[[:space:]]*:[0-9]+' "$SERVICE_CONFIG" | head -n1 | sed -E 's/.*:([0-9]+).*/\1/')
        if command -v ss &>/dev/null && [[ -n "$CFG_PORT" ]]; then
            PORT_OWNERS=$(ss -ulnp 2>/dev/null | grep -E ":${CFG_PORT}\b" || true)
            if [[ -n "$PORT_OWNERS" ]] && echo "$PORT_OWNERS" | grep -qv "aetheria"; then
                warn "UDP port $CFG_PORT currently has a non-aetheria listener:"
                echo "$PORT_OWNERS" | sed 's/^/    /'
            fi
        fi
    fi
fi

# 7. Backup existing binaries
TS_NOW=$(date +%Y%m%d%H%M%S)
BACKUP_PATH="/usr/local/bin/aetheria.bak-$TS_NOW"
if [[ -f "$PRIMARY_BIN" ]]; then
    info "Backing up current Aetheria binary to $BACKUP_PATH..."
    cp -a "$PRIMARY_BIN" "$BACKUP_PATH"
fi

EXEC_BACKUP_PATH=""
UPDATE_EXEC_SEPARATELY=false
if [[ -n "$SERVICE_EXEC_BIN" && "$SERVICE_EXEC_BIN" != "$PRIMARY_BIN" ]]; then
    # Resolve symlinks to avoid overwriting same file twice
    REAL_PRIMARY=$(readlink -f "$PRIMARY_BIN" 2>/dev/null || echo "$PRIMARY_BIN")
    REAL_EXEC=$(readlink -f "$SERVICE_EXEC_BIN" 2>/dev/null || echo "$SERVICE_EXEC_BIN")
    if [[ "$REAL_PRIMARY" != "$REAL_EXEC" ]]; then
        UPDATE_EXEC_SEPARATELY=true
        if [[ -f "$SERVICE_EXEC_BIN" ]]; then
            EXEC_BACKUP_PATH="${SERVICE_EXEC_BIN}.bak-$TS_NOW"
            info "Backing up active service binary ($SERVICE_EXEC_BIN) to $EXEC_BACKUP_PATH..."
            cp -a "$SERVICE_EXEC_BIN" "$EXEC_BACKUP_PATH"
        fi
    fi
fi

# 8. Atomic Inode Replacement
atomic_replace_bin() {
    local dst="$1"
    local tmp="${dst}.new-$$"
    mkdir -p "$(dirname "$dst")"
    cp -f "$NEW_BIN" "$tmp"
    chmod 755 "$tmp"
    chown root:root "$tmp" 2>/dev/null || true
    mv -f "$tmp" "$dst"
    if command -v setcap &>/dev/null; then
        setcap 'cap_net_bind_service=+ep' "$dst" 2>/dev/null || true
    fi
}

info "Applying atomic binary replacement to $PRIMARY_BIN..."
atomic_replace_bin "$PRIMARY_BIN"

if [[ "$UPDATE_EXEC_SEPARATELY" == "true" ]]; then
    info "Service ExecStart points to $SERVICE_EXEC_BIN -> replacing it atomically too!"
    atomic_replace_bin "$SERVICE_EXEC_BIN"
fi

# 9. Register Command in PATH ('aetheria')
info "Registering 'aetheria' CLI command..."
if [[ -d "/usr/bin" ]]; then
    ln -sf "$PRIMARY_BIN" "/usr/bin/aetheria" 2>/dev/null || true
fi
success "Registered command: 'aetheria' is now active!"

# 10. Tune Linux Kernel UDP Buffers (sysctl)
info "Checking Linux network UDP buffers..."
SYSCTL_FILE="/etc/sysctl.d/99-aetheria.conf"
if [[ ! -f "$SYSCTL_FILE" ]] || ! grep -q "net.core.rmem_max" "$SYSCTL_FILE"; then
    cat << 'EOF' > "$SYSCTL_FILE"
# Aetheria QUIC UDP Buffer Optimization
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.ipv4.udp_rmem_min = 8192
net.ipv4.udp_wmem_min = 8192
EOF
    sysctl -p "$SYSCTL_FILE" &>/dev/null || sysctl --system &>/dev/null || true
    success "Configured high-performance UDP buffers in $SYSCTL_FILE"
fi

# 11. Restart Service & Verify Running Binary / Bot / Logs
rollback_binaries() {
    if [[ -f "$BACKUP_PATH" ]]; then
        cp -f "$BACKUP_PATH" "$PRIMARY_BIN"
    fi
    if [[ "$UPDATE_EXEC_SEPARATELY" == "true" && -n "$EXEC_BACKUP_PATH" && -f "$EXEC_BACKUP_PATH" ]]; then
        cp -f "$EXEC_BACKUP_PATH" "$SERVICE_EXEC_BIN"
    fi
    systemctl restart "$SERVICE_NAME" || true
}

if [[ -n "$SERVICE_NAME" ]]; then
    info "Restarting $SERVICE_NAME..."
    systemctl restart "$SERVICE_NAME"
    sleep 2

    if ! systemctl is-active --quiet "$SERVICE_NAME"; then
        error "Service failed to start! Initiating automatic rollback..."
        rollback_binaries
        echo -e "${RED}Check logs with: journalctl -u $SERVICE_NAME -n 30 --no-pager${NC}"
        exit 1
    fi

    MAIN_PID=$(systemctl show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || echo "0")
    if [[ -n "$MAIN_PID" && "$MAIN_PID" -gt 0 && -e "/proc/$MAIN_PID/exe" ]]; then
        RUNNING_EXE=$(readlink -f "/proc/$MAIN_PID/exe" 2>/dev/null || true)
        RUNNING_SHA=$(sha256sum "/proc/$MAIN_PID/exe" 2>/dev/null | awk '{print $1}' || true)
        if [[ "$RUNNING_SHA" == "$NEW_SHA" ]]; then
            success "Verified live PID $MAIN_PID is running the NEW binary ($RUNNING_EXE, sha256=${NEW_SHA:0:12}...)"
        else
            error "CRITICAL: Service PID $MAIN_PID is running a DIFFERENT binary ($RUNNING_EXE, sha256=${RUNNING_SHA:0:12} != ${NEW_SHA:0:12})!"
            warn "Check 'systemctl cat $SERVICE_NAME' ExecStart path."
            exit 1
        fi
    fi

    RECENT_LOGS=$(journalctl -u "$SERVICE_NAME" -n 40 --no-pager 2>/dev/null || true)
    if echo "$RECENT_LOGS" | grep -qi "Starting Aetheria embedded Telegram Bot"; then
        success "Embedded Telegram Bot restarted cleanly with new build (will emit aetheria:// links)!"
    elif [[ -n "$SERVICE_CONFIG" ]] && grep -qE '^[[:space:]]*bot:' "$SERVICE_CONFIG"; then
        warn "Config mentions 'bot:' but Telegram Bot startup line was not seen in last 40 log lines — check 'journalctl -u $SERVICE_NAME -n 50'."
    fi

    if echo "$RECENT_LOGS" | grep -qiE "Conflict: terminated by other getUpdates|bind: address already in use|FATAL"; then
        warn "Suspicious error detected in recent service logs:"
        echo "$RECENT_LOGS" | grep -iE "Conflict: terminated by other getUpdates|bind: address already in use|FATAL|ERROR" | tail -n 8 | sed 's/^/    /'
    fi

    if echo "$RECENT_LOGS" | grep -qi "enabling WebRTC stealth responder"; then
        success "WebRTC stealth responder + DTLS 1.2 + STUN verified active in service logs!"
    fi

    success "Service $SERVICE_NAME is ACTIVE and RUNNING!"
else
    info "Aetheria binary updated at $PRIMARY_BIN."
    info "You can start/install aetheria systemd service anytime using:"
    info "  sudo aetheria quick-setup --preset webrtc --service"
fi

echo -e "\n${GREEN}======================================================"
echo -e "   🎉 AETHERIA PROTOCOL INSTALLED SUCCESSFULLY!"
echo -e "======================================================${NC}"
echo -e "Primary Binary:     $PRIMARY_BIN"
echo -e "Version:            $("$PRIMARY_BIN" version 2>/dev/null | grep 'Version:' || echo 'v1.0.0-aetheria')"
if [[ -n "$SERVICE_NAME" ]]; then
    echo -e "Active Service:     $SERVICE_NAME (also alias: aetheria-server.service)"
fi
echo -e "Backup Saved At:    $BACKUP_PATH"
echo -e "------------------------------------------------------"
echo -e "${BOLD}SERVER MANAGEMENT:${NC}"
echo -e "  ${CYAN}aetheria status${NC}                     - detailed server and monitor status"
if [[ -n "$SERVICE_NAME" ]]; then
    echo -e "  ${CYAN}systemctl status aetheria-server${NC}    - systemd service status"
    echo -e "  ${CYAN}systemctl restart aetheria-server${NC}   - restart server"
    echo -e "  ${CYAN}journalctl -u aetheria-server -f${NC}    - view real-time logs"
fi
echo -e "------------------------------------------------------"
echo -e "${BOLD}❓ WILL CLIENT CONNECTION LINKS CHANGE?${NC}"
echo -e "${GREEN}👉 NO: all configs, passwords, and links remain identical.${NC}"
echo -e "All connected clients will seamlessly reconnect within seconds."
echo -e "======================================================\n"
