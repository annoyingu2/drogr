#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# DRØGR — Multi-Device Launch Script
#
# Launches DRØGR on ALL connected physical devices simultaneously with
# synchronized, colour-coded log output.
#
# Usage:
#   chmod +x scripts/run_all.sh
#   ./scripts/run_all.sh            # Run in debug mode
#   ./scripts/run_all.sh --release  # Run in release mode
#   ./scripts/run_all.sh --profile  # Run in profile mode
#
# Prerequisites:
#   • Flutter SDK on PATH
#   • At least two physical devices connected (USB or wireless)
#   • `adb devices` / `xcrun xctrace list devices` showing target devices
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

# ── Colour codes for per-device log differentiation ──────────────────────────
COLORS=(
  "\033[1;35m"  # Magenta  (Device 1)
  "\033[1;36m"  # Cyan     (Device 2)
  "\033[1;33m"  # Yellow   (Device 3)
  "\033[1;32m"  # Green    (Device 4)
  "\033[1;34m"  # Blue     (Device 5)
  "\033[1;31m"  # Red      (Device 6)
)
RESET="\033[0m"

BUILD_MODE="${1:---debug}"

# ── Validate Flutter is available ────────────────────────────────────────────
if ! command -v flutter &>/dev/null; then
  echo -e "\033[1;31m[ERROR] Flutter SDK not found on PATH.\033[0m"
  exit 1
fi

# ── Discover connected devices ───────────────────────────────────────────────
echo -e "\033[1;35m╔══════════════════════════════════════════════════════════════╗\033[0m"
echo -e "\033[1;35m║              DRØGR — Multi-Device Launcher                  ║\033[0m"
echo -e "\033[1;35m╚══════════════════════════════════════════════════════════════╝\033[0m"
echo ""

DEVICES=$(flutter devices --machine 2>/dev/null | python3 -c "
import sys, json
try:
    devices = json.load(sys.stdin)
    for d in devices:
        if d.get('isSupported', False) and d.get('targetPlatform', '') != 'web-javascript':
            print(d['id'] + '|' + d.get('name', 'Unknown'))
except:
    pass
" 2>/dev/null || true)

if [ -z "$DEVICES" ]; then
  echo -e "\033[1;31m[ERROR] No supported physical devices found.\033[0m"
  echo "Run 'flutter devices' to check connected devices."
  exit 1
fi

DEVICE_COUNT=$(echo "$DEVICES" | wc -l | tr -d ' ')
echo -e "Found ${DEVICE_COUNT} device(s):"
echo ""

# ── Print device list ────────────────────────────────────────────────────────
IDX=0
while IFS='|' read -r DEVICE_ID DEVICE_NAME; do
  COLOR="${COLORS[$((IDX % ${#COLORS[@]}))]}"
  echo -e "  ${COLOR}[$((IDX + 1))] ${DEVICE_NAME} (${DEVICE_ID})${RESET}"
  IDX=$((IDX + 1))
done <<< "$DEVICES"
echo ""

# ── Launch on all devices in parallel ────────────────────────────────────────
echo -e "\033[1;35mLaunching DRØGR on all devices (${BUILD_MODE})…\033[0m"
echo ""

PIDS=()
IDX=0
LOG_DIR="/tmp/drogr_logs_$$"
mkdir -p "$LOG_DIR"

while IFS='|' read -r DEVICE_ID DEVICE_NAME; do
  COLOR="${COLORS[$((IDX % ${#COLORS[@]}))]}"
  LOG_FILE="${LOG_DIR}/device_${IDX}.log"
  TAG="[${DEVICE_NAME}]"

  # Launch flutter run in background, piping through colour-coded prefix.
  (
    flutter run \
      -d "$DEVICE_ID" \
      "$BUILD_MODE" \
      2>&1 | while IFS= read -r line; do
        echo -e "${COLOR}${TAG}${RESET} ${line}"
      done
  ) > "$LOG_FILE" 2>&1 &

  PID=$!
  PIDS+=("$PID")
  echo -e "  ${COLOR}▶ Started on ${DEVICE_NAME} (PID: ${PID})${RESET}"
  IDX=$((IDX + 1))
done <<< "$DEVICES"

echo ""
echo -e "\033[1;35m──────────────────────────────────────────────────────────────\033[0m"
echo -e "  Logs: ${LOG_DIR}/"
echo -e "  Press Ctrl+C to stop all instances."
echo -e "\033[1;35m──────────────────────────────────────────────────────────────\033[0m"
echo ""

# ── Tail all logs to stdout ──────────────────────────────────────────────────
# Wait briefly for log files to be created.
sleep 2

# If 'tail' supports -F, use it; otherwise use -f.
tail -F "${LOG_DIR}"/device_*.log 2>/dev/null &
TAIL_PID=$!

# ── Trap Ctrl+C to clean up all processes ────────────────────────────────────
cleanup() {
  echo ""
  echo -e "\033[1;31m[NUKE] Stopping all DRØGR instances…\033[0m"

  for PID in "${PIDS[@]}"; do
    kill "$PID" 2>/dev/null || true
  done
  kill "$TAIL_PID" 2>/dev/null || true

  # Clean up log files.
  rm -rf "$LOG_DIR" 2>/dev/null || true

  echo -e "\033[1;35mAll instances stopped. Ghost protocol complete.\033[0m"
  exit 0
}

trap cleanup SIGINT SIGTERM

# ── Wait for all background processes ────────────────────────────────────────
for PID in "${PIDS[@]}"; do
  wait "$PID" 2>/dev/null || true
done

cleanup
