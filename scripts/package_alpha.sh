#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# DRØGR — Alpha Release Packager
#
# Creates a clean DROGR_v1.0.0_Alpha.zip with:
#   • Full source tree (lib/, rust/, test/, tool/, scripts/)
#   • Strategic docs (MANIFESTO, REPRODUCIBLE_BUILD, THREAT_MODEL_AUDIT)
#   • CI pipeline (.github/workflows/)
#   • SHA256SUMS.txt of all source files
#   • RELEASE_NOTES.md
#
# Usage:
#   chmod +x scripts/package_alpha.sh
#   ./scripts/package_alpha.sh
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

VERSION="v1.0.0_Alpha"
RELEASE_DIR="DROGR_${VERSION}"
ZIP_FILE="${RELEASE_DIR}.zip"

echo ""
echo "╔══════════════════════════════════════════════════════════════╗"
echo "║          DRØGR — Alpha Release Packager                     ║"
echo "╚══════════════════════════════════════════════════════════════╝"
echo ""

# ── Clean previous build ──────────────────────────────────────────────────
rm -rf "$RELEASE_DIR" "$ZIP_FILE" 2>/dev/null || true

# ── Create release directory structure ────────────────────────────────────
mkdir -p "${RELEASE_DIR}/drogr"

# ── Copy source tree (excluding build artifacts) ─────────────────────────
echo "  [1/7] Copying source tree…"

# Core directories
for dir in lib rust test tool scripts .github; do
  if [ -d "$dir" ]; then
    cp -r "$dir" "${RELEASE_DIR}/drogr/"
  fi
done

# Root files
for file in pubspec.yaml pubspec.lock analysis_options.yaml \
            README.md MANIFESTO.md REPRODUCIBLE_BUILD.md \
            THREAT_MODEL_AUDIT.md; do
  if [ -f "$file" ]; then
    cp "$file" "${RELEASE_DIR}/drogr/"
  fi
done

# ── Remove any build artifacts that snuck in ──────────────────────────────
echo "  [2/7] Cleaning build artifacts…"
rm -rf "${RELEASE_DIR}/drogr/build" 2>/dev/null || true
rm -rf "${RELEASE_DIR}/drogr/.dart_tool" 2>/dev/null || true
rm -rf "${RELEASE_DIR}/drogr/rust/target" 2>/dev/null || true
find "${RELEASE_DIR}" -name ".DS_Store" -delete 2>/dev/null || true
find "${RELEASE_DIR}" -name "Thumbs.db" -delete 2>/dev/null || true

# ── Generate SHA256SUMS.txt ──────────────────────────────────────────────
echo "  [3/7] Computing checksums…"
(
  cd "${RELEASE_DIR}/drogr"
  find . -type f -name "*.dart" -o -name "*.yaml" -o -name "*.toml" \
       -o -name "*.rs" -o -name "*.md" -o -name "*.sh" -o -name "*.yml" \
    | sort \
    | xargs shasum -a 256
) > "${RELEASE_DIR}/SHA256SUMS.txt"

# ── Build obfuscated release APK ─────────────────────────────────────────
echo "  [4/7] Building obfuscated release APK…"
flutter pub get
flutter build apk --release --obfuscate --split-debug-info=build/debug-info --split-per-abi

# ── Archive debug symbols (required for crash symbolication) ──────────────
echo "  [5/7] Archiving debug symbols…"
SYMBOL_DIR="symbols/${VERSION}_$(date +%Y%m%d_%H%M%S)"
mkdir -p "$SYMBOL_DIR"
if [ -d "build/debug-info" ]; then
  cp -r build/debug-info/* "$SYMBOL_DIR/"
  echo "  → Dart symbols archived to: ${SYMBOL_DIR}/"
  echo "  → Use 'flutter symbolize -i <stacktrace> -d ${SYMBOL_DIR}/' to decode crashes"
else
  echo "  ⚠ No debug-info found — skipping Dart symbol archive."
fi

# Archive R8/ProGuard mapping (required for Kotlin/Java crash decoding)
MAPPING_FILE="build/app/outputs/mapping/release/mapping.txt"
if [ -f "$MAPPING_FILE" ]; then
  cp "$MAPPING_FILE" "$SYMBOL_DIR/mapping.txt"
  echo "  → ProGuard mapping archived to: ${SYMBOL_DIR}/mapping.txt"
else
  echo "  ⚠ No R8 mapping.txt found — skipping ProGuard mapping archive."
fi

# ── Generate RELEASE_NOTES.md ────────────────────────────────────────────
echo "  [6/7] Generating release notes…"
cat > "${RELEASE_DIR}/RELEASE_NOTES.md" << 'NOTES'
# DRØGR v1.0.0-alpha — Release Notes

**Date:** February 15, 2026
**Classification:** Private Alpha — Trusted Testers Only

---

## What's Included

### Cryptography
- Argon2id KDF (64 MiB, 3 iterations, parallelism 2, 64-byte output)
- X25519 Diffie-Hellman key exchange
- AES-256-GCM authenticated encryption
- HKDF-SHA256 key derivation
- Signal Protocol Double Ratchet with forward secrecy
- Kyber-768 (ML-KEM) integration points documented for H2 2026

### Networking
- OHTTP (RFC 9458) signaling via Rust FFI bridge
- Staggered ICE: relay-first → Seamless Swap → direct P2P
- 16 KB MTU chunking with backpressure (bufferedAmount < 64 KB)
- 64-chunk replay buffer for zero-loss transport swap
- Ephemeral TURN credentials with auto-refresh
- ICE restart on Wi-Fi ↔ 5G transitions
- Decoy traffic engine (traffic analysis resistance)

### Privacy
- RAM-only storage — zero disk persistence
- SecureBytes wrapper with explicit zeroing
- WeakReference-based memory monitor
- 5-minute auto-wipe on app background
- FLAG_SECURE (Android) / blur overlay (iOS)
- Privacy-mode notifications ("New Secure Message")
- Quick Nuke (one-tap RAM wipe)
- OHTTP-blinded signaling (zero metadata)

### UI
- Stealth-purple dark theme (#9B72FF)
- Shield indicator (Yellow = Relay, Green = Direct P2P)
- Developer Overlay (ICE candidate audit + Ratchet state)
- Monospaced secret entry with role selection

### Quality
- 5 integration test suites
- Final Guard static security audit script
- GitHub Actions CI with reproducible APK/IPA builds
- SHA-256 checksum verification

---

## Known Limitations

1. **Flutter SDK required** — App must be compiled from source.
2. **OHTTP relay not included** — You must deploy your own relay server.
3. **Kyber-768 not yet active** — Awaiting NIST FIPS 203 finalization.
4. **Native platform channels** — Android Kotlin and iOS Swift stubs
   provided as comments; must be implemented for production.

---

## Verification

```bash
# Verify source integrity
cat SHA256SUMS.txt

# Run the security audit
cd drogr
dart run tool/final_guard_audit.dart

# Build from source (see REPRODUCIBLE_BUILD.md)
flutter pub get
flutter build apk --release --obfuscate --split-debug-info=build/debug-info --split-per-abi
```

---

*Trust the math, not the server.*
NOTES

# ── Create ZIP archive ───────────────────────────────────────────────────
echo "  [7/7] Creating source archive…"
if command -v zip &>/dev/null; then
  zip -r "$ZIP_FILE" "$RELEASE_DIR" -x "*.DS_Store"
elif command -v tar &>/dev/null; then
  tar -czf "${RELEASE_DIR}.tar.gz" "$RELEASE_DIR"
  ZIP_FILE="${RELEASE_DIR}.tar.gz"
else
  echo "  ⚠ Neither zip nor tar found — directory left uncompressed."
  ZIP_FILE="(directory: ${RELEASE_DIR}/)"
fi

echo ""
echo "──────────────────────────────────────────────────────────────"
echo "  ✓ Alpha release packaged: ${ZIP_FILE}"
echo ""

# Count files
FILE_COUNT=$(find "${RELEASE_DIR}" -type f | wc -l | tr -d ' ')
echo "  Files:    ${FILE_COUNT}"
if [ -f "$ZIP_FILE" ] && [ "$ZIP_FILE" != "(directory: ${RELEASE_DIR}/)" ]; then
  SIZE=$(du -sh "$ZIP_FILE" | cut -f1)
  echo "  Size:     ${SIZE}"
fi
echo "  Checksum: $(shasum -a 256 "$ZIP_FILE" 2>/dev/null | cut -d' ' -f1 || echo 'N/A')"
echo ""
echo "  Ghost protocol ready for deployment."
echo "──────────────────────────────────────────────────────────────"
