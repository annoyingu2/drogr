# DRØGR

> **Ephemeral serverless P2P messenger with Ghost Protocol.**  
> No accounts. No servers. No history. No trace.

[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)
[![Platform: Android](https://img.shields.io/badge/Platform-Android-green.svg)]()
[![Flutter](https://img.shields.io/badge/Flutter-3.41.1-blue.svg)]()
[![Rust](https://img.shields.io/badge/Rust-1.93.1-orange.svg)]()

---

## What Is DRØGR?

DRØGR is an Android messenger built on one principle: **communication should leave no trace**. Every session is derived from a shared offline secret, runs in volatile RAM only, and auto-destructs when the app backgrounds. There is no registration, no phone number, no backend to subpoena, and no message that survives a reboot.

The **Ghost Protocol** is the network layer that makes DRØGR sessions invisible: Oblivious HTTP signaling (RFC 9458), Staggered ICE with relay-only initial connection, Double Ratchet forward secrecy, and a decoy traffic engine that makes active sessions indistinguishable from idle noise.

---

## Security Fortress

| Layer | Technology | Guarantee |
|---|---|---|
| **Key derivation** | Argon2id — 64 MiB / 3 iter / p=2 (Rust FFI) | Brute-force prohibitive, even at state level |
| **Session encryption** | AES-256-GCM + Double Ratchet (X25519 + HKDF-SHA256) | Forward secrecy + break-in recovery |
| **Signaling privacy** | Oblivious HTTP (RFC 9458) dead-drop | Relay cannot correlate sender ↔ receiver |
| **IP protection** | Staggered ICE — TURN-relay-first, swap after auth | No IP exposure during discovery |
| **Traffic analysis** | Decoy engine + 4 KB MTU-consistent padding + 500–3000 ms jitter | Session indistinguishable from noise |
| **Screen security** | FLAG_SECURE + blur overlay on background | OS screenshot cache contains nothing readable |
| **Memory security** | `SecureBytes` with `memset(0)` on dispose + `WeakReference` finalizer | Key material zeroed from heap on disposal |
| **Persistence** | RAM-only — no SQLite, no SharedPreferences, no file I/O | Seized device post-session: zero recoverable bytes |
| **Auto-wipe** | AppLifecycleListener triggers full wipe after 5 min background | Unattended device clears itself |
| **Biometric lock** | Biometric prompt + duress PIN triggers silent wipe | Coercion-resistant unlock |
| **Emergency nuke** | Triple-tap gesture — full wipe in < 1 second | Immediate physical-threat response |
| **Reproducible builds** | Deterministic APK — independently verifiable | Supply chain integrity |

---

## Ghost Protocol: How It Works

```
Peer A                    Public MQTT Broker              Peer B
  │                            │                            │
  │── OHTTP-wrapped SDP ──────►│                            │
  │                            │◄── OHTTP-wrapped SDP ──────│
  │                            │                            │
  │◄═══════════ TURN relay (relay-only ICE) ═══════════════►│
  │      (neither IP visible to the other peer)             │
  │                            │                            │
  │◄═══════ Double Ratchet handshake + mutual auth ════════►│
  │                            │                            │
  │◄═══════════ Seamless swap: TURN → direct P2P ══════════►│
  │         (64-chunk replay buffer, zero message loss)     │
```

**Phase 1 — Relay only:** All traffic routes through TURN with ephemeral auto-rotating credentials. Neither peer's IP is exposed to the other.

**Phase 2 — Direct P2P:** Only after the Double Ratchet handshake confirms mutual authentication does DRØGR attempt a direct connection. The UI shield transitions yellow → green.

---

## Stack

- **Flutter 3.41.1 / Dart 3.11.0** — cross-platform UI and application logic
- **Rust 1.93.1** — native Argon2id + X25519 implementation via FFI
- **WebRTC** — encrypted data channels for P2P messaging
- **MQTT** — anonymous SDP signaling + relay fallback
- **signal_protocol** — Double Ratchet (X25519 + HKDF-SHA256 + AES-256-GCM)

---

## Requirements

- Android 5.0+ (API 21)
- No internet account required
- Both peers must share a secret offline before the first session

---

## Download (Android APK)

The easiest way to get DRØGR is to install the signed release APK directly. No Play Store, no account, no telemetry.

**[⬇ Download DRØGR v1.0.0 for Android](https://codeberg.org/drogr-dev/drogr/raw/branch/main/releases/drogr-v1.0.0.apk)** &nbsp;·&nbsp; [SHA-256](releases/drogr-v1.0.0.apk.sha256)

### Install steps

1. On your Android device, open the link above and download the APK.
2. When prompted, allow installation from your browser (Settings → Apps → Browser → *Install unknown apps*).
3. Open the downloaded file and tap **Install**.
4. Launch DRØGR. No sign-up. No account. You're done.

### Verify the download (recommended)

The APK is shipped together with its SHA-256 checksum at [`releases/drogr-v1.0.0.apk.sha256`](releases/drogr-v1.0.0.apk.sha256). Verify before installing so you know the APK has not been tampered with in transit:

```bash
# On Linux / macOS / WSL / Termux
sha256sum -c drogr-v1.0.0.apk.sha256

# On Windows PowerShell
Get-FileHash drogr-v1.0.0.apk -Algorithm SHA256
```

The expected hash is:

```
95f51251819e599a6c42d10282415d824303921f8ae9d81f0ce111cd1670b7df
```

If the computed hash matches, the APK is authentic.

> If you do not trust the published binary, you can rebuild it yourself and confirm it is byte-identical — see [REPRODUCIBLE_BUILD.md](REPRODUCIBLE_BUILD.md).

---

## Build from Source

```bash
# Clone
git clone https://codeberg.org/drogr-dev/drogr.git
cd drogr

# Install Flutter dependencies
flutter pub get

# Build Rust FFI library
cd rust && cargo build --release
cd ..

# Run on connected device
flutter run --release
```

For a reproducible release APK, see [REPRODUCIBLE_BUILD.md](REPRODUCIBLE_BUILD.md).

---

## Threat Model

See [THREAT_MODEL_AUDIT.md](THREAT_MODEL_AUDIT.md) for the full audit covering:
- Server compromise
- Network surveillance and traffic analysis
- Device seizure (mid-session and post-session)
- IP correlation during discovery
- Quantum computing (Kyber-768 hybrid KEM — planned H2 2026)
- Supply chain tampering

---

## Project Philosophy

DRØGR is not a product. It is a protocol implementation that demonstrates what private communication looks like when you remove every server, every account, and every piece of persistent state from the architecture.

See [MANIFESTO.md](MANIFESTO.md) for the full security philosophy.

---

## Contributing

Contributions welcome — especially cryptographic review, Android hardening, and Rust FFI improvements.

Please read the threat model and manifesto before opening a PR. All changes must preserve the zero-persistence and zero-metadata invariants.

---

## Support the Project

If DRØGR has been useful to you, consider a donation:

**Monero (XMR):**
```
47Qb7EEUvzPdfVigar9nSv8Vb2pQKbTyNRXHjeYpXnqPbNK34Bq7hMR8Q6fYX9voG52nSYZWfVMQghsPb7mQmhYpMAdXGhF
```

**Bitcoin (BTC):**
```
bc1q44ah3uexxy7a2j9c90fjjhcxwl60rcknh4v26f
```

---

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).

Copyright (C) 2026 The DRØGR Project
