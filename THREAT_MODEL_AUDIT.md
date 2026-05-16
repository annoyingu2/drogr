# Threat Model & Security Audit — DRØGR

This document defines what DRØGR defends against, what it explicitly does **not** defend against, and the cryptographic and architectural rationale behind each defense.

> **Read this before installing DRØGR.** A secure tool used outside its threat model is worse than no tool at all.

---

## 1. In-Scope Adversaries

DRØGR is designed to resist the following adversary classes:

| # | Adversary | Capability | Defense |
|---|---|---|---|
| A1 | **Passive network observer** | Reads all traffic between peers and any infrastructure | OHTTP (RFC 9458) blinds signaling; WebRTC payload is AES-256-GCM under Double Ratchet; decoy traffic + jitter + 4 KB padding hides session/idle distinction |
| A2 | **Active network attacker** | Can drop, inject, replay, or reorder packets | DTLS-SRTP integrity on the data channel; Double Ratchet AEAD with per-message nonces rejects replay; mutual authentication via shared offline secret before phase 2 |
| A3 | **Signaling-relay operator** | Operates the public MQTT broker and/or OHTTP relay | OHTTP request encryption + gateway separation: the MQTT broker sees only opaque OHTTP blobs and cannot correlate sender ↔ receiver |
| A4 | **TURN-relay operator** | Operates the TURN server used in Phase 1 | Sees only encrypted DTLS-SRTP between two ephemeral credentials; relay credentials auto-rotate; relay swap to direct P2P after Phase 2 handshake means the relay loses the session entirely |
| A5 | **Compromised peer infrastructure ISP** | Logs IP-to-IP flows | Phase 1 routes via TURN so the peer's ISP sees only peer → TURN traffic. The other peer's identity is never exposed to the local ISP |
| A6 | **Post-session device seizure** | Phone confiscated after the session ends | RAM-only persistence — no SQLite, SharedPreferences, or filesystem writes. On AppLifecycleListener `paused`/`detached` or 5-minute background timeout, `SecureBytes.dispose()` zeroes all keys via `memset(0)`. A cold reboot guarantees no key material survives |
| A7 | **Coerced unlock at border / checkpoint** | Adversary forces user to unlock device | Duress PIN triggers a silent full RAM wipe and shows an empty inbox; biometric unlock can be disabled per-session |
| A8 | **Screenshot / screen-recording malware (non-root)** | Background process tries to capture the chat UI | `FLAG_SECURE` set on the chat window prevents OS screenshot cache and most non-root screen capture; blur overlay applied when the app loses foreground |
| A9 | **Supply chain tampering** | Adversary modifies the published APK | Reproducible builds + per-release SHA-256 published; users can rebuild from source and verify byte-identity. See [REPRODUCIBLE_BUILD.md](REPRODUCIBLE_BUILD.md) |
| A10 | **State-level offline brute force** of the shared secret | Adversary captures encrypted handshake material and attempts dictionary attack | Argon2id with 64 MiB memory, 3 iterations, parallelism 2. At 64 MiB per guess, even a $10M ASIC farm cannot meaningfully attack a high-entropy passphrase |

---

## 2. Out-of-Scope (Explicit Non-Goals)

DRØGR does **not** defend against:

| # | Threat | Why it is out of scope |
|---|---|---|
| O1 | **Compromised endpoint device** | A rooted phone, kernel-level malware, or hardware keylogger defeats every messenger. Use a clean device |
| O2 | **Malicious peer** | The person you're talking to can always screenshot with a second camera, retype messages, or lie. DRØGR is not a DRM system |
| O3 | **Social engineering of the shared secret** | If the offline secret is leaked through a side channel (voice call, written note), there is no cryptographic recovery. Use a high-entropy secret exchanged in person |
| O4 | **Traffic analysis under sustained adversary observation across both endpoints** | A global passive adversary that records both peers' uplinks for hours can in theory correlate decoy and session traffic. DRØGR's decoy engine raises this cost substantially but does not eliminate it for nation-state GPA |
| O5 | **Quantum cryptanalysis of past sessions** | X25519 is **not** post-quantum. An adversary recording today's ciphertext who later builds a CRQC can decrypt. Kyber-768 hybrid KEM is on the roadmap for H2 2026 |
| O6 | **Denial of service** | An attacker who can sustain network disruption can prevent connection. DRØGR provides no anti-censorship layer beyond OHTTP — use Tor / a VPN if censorship is part of your threat model |
| O7 | **Pre-session metadata** | If you publicly announce a session time, or contact a peer over a non-private channel to coordinate, that metadata is outside DRØGR's control |
| O8 | **iOS** | The current release is Android only. The iOS scaffolding exists but is unaudited |

---

## 3. Cryptographic Choices

### 3.1 Key Derivation — Argon2id
- **Parameters:** memory = 64 MiB, time = 3 iterations, parallelism = 2, output = 64 bytes
- **Implementation:** Rust `argon2` crate via FFI; no Dart-side Argon2 path (Dart implementations are 100× slower and timing-leaky)
- **Rationale:** Argon2id was the PHC winner and resists both GPU and side-channel attacks. The chosen parameters target ~500 ms on a mid-range 2024 Android phone

### 3.2 Session Encryption — Double Ratchet
- **Curve:** X25519 (Curve25519, RFC 7748)
- **AEAD:** AES-256-GCM with 96-bit random nonces
- **KDF:** HKDF-SHA256 chain key + message key derivation
- **Property:** Forward secrecy (past messages safe after key compromise) and break-in recovery (future messages safe after a clean DH round)

### 3.3 Signaling — Oblivious HTTP (RFC 9458)
- **Encapsulation:** HPKE (X25519, HKDF-SHA256, AES-128-GCM)
- **Architecture:** Client → Relay (sees blob, not content) → Gateway (sees content, not client IP) → MQTT broker
- **Property:** No single party learns both peer identity and message content

### 3.4 Transport — WebRTC with Staggered ICE
- **Phase 1:** TURN-relay-only ICE candidates; both peers' real IPs hidden
- **Phase 2:** After Double Ratchet authentication, ICE renegotiates with direct candidates and the data channel performs a seamless swap with a 64-chunk replay buffer (zero message loss)

---

## 4. Audit Status

| Component | Status | Notes |
|---|---|---|
| Argon2id parameters | Self-reviewed against OWASP 2024 recommendations | Matches the "Argon2id m=64MB, t=3, p=2" profile |
| Double Ratchet | Built on `signal_protocol` (Open Whisper Systems) | Library itself has been independently audited; DRØGR's usage of it has **not** been externally audited |
| OHTTP integration | Self-reviewed against RFC 9458 | No external audit |
| Memory zeroing | `SecureBytes` + `WeakReference` finalizer | Reviewed; no external audit |
| Reproducible build | Verified against CI artifact | See [REPRODUCIBLE_BUILD.md](REPRODUCIBLE_BUILD.md) |

**Independent cryptographic review is actively solicited.** Please open issues at https://codeberg.org/drogr-dev/drogr/issues or contact the maintainers directly via the address in `pubspec.yaml`.

---

## 5. Disclosure Policy

Vulnerabilities affecting the confidentiality, integrity, or authenticity of DRØGR sessions should be reported privately. Coordinated disclosure window: **90 days** from initial report, extendable by mutual agreement. After 90 days the issue becomes public regardless of fix status.

---

*A threat model is a promise. We list ours so you can decide whether the promise covers you.*
