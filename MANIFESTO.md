# DRØGR — Security Manifesto

**Version 1.0.0-alpha · February 2026**

*A technical declaration for security researchers, cryptographers, and anyone who believes that private communication is a structural right — not a feature toggle.*

---

## I. The Zero-Metadata Guarantee

Every centralized messenger — Signal, Telegram, WhatsApp — requires a registration server that maps your identity to a phone number, an IP address, or a push token. Even when message *content* is encrypted, the **metadata graph** of *who talks to whom, when, and how often* remains fully visible to the operator.

DRØGR eliminates this graph.

Our signaling layer uses **Oblivious HTTP (RFC 9458)** to post and poll encrypted SDP blobs through a relay that is mathematically incapable of correlating sender and receiver. The relay sees an OHTTP-encapsulated request; it cannot read the inner payload, cannot link the request IP to the response IP, and cannot determine whether two requests belong to the same session. The dead-drop address itself is derived from the shared secret via Argon2id, meaning it is *unknowable* to any party that does not already possess the secret.

**There is no user database. There is no phone-number mapping. There is no social graph. The signaling server is a stateless mailbox that cannot distinguish DRØGR traffic from random noise — by design.**

---

## II. The Ephemeral Lease Principle

DRØGR data exists only in volatile RAM, governed by the laws of mathematics rather than the laws of any jurisdiction. This is not a policy — it is an architectural invariant.

- **Key material** is wrapped in `SecureBytes`, a Dart class that zeroes its backing `Uint8List` on disposal and is tracked by `WeakReference` in a `MemoryMonitor`. If the Dart GC collects it, the finalizer wipes it.
- **Session keys** are derived from Argon2id (64 MiB, 3 iterations, parallelism 2) — making offline brute-force prohibitively expensive even against state-level adversaries.
- **The Double Ratchet** (X25519 + HKDF-SHA256 + AES-256-GCM) provides forward secrecy: compromising a single message key reveals nothing about past or future messages.
- **Auto-wipe** triggers after 5 minutes of app backgrounding via `AppLifecycleListener`. The wipe is not "delete from database" — it is `memset(0)` across every key, every ratchet state, and every plaintext buffer.
- **There is no disk persistence.** No SQLite database. No SharedPreferences. No file I/O. A device seizure after session teardown yields exactly zero recoverable bytes.

The only way to obtain DRØGR message content is to be physically present at the device, during the session, looking at the screen. `FLAG_SECURE` (Android) and `UIVisualEffectView` blur (iOS) ensure that even the OS screenshot cache and app-switcher thumbnails contain nothing readable.

---

## III. The Staggered Privacy Model

DRØGR's networking uses a two-phase **Staggered ICE** strategy that prioritizes metadata protection over raw performance:

**Phase 1 — Relay (TURN-only):** The initial WebRTC connection is created with `iceTransportPolicy: relay`. All traffic is routed through a TURN server with ephemeral, auto-rotating credentials. Neither peer's IP address is ever exposed to the other during this phase. The ICE candidate filter additionally discards any `.local` (mDNS) or `host` candidates to prevent local network topology leaks.

**Phase 2 — Direct P2P (Seamless Swap):** Only after the Double Ratchet handshake completes — confirming mutual authentication — does DRØGR create a *second* peer connection with `iceTransportPolicy: all`. A 64-chunk replay buffer ensures zero message loss during the sub-100ms swap window. The user sees the Shield icon transition from **yellow** (relay) to **green** (direct P2P).

This model defends against a critical threat: **IP correlation during discovery.** If a direct connection were attempted immediately, a network observer could trivially link the two endpoints. By forcing all discovery traffic through a TURN relay, DRØGR ensures that the only entity that ever sees both IPs is the TURN server itself — and TURN credentials are ephemeral, rotated, and delivered via OHTTP, so the TURN server cannot correlate sessions across time.

---

## IV. What We Refuse To Build

- **No user accounts.** Identity is a shared secret, not a phone number.
- **No contact lists.** There is no server to store them.
- **No message history.** RAM is the only storage medium.
- **No read receipts.** Metadata is the enemy.
- **No typing indicators.** Side-channel leakage is the enemy.
- **No cloud backups.** Persistence is the enemy.

---

## V. Quantum Horizon

DRØGR's cryptographic stack is designed for a clean migration to **ML-KEM (Kyber-768)** once NIST FIPS 203 finalizes and the Rust `ohttp` crate ships PQC support (estimated H2 2026). The integration point is documented in `crypto_service.dart`: a hybrid dual-KDF construction (`HKDF(X25519_SS ‖ Kyber_SS)`) that preserves classical security while adding quantum resistance. Until then, DRØGR's 256-bit X25519 + AES-GCM stack provides 128-bit security against classical adversaries — the same level as Signal Protocol.

---

## VI. Threat Model Summary

| Threat | Mitigation | Status |
|---|---|---|
| Server compromise | No server stores user data; signaling is stateless OHTTP | ✓ Active |
| Network surveillance | TURN relay hides IPs; OHTTP hides signaling metadata | ✓ Active |
| Device seizure (post-session) | RAM-only; auto-wipe; `SecureBytes` zeroing | ✓ Active |
| Device seizure (mid-session) | FLAG_SECURE; blur overlay; Quick Nuke | ✓ Active |
| Quantum computing (CRQC) | Kyber-768 hybrid KEM placeholder | ◐ Planned |
| Supply chain tampering | Reproducible builds; source-verifiable APK | ✓ Active |

---

*DRØGR is not a product. It is a protocol implementation that demonstrates what private communication looks like when you remove every server, every account, and every piece of persistent state from the architecture. The result is a system where the only trust assumption is the shared secret between two human beings.*

**— The DRØGR Project, February 2026**
