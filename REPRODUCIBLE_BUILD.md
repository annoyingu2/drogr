# Reproducible Build — DRØGR

This document explains how to independently rebuild the release APK and verify that the binary you produce is byte-identical to the one published on Codeberg releases.

> **Goal:** If you do not trust the project maintainers, you can verify that the published APK contains exactly the source code in this repository — nothing more, nothing less.

---

## 1. Pinned Toolchain

Reproducibility requires every build input to be pinned. The official release is produced with:

| Component | Version | Source |
|---|---|---|
| Flutter SDK | `3.41.1` (stable channel) | https://docs.flutter.dev/release/archive |
| Dart SDK | `3.11.0` (bundled with Flutter 3.41.1) | — |
| Rust toolchain | `1.93.1` (stable) | `rustup` |
| Android NDK | `r27c` (27.2.12479018) | https://developer.android.com/ndk/downloads |
| Android SDK | Platform `android-34`, build-tools `34.0.0` | `sdkmanager` |
| JDK | Temurin 17 (LTS) | https://adoptium.net |
| Gradle | as pinned in `android/gradle/wrapper/gradle-wrapper.properties` | — |

All versions are also pinned in `.github/workflows/build.yml`, which is the canonical build recipe.

---

## 2. Source Verification

Before you build, verify you have the exact source the release was built from.

```bash
git clone https://codeberg.org/drogr-dev/drogr.git
cd drogr
git checkout v1.0.0
git verify-tag v1.0.0          # optional: verify the signed tag
```

The commit SHA the release was built from is included in the release notes on Codeberg.

---

## 3. Build the Rust FFI Library

DRØGR's Argon2id + X25519 implementation is in Rust and is linked into the APK as a shared library per ABI.

```bash
rustup install 1.93.1
rustup default 1.93.1
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android

cd rust
cargo build --release --target aarch64-linux-android
cargo build --release --target armv7-linux-androideabi
cargo build --release --target x86_64-linux-android
cd ..
```

The resulting `.so` files must be placed under `android/app/src/main/jniLibs/<abi>/libdrogr_crypto.so`. The repo already contains these prebuilt artifacts; if you replace them with locally-built versions, their SHA-256 must match the ones below:

```
android/app/src/main/jniLibs/arm64-v8a/libdrogr_crypto.so
android/app/src/main/jniLibs/armeabi-v7a/libdrogr_crypto.so
android/app/src/main/jniLibs/x86_64/libdrogr_crypto.so
```

The expected hashes are published in `SHA256SUMS.txt` attached to each release.

---

## 4. Build the Release APK

```bash
flutter --version    # must report 3.41.1 / Dart 3.11.0
flutter pub get
flutter build apk --release --split-per-abi
```

Output:
```
build/app/outputs/flutter-apk/app-arm64-v8a-release.apk
build/app/outputs/flutter-apk/app-armeabi-v7a-release.apk
build/app/outputs/flutter-apk/app-x86_64-release.apk
```

---

## 5. Verify the SHA-256

Compare your build against the published checksums:

```bash
cd build/app/outputs/flutter-apk
sha256sum *.apk
```

The output must match `SHA256SUMS.txt` from the Codeberg release page.

```bash
# Download the published checksum file and compare
curl -LO https://codeberg.org/drogr-dev/drogr/releases/download/v1.0.0/SHA256SUMS.txt
sha256sum --check SHA256SUMS.txt
```

If every line reports `OK`, the binary on Codeberg was built from exactly this source tree with no hidden modifications.

---

## 6. Sources of Non-Determinism (and how they are eliminated)

Reproducible builds are fragile. The following inputs would otherwise vary between machines and are explicitly controlled:

- **Build timestamps** — `SOURCE_DATE_EPOCH` is set from the tag commit date in CI.
- **APK ZIP ordering** — `flutter build apk` uses a sorted ZIP layout in release mode.
- **Signing** — release APKs are signed with a deterministic v2/v3 signature scheme. The signing certificate fingerprint is published in the release notes; replace `key.properties` with your own keystore if you only want to verify the unsigned APK (`flutter build apk --release --no-shrink` and compare the unsigned `.ap_` intermediate).
- **Dart kernel snapshots** — pinned Flutter version eliminates snapshot drift.
- **R8/ProGuard** — `proguard-rules.pro` is checked in; `mapping.txt` is archived per release.

---

## 7. CI Reference Build

The authoritative reference build is produced by GitHub-style Actions in [.github/workflows/build.yml](.github/workflows/build.yml). The CI logs for the release tag are public and constitute the definitive record of what was built and how.

---

## 8. Reporting a Mismatch

If your locally-built APK does **not** match the published SHA-256, this is a serious finding. Please open an issue at https://codeberg.org/drogr-dev/drogr/issues with:

- Your host OS and version
- Output of `flutter doctor -v` and `rustc --version`
- Your computed checksums
- The commit SHA you built from

Do **not** install the published APK until the discrepancy is resolved.

---

*Trust the math, not the server — and verify the binary, not the maintainer.*
