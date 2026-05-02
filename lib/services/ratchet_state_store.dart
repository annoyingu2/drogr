// ─────────────────────────────────────────────────────────────────────────────
// RatchetStateStore — Encrypted Persistence for Double Ratchet State
//
// Encrypts the serialized DoubleRatchet state (chain keys, DH pairs,
// counters) with AES-256-GCM and stores it via flutter_secure_storage
// (Android Keystore / iOS Keychain) + a local file.
//
// The encryption key is stored in flutter_secure_storage; the ciphertext
// is stored on disk in the app's private directory.
//
// Security guarantees:
//   • Encryption key never touches disk in plaintext (Keystore-backed).
//   • Each save uses a fresh random 12-byte nonce.
//   • The store can be wiped instantly via nuke().
//   • Gated behind the "Message History" privacy toggle — disabled by default.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path_provider/path_provider.dart';

// ═════════════════════════════════════════════════════════════════════════════
// CONSTANTS
// ═════════════════════════════════════════════════════════════════════════════

/// flutter_secure_storage key prefix for ratchet state encryption keys.
const String _kRatchetKeyPrefix = 'drogr_ratchet_key_';

/// Subdirectory within the app's private directory.
const String _kRatchetDir = 'drogr_ratchet';

// ═════════════════════════════════════════════════════════════════════════════
// RATCHET STATE STORE
// ═════════════════════════════════════════════════════════════════════════════

class RatchetStateStore {
  final String roomId;
  final FlutterSecureStorage _secureStorage;
  final AesGcm _aesGcm = AesGcm.with256bits();
  final Random _rng = Random.secure();

  SecretKey? _encryptionKey;
  File? _stateFile;
  bool _initialized = false;

  RatchetStateStore({
    required this.roomId,
    FlutterSecureStorage? secureStorage,
  }) : _secureStorage = secureStorage ?? const FlutterSecureStorage();

  static void _log(String msg) {
    if (kDebugMode) debugPrint('[RatchetStore] $msg');
  }

  /// Whether a persisted state exists for this room (check before restore).
  bool get hasPersistedState {
    final exists = _initialized && _stateFile != null && _stateFile!.existsSync();
    _log('hasPersistedState: $_initialized, file=${_stateFile?.path}, exists=$exists');
    return exists;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // INITIALIZATION
  // ═══════════════════════════════════════════════════════════════════════════

  /// Initialize the store: load or generate encryption key, resolve file path.
  Future<void> initialize() async {
    if (_initialized) return;

    // ── 1. Resolve store directory (noBackup-safe) ─────────────────────
    // getApplicationSupportDirectory() maps to Android's internal filesDir
    // which is NOT included in Auto Backup by default. Combined with
    // allowBackup="false" + data_extraction_rules.xml, this gives
    // triple-layer protection against ghost data in cloud backups.
    final appDir = await getApplicationSupportDirectory();
    final storeDir = Directory('${appDir.path}/$_kRatchetDir');
    if (!storeDir.existsSync()) {
      await storeDir.create(recursive: true);
    }

    // Sanitize room ID for filename.
    final safeRoomId = roomId.replaceAll(RegExp(r'[^a-zA-Z0-9]'), '_');
    _stateFile = File('${storeDir.path}/${safeRoomId}_ratchet.vsp');

    // ── 2. Load or generate encryption key ─────────────────────────────
    final keyId = '$_kRatchetKeyPrefix$safeRoomId';
    String? existingKey;
    try {
      existingKey = await _secureStorage.read(key: keyId);
    } catch (_) {
      // Keystore failure — generate a fresh key (old ratchet state is lost,
      // acceptable for forward secrecy).
    }

    if (existingKey != null) {
      final keyBytes = base64Decode(existingKey);
      _encryptionKey = SecretKey(keyBytes);
    } else {
      // Generate a fresh 256-bit key.
      final keyBytes = List<int>.generate(32, (_) => _rng.nextInt(256));
      _encryptionKey = SecretKey(keyBytes);
      await _secureStorage.write(
        key: keyId,
        value: base64Encode(keyBytes),
      );
      // Zero the local copy.
      for (var i = 0; i < keyBytes.length; i++) {
        keyBytes[i] = 0;
      }
    }

    _initialized = true;
    _log('initialized for room ${safeRoomId.substring(0, 8)}…');
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // SAVE
  // ═══════════════════════════════════════════════════════════════════════════

  /// Encrypt and persist the ratchet state map.
  Future<void> save(Map<String, dynamic> stateMap) async {
    if (!_initialized || _encryptionKey == null || _stateFile == null) return;

    try {
      // Serialize to JSON bytes.
      final jsonBytes = utf8.encode(jsonEncode(stateMap));

      // Encrypt with AES-256-GCM and a fresh nonce.
      final nonce = List<int>.generate(12, (_) => _rng.nextInt(256));
      final secretBox = await _aesGcm.encrypt(
        jsonBytes,
        secretKey: _encryptionKey!,
        nonce: nonce,
      );

      // Pack: [nonce (12)] [ciphertext] [mac (16)]
      final packed = BytesBuilder(copy: false);
      packed.add(Uint8List.fromList(secretBox.nonce));
      packed.add(Uint8List.fromList(secretBox.cipherText));
      packed.add(Uint8List.fromList(secretBox.mac.bytes));

      await _stateFile!.writeAsBytes(packed.toBytes(), flush: true);
    } catch (e) {
      _log('save error: $e');
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // RESTORE
  // ═══════════════════════════════════════════════════════════════════════════

  /// Decrypt and return the persisted ratchet state map, or null if none exists.
  Future<Map<String, dynamic>?> restore() async {
    if (!_initialized || _encryptionKey == null || _stateFile == null) return null;
    if (!_stateFile!.existsSync()) return null;

    try {
      final packed = await _stateFile!.readAsBytes();

      // Minimum: 12 (nonce) + 0 (ciphertext) + 16 (mac) = 28 bytes.
      if (packed.length < 28) {
        _log('restore: file too small (${packed.length} bytes), ignoring');
        return null;
      }

      final nonce = packed.sublist(0, 12);
      final cipherText = packed.sublist(12, packed.length - 16);
      final mac = Mac(packed.sublist(packed.length - 16));

      final secretBox = SecretBox(cipherText, nonce: nonce, mac: mac);
      final plaintext = await _aesGcm.decrypt(
        secretBox,
        secretKey: _encryptionKey!,
      );

      final json = jsonDecode(utf8.decode(plaintext));
      _log('restored ratchet state (${packed.length} bytes)');
      return json as Map<String, dynamic>;
    } catch (e) {
      _log('restore error (corrupted?): $e');
      // If restore fails, delete the corrupted file to avoid repeated errors.
      try {
        await _stateFile!.delete();
      } catch (_) {}
      return null;
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // CHECK (static — no initialization needed)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Check if a persisted ratchet exists for a given room ID, without full init.
  static Future<bool> hasStoredState(String roomId) async {
    try {
      final appDir = await getApplicationSupportDirectory();
      final safeRoomId = roomId.replaceAll(RegExp(r'[^a-zA-Z0-9]'), '_');
      final file = File('${appDir.path}/$_kRatchetDir/${safeRoomId}_ratchet.vsp');
      return file.existsSync();
    } catch (_) {
      return false;
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // NUKE
  // ═══════════════════════════════════════════════════════════════════════════

  /// Securely destroy the persisted ratchet state and its encryption key.
  Future<void> nuke() async {
    // Overwrite file with random data before deleting.
    if (_stateFile != null && _stateFile!.existsSync()) {
      try {
        final len = await _stateFile!.length();
        final junk = Uint8List(len);
        for (var i = 0; i < len; i++) {
          junk[i] = _rng.nextInt(256);
        }
        await _stateFile!.writeAsBytes(junk, flush: true);
        await _stateFile!.delete();
      } catch (e) {
        _log('nuke file error: $e');
      }
    }

    // Delete the encryption key from secure storage.
    try {
      final safeRoomId = roomId.replaceAll(RegExp(r'[^a-zA-Z0-9]'), '_');
      await _secureStorage.delete(key: '$_kRatchetKeyPrefix$safeRoomId');
    } catch (e) {
      _log('nuke key error: $e');
    }

    _encryptionKey = null;
    _initialized = false;
    _log('nuked ratchet state');
  }
}
