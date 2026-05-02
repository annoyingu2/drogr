// ─────────────────────────────────────────────────────────────────────────────
// Double Ratchet — Session-Only, Ephemeral Implementation
//
// Implements the Signal Protocol Double Ratchet algorithm using X25519 DH
// ratchets with HKDF-SHA256 chain/message key derivation and AES-256-GCM
// message encryption.
//
// Key differences from standard Signal:
//   • No Registration ID or PreKey server — identity is derived from Argon2id.
//   • No persistent storage — all state lives in RAM and is zeroed on dispose.
//   • "Immediate Start" — both peers derive each other's public keys from
//     the shared secret, so the ratchet can initialise without a 3-message
//     handshake (X3DH is replaced by the deterministic seed).
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;

import 'secure_bytes.dart';

// ─── Constants ───────────────────────────────────────────────────────────────

const int _maxSkip = 256; // Max skipped message keys to store

// ─── Data Types ──────────────────────────────────────────────────────────────

/// A single ratchet message header, sent alongside every ciphertext.
class RatchetHeader {
  /// Sender's current DH ratchet public key.
  final SimplePublicKey dhPublicKey;

  /// Message number in the current sending chain.
  final int messageNumber;

  /// Length of the previous sending chain (for skipped-key bookkeeping).
  final int previousChainLength;

  const RatchetHeader({
    required this.dhPublicKey,
    required this.messageNumber,
    required this.previousChainLength,
  });

  /// Serialize to bytes: [32-byte pubkey | 4-byte msgNum | 4-byte prevLen]
  Uint8List encode() {
    final buf = BytesBuilder(copy: false);
    buf.add(Uint8List.fromList(dhPublicKey.bytes));
    buf.add(_uint32Bytes(messageNumber));
    buf.add(_uint32Bytes(previousChainLength));
    return buf.toBytes();
  }

  /// Deserialize from bytes.
  factory RatchetHeader.decode(Uint8List data) {
    final pubKey = SimplePublicKey(
      data.sublist(0, 32),
      type: KeyPairType.x25519,
    );
    final msgNum = _readUint32(data, 32);
    final prevLen = _readUint32(data, 36);
    return RatchetHeader(
      dhPublicKey: pubKey,
      messageNumber: msgNum,
      previousChainLength: prevLen,
    );
  }
}

/// Envelope sent over the wire: header + ciphertext.
class RatchetMessage {
  final RatchetHeader header;
  final Uint8List ciphertext; // nonce(12) || encrypted || mac(16)

  const RatchetMessage({required this.header, required this.ciphertext});

  /// Serialize to bytes: [40-byte header | remaining ciphertext]
  Uint8List encode() {
    final buf = BytesBuilder(copy: false);
    final headerBytes = header.encode();
    buf.add(_uint32Bytes(headerBytes.length));
    buf.add(headerBytes);
    buf.add(ciphertext);
    return buf.toBytes();
  }

  /// Deserialize from bytes.
  factory RatchetMessage.decode(Uint8List data) {
    final headerLen = _readUint32(data, 0);
    final header = RatchetHeader.decode(data.sublist(4, 4 + headerLen));
    final ciphertext = data.sublist(4 + headerLen);
    return RatchetMessage(header: header, ciphertext: ciphertext);
  }
}

// ─── Double Ratchet State ────────────────────────────────────────────────────

/// The full mutable state of one side of a Double Ratchet session.
class DoubleRatchetState {
  /// Our current DH ratchet key pair.
  SimpleKeyPair? dhSendingPair;

  /// The peer's current DH ratchet public key.
  SimplePublicKey? dhReceivingKey;

  /// Root key (evolved with each DH ratchet step).
  SecureBytes? rootKey;

  /// Current sending chain key.
  SecureBytes? sendingChainKey;

  /// Current receiving chain key.
  SecureBytes? receivingChainKey;

  /// Sending message counter (resets on each DH ratchet step).
  int sendingMessageNumber = 0;

  /// Receiving message counter.
  int receivingMessageNumber = 0;

  /// Previous sending chain length (for header).
  int previousSendingChainLength = 0;

  /// Cache of skipped message keys: (pubkey_hex, msgNum) → messageKey.
  final Map<(String, int), SecureBytes> skippedKeys = {};

  /// Serialize all ratchet state to a Map for persistence.
  /// Key material is base64-encoded. The caller must encrypt before storing.
  Future<Map<String, dynamic>> toMap() async {
    final map = <String, dynamic>{
      'sendingMessageNumber': sendingMessageNumber,
      'receivingMessageNumber': receivingMessageNumber,
      'previousSendingChainLength': previousSendingChainLength,
    };

    if (rootKey != null && !rootKey!.isDisposed) {
      map['rootKey'] = base64Encode(rootKey!.bytes);
    }
    if (sendingChainKey != null && !sendingChainKey!.isDisposed) {
      map['sendingChainKey'] = base64Encode(sendingChainKey!.bytes);
    }
    if (receivingChainKey != null && !receivingChainKey!.isDisposed) {
      map['receivingChainKey'] = base64Encode(receivingChainKey!.bytes);
    }
    if (dhReceivingKey != null) {
      map['dhReceivingKey'] = base64Encode(dhReceivingKey!.bytes);
    }
    if (dhSendingPair != null) {
      final extracted = await dhSendingPair!.extract();
      final kpd = extracted;
      map['dhSendingPrivate'] = base64Encode(Uint8List.fromList(kpd.bytes));
      map['dhSendingPublic'] = base64Encode(kpd.publicKey.bytes);
    }

    // Serialize skipped keys: list of {pubHex, msgNum, key}.
    if (skippedKeys.isNotEmpty) {
      final skipped = <Map<String, dynamic>>[];
      for (final entry in skippedKeys.entries) {
        if (!entry.value.isDisposed) {
          skipped.add({
            'pubHex': entry.key.$1,
            'msgNum': entry.key.$2,
            'key': base64Encode(entry.value.bytes),
          });
        }
      }
      map['skippedKeys'] = skipped;
    }

    return map;
  }

  /// Restore ratchet state from a Map (produced by [toMap]).
  static Future<DoubleRatchetState> fromMap(Map<String, dynamic> map) async {
    final state = DoubleRatchetState();
    state.sendingMessageNumber = map['sendingMessageNumber'] as int;
    state.receivingMessageNumber = map['receivingMessageNumber'] as int;
    state.previousSendingChainLength = map['previousSendingChainLength'] as int;

    if (map.containsKey('rootKey')) {
      state.rootKey = SecureBytes(base64Decode(map['rootKey'] as String));
    }
    if (map.containsKey('sendingChainKey')) {
      state.sendingChainKey = SecureBytes(base64Decode(map['sendingChainKey'] as String));
    }
    if (map.containsKey('receivingChainKey')) {
      state.receivingChainKey = SecureBytes(base64Decode(map['receivingChainKey'] as String));
    }
    if (map.containsKey('dhReceivingKey')) {
      state.dhReceivingKey = SimplePublicKey(
        base64Decode(map['dhReceivingKey'] as String),
        type: KeyPairType.x25519,
      );
    }
    if (map.containsKey('dhSendingPrivate') && map.containsKey('dhSendingPublic')) {
      final privBytes = base64Decode(map['dhSendingPrivate'] as String);
      final pubBytes = base64Decode(map['dhSendingPublic'] as String);
      state.dhSendingPair = SimpleKeyPairData(
        privBytes,
        publicKey: SimplePublicKey(pubBytes, type: KeyPairType.x25519),
        type: KeyPairType.x25519,
      );
    }

    // Restore skipped keys.
    if (map.containsKey('skippedKeys')) {
      final skipped = map['skippedKeys'] as List;
      for (final entry in skipped) {
        final e = entry as Map<String, dynamic>;
        state.skippedKeys[(e['pubHex'] as String, e['msgNum'] as int)] =
            SecureBytes(base64Decode(e['key'] as String));
      }
    }

    return state;
  }

  /// Zero ALL sensitive material.
  void dispose() {
    rootKey?.dispose();
    sendingChainKey?.dispose();
    receivingChainKey?.dispose();
    for (final key in skippedKeys.values) {
      key.dispose();
    }
    skippedKeys.clear();
    dhSendingPair = null;
    dhReceivingKey = null;
  }
}

// ─── Double Ratchet Engine ───────────────────────────────────────────────────

class DoubleRatchet {
  final DoubleRatchetState _state = DoubleRatchetState();
  final X25519 _x25519 = X25519();
  final _hkdf = Hkdf(hmac: Hmac.sha256(), outputLength: 64);
  final _aesGcm = AesGcm.with256bits();

  bool _handshakeComplete = false;

  /// Optional callback invoked after every encrypt/decrypt to persist state.
  /// The caller is responsible for encrypting the map before storing.
  Future<void> Function(Map<String, dynamic>)? onStateChanged;

  // ── Telemetry counters (visible in dev overlay) ─────────────────────────
  int _totalSent = 0;
  int _totalReceived = 0;
  int _dhRatchetSteps = 0;

  /// Total messages encrypted in this session.
  int get totalSent => _totalSent;

  /// Total messages decrypted in this session.
  int get totalReceived => _totalReceived;

  /// Number of DH ratchet steps performed (key rotations).
  int get dhRatchetSteps => _dhRatchetSteps;

  /// Current sending chain message number.
  int get sendingMessageNumber => _state.sendingMessageNumber;

  /// Current receiving chain message number.
  int get receivingMessageNumber => _state.receivingMessageNumber;

  /// Number of skipped message keys cached.
  int get skippedKeyCount => _state.skippedKeys.length;

  static void _log(String msg) {
    if (kDebugMode) debugPrint('[Ratchet] $msg');
  }

  /// Whether the Double Ratchet handshake has completed.
  bool get isHandshakeComplete => _handshakeComplete;

  /// Serialize the full ratchet state (for encrypted persistence).
  Future<Map<String, dynamic>> toMap() async {
    final stateMap = await _state.toMap();
    stateMap['handshakeComplete'] = _handshakeComplete;
    stateMap['totalSent'] = _totalSent;
    stateMap['totalReceived'] = _totalReceived;
    stateMap['dhRatchetSteps'] = _dhRatchetSteps;
    return stateMap;
  }

  /// Restore the ratchet from a previously serialized map.
  Future<void> restoreFromMap(Map<String, dynamic> map) async {
    // Dispose current state first.
    _state.dispose();

    final restored = await DoubleRatchetState.fromMap(map);
    _state.dhSendingPair = restored.dhSendingPair;
    _state.dhReceivingKey = restored.dhReceivingKey;
    _state.rootKey = restored.rootKey;
    _state.sendingChainKey = restored.sendingChainKey;
    _state.receivingChainKey = restored.receivingChainKey;
    _state.sendingMessageNumber = restored.sendingMessageNumber;
    _state.receivingMessageNumber = restored.receivingMessageNumber;
    _state.previousSendingChainLength = restored.previousSendingChainLength;
    _state.skippedKeys.addAll(restored.skippedKeys);

    _handshakeComplete = map['handshakeComplete'] as bool? ?? true;
    _totalSent = map['totalSent'] as int? ?? 0;
    _totalReceived = map['totalReceived'] as int? ?? 0;
    _dhRatchetSteps = map['dhRatchetSteps'] as int? ?? 0;
    _log('restored from persisted state: sent=$_totalSent recv=$_totalReceived dh=$_dhRatchetSteps');
  }

  /// Notify the persistence callback (if attached) that state changed.
  Future<void> _notifyStateChanged() async {
    if (onStateChanged != null) {
      try {
        final map = await toMap();
        await onStateChanged!(map);
      } catch (e) {
        _log('state persistence error: $e');
      }
    }
  }

  /// Whether the ratchet is ready to encrypt outgoing messages.
  /// False for Bob (responder) until he receives and decrypts Alice's first
  /// message, which triggers the DH ratchet step and derives sendingChainKey.
  bool get canEncrypt => _handshakeComplete && _state.sendingChainKey != null;

  /// The current DH ratchet public key (for the handshake exchange).
  Future<SimplePublicKey?> get currentPublicKey async {
    if (_state.dhSendingPair == null) return null;
    final key = await _state.dhSendingPair!.extractPublicKey();
    return key;
  }

  /// Initialize as **Alice** (the initiator).
  ///
  /// Alice knows Bob's identity public key from the shared secret derivation.
  /// She generates a fresh DH ratchet key pair and performs the first DH.
  Future<void> initializeAlice({
    required SecureBytes sharedSecret,
    required SimplePublicKey bobIdentityPublicKey,
  }) async {
    final dhPair = await _x25519.newKeyPair();

    // Initial root key = HKDF(sharedSecret, DH(alice_dh, bob_identity))
    final dhResult = await _x25519.sharedSecretKey(
      keyPair: dhPair,
      remotePublicKey: bobIdentityPublicKey,
    );
    final dhBytes = await dhResult.extractBytes();

    final derived = await _deriveRootAndChain(
      SecureBytes(Uint8List.fromList(sharedSecret.bytes)),
      SecureBytes(Uint8List.fromList(dhBytes)),
    );

    _state.dhSendingPair = dhPair;
    _state.dhReceivingKey = bobIdentityPublicKey;
    _state.rootKey = derived.rootKey;
    _state.sendingChainKey = derived.chainKey;
    _state.sendingMessageNumber = 0;
    _state.receivingMessageNumber = 0;
    _handshakeComplete = true;
    _log('initAlice: handshake complete, root key derived');
  }

  /// Initialize as **Bob** (the responder).
  ///
  /// Bob uses his identity key pair (derived from the shared secret) as the
  /// initial DH ratchet key pair.
  Future<void> initializeBob({
    required SecureBytes sharedSecret,
    required SimpleKeyPair bobIdentityKeyPair,
  }) async {
    _state.dhSendingPair = bobIdentityKeyPair;
    _state.rootKey = SecureBytes(Uint8List.fromList(sharedSecret.bytes));
    _state.sendingMessageNumber = 0;
    _state.receivingMessageNumber = 0;
    // Bob's receiving chain will be set on the first incoming message.
    _handshakeComplete = true;
    _log('initBob: handshake complete, awaiting first message for DH ratchet');
  }

  /// Encrypt a plaintext message. Returns a [RatchetMessage] ready for the wire.
  Future<RatchetMessage> encrypt(Uint8List plaintext) async {
    if (!_handshakeComplete) {
      throw StateError('DoubleRatchet: handshake not complete');
    }

    // Derive message key from sending chain key.
    final (newChainKey, messageKey) = await _deriveChainAndMessageKey(
      _state.sendingChainKey!,
    );

    _state.sendingChainKey?.dispose();
    _state.sendingChainKey = newChainKey;

    // Build header.
    final publicKey = await currentPublicKey;
    final header = RatchetHeader(
      dhPublicKey: publicKey!,
      messageNumber: _state.sendingMessageNumber,
      previousChainLength: _state.previousSendingChainLength,
    );

    _state.sendingMessageNumber++;
    _totalSent++;
    _log('encrypt: msg#${_state.sendingMessageNumber - 1} chain-step, total=$_totalSent');

    // Encrypt with AES-256-GCM, using the header as AAD.
    final secretKey = SecretKey(messageKey.bytes);
    final headerBytes = header.encode();
    final secretBox = await _aesGcm.encrypt(
      plaintext,
      secretKey: secretKey,
      aad: headerBytes,
    );

    // Pack ciphertext: nonce || ciphertext || mac
    final packed = BytesBuilder(copy: false);
    packed.add(secretBox.nonce);
    packed.add(secretBox.cipherText);
    packed.add(secretBox.mac.bytes);

    messageKey.dispose();

    // Persist state after encrypt.
    await _notifyStateChanged();

    return RatchetMessage(header: header, ciphertext: packed.toBytes());
  }

  /// Decrypt a received [RatchetMessage].
  Future<Uint8List> decrypt(RatchetMessage message) async {
    if (!_handshakeComplete) {
      throw StateError('DoubleRatchet: handshake not complete');
    }

    // Check if this is a skipped message we already cached a key for.
    final skippedKey = _trySkippedKey(message.header);
    if (skippedKey != null) {
      _totalReceived++;
      _log('decrypt: msg#${message.header.messageNumber} from SKIPPED cache, total=$_totalReceived');
      final plaintext = await _decryptWithKey(message, skippedKey);
      skippedKey.dispose();
      return plaintext;
    }

    // If the sender's DH public key changed, perform a DH ratchet step.
    if (_state.dhReceivingKey == null ||
        !_publicKeysEqual(message.header.dhPublicKey, _state.dhReceivingKey!)) {
      await _skipMessages(message.header.previousChainLength);
      await _dhRatchetStep(message.header.dhPublicKey);
    }

    // Skip ahead if message numbers are out of order.
    await _skipMessages(message.header.messageNumber);

    // Derive the message key.
    final (newChainKey, messageKey) = await _deriveChainAndMessageKey(
      _state.receivingChainKey!,
    );
    _state.receivingChainKey?.dispose();
    _state.receivingChainKey = newChainKey;
    _state.receivingMessageNumber++;
    _totalReceived++;

    final plaintext = await _decryptWithKey(message, messageKey);
    messageKey.dispose();
    _log('decrypt: msg#${_state.receivingMessageNumber - 1} chain-step, total=$_totalReceived');

    // Persist state after decrypt.
    await _notifyStateChanged();

    return plaintext;
  }

  // ── DH Ratchet Step ─────────────────────────────────────────────────────

  Future<void> _dhRatchetStep(SimplePublicKey newRemotePublicKey) async {
    _dhRatchetSteps++;
    _log('DH ratchet step #$_dhRatchetSteps: new remote pubkey, rotating chains');
    _state.previousSendingChainLength = _state.sendingMessageNumber;
    _state.sendingMessageNumber = 0;
    _state.receivingMessageNumber = 0;
    _state.dhReceivingKey = newRemotePublicKey;

    // DH with our current sending key and the new remote key → new receiving chain.
    final dhResult = await _x25519.sharedSecretKey(
      keyPair: _state.dhSendingPair!,
      remotePublicKey: newRemotePublicKey,
    );
    final dhBytes = SecureBytes(
      Uint8List.fromList(await dhResult.extractBytes()),
    );

    final recvDerived = await _deriveRootAndChain(_state.rootKey!, dhBytes);
    _state.rootKey?.dispose();
    _state.rootKey = recvDerived.rootKey;
    _state.receivingChainKey?.dispose();
    _state.receivingChainKey = recvDerived.chainKey;

    // Generate a new DH sending pair.
    final newDhPair = await _x25519.newKeyPair();
    _state.dhSendingPair = newDhPair;

    // DH with the new sending pair and remote key → new sending chain.
    final dhResult2 = await _x25519.sharedSecretKey(
      keyPair: _state.dhSendingPair!,
      remotePublicKey: newRemotePublicKey,
    );
    final dhBytes2 = SecureBytes(
      Uint8List.fromList(await dhResult2.extractBytes()),
    );

    final sendDerived = await _deriveRootAndChain(_state.rootKey!, dhBytes2);
    _state.rootKey?.dispose();
    _state.rootKey = sendDerived.rootKey;
    _state.sendingChainKey?.dispose();
    _state.sendingChainKey = sendDerived.chainKey;
  }

  // ── Skip / Skipped Key Management ──────────────────────────────────────

  Future<void> _skipMessages(int until) async {
    if (_state.receivingChainKey == null) return;

    if (until - _state.receivingMessageNumber > _maxSkip) {
      throw StateError(
        'DoubleRatchet: too many skipped messages '
        '(${until - _state.receivingMessageNumber} > $_maxSkip)',
      );
    }

    while (_state.receivingMessageNumber < until) {
      final (newChainKey, messageKey) = await _deriveChainAndMessageKey(
        _state.receivingChainKey!,
      );
      _state.receivingChainKey?.dispose();
      _state.receivingChainKey = newChainKey;

      final pubHex = _state.dhReceivingKey!.bytes
          .map((b) => b.toRadixString(16).padLeft(2, '0'))
          .join();
      _state.skippedKeys[(pubHex, _state.receivingMessageNumber)] = messageKey;

      _state.receivingMessageNumber++;
    }
  }

  SecureBytes? _trySkippedKey(RatchetHeader header) {
    final pubHex = header.dhPublicKey.bytes
        .map((b) => b.toRadixString(16).padLeft(2, '0'))
        .join();
    return _state.skippedKeys.remove((pubHex, header.messageNumber));
  }

  // ── KDF Utilities ──────────────────────────────────────────────────────

  /// HKDF-SHA256: rootKey × dhOutput → (newRootKey, newChainKey)
  Future<({SecureBytes rootKey, SecureBytes chainKey})> _deriveRootAndChain(
    SecureBytes rootKey,
    SecureBytes dhOutput,
  ) async {
    final derived = await _hkdf.deriveKey(
      secretKey: SecretKey(dhOutput.bytes),
      nonce: rootKey.bytes,
      info: utf8.encode('drogr-ratchet-root-v1'),
    );
    final derivedBytes = Uint8List.fromList(await derived.extractBytes());
    dhOutput.dispose();

    return (
      rootKey: SecureBytes(derivedBytes.sublist(0, 32)),
      chainKey: SecureBytes(derivedBytes.sublist(32, 64)),
    );
  }

  /// HMAC-SHA256 chain step: chainKey → (newChainKey, messageKey)
  Future<(SecureBytes, SecureBytes)> _deriveChainAndMessageKey(
    SecureBytes chainKey,
  ) async {
    final hmac = Hmac.sha256();

    // Chain key evolution: HMAC(chainKey, 0x02)
    final ckMac = await hmac.calculateMac(
      [0x02],
      secretKey: SecretKey(chainKey.bytes),
    );
    final newChainKey = SecureBytes(Uint8List.fromList(ckMac.bytes));

    // Message key derivation: HMAC(chainKey, 0x01)
    final mkMac = await hmac.calculateMac(
      [0x01],
      secretKey: SecretKey(chainKey.bytes),
    );
    final messageKey = SecureBytes(Uint8List.fromList(mkMac.bytes));

    return (newChainKey, messageKey);
  }

  // ── AES-GCM Decrypt ───────────────────────────────────────────────────

  Future<Uint8List> _decryptWithKey(
    RatchetMessage message,
    SecureBytes key,
  ) async {
    final ct = message.ciphertext;
    final nonce = ct.sublist(0, 12);
    final cipherText = ct.sublist(12, ct.length - 16);
    final mac = Mac(ct.sublist(ct.length - 16));

    final secretBox = SecretBox(cipherText, nonce: nonce, mac: mac);
    final headerBytes = message.header.encode();

    final plaintext = await _aesGcm.decrypt(
      secretBox,
      secretKey: SecretKey(key.bytes),
      aad: headerBytes,
    );

    return Uint8List.fromList(plaintext);
  }

  /// Dispose all ratchet state — zero every key buffer.
  void dispose() {
    _state.dispose();
    _handshakeComplete = false;
  }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

Uint8List _uint32Bytes(int value) {
  final bytes = Uint8List(4);
  final bd = ByteData.sublistView(bytes);
  bd.setUint32(0, value, Endian.big);
  return bytes;
}

int _readUint32(Uint8List data, int offset) {
  final bd = ByteData.sublistView(data, offset, offset + 4);
  return bd.getUint32(0, Endian.big);
}

bool _publicKeysEqual(SimplePublicKey a, SimplePublicKey b) {
  if (a.bytes.length != b.bytes.length) return false;
  for (int i = 0; i < a.bytes.length; i++) {
    if (a.bytes[i] != b.bytes[i]) return false;
  }
  return true;
}
