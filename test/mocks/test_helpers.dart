// ─────────────────────────────────────────────────────────────────────────────
// Mock Infrastructure for DRØGR Integration Tests
//
// Provides mock implementations of RTCPeerConnection, RTCDataChannel,
// SignalingService, and the OHTTP bridge so that the full P2PConnector,
// ChunkingService, and NotificationHandler flows can be tested without
// real network/WebRTC stacks.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:drogr/crypto/crypto_service.dart';
import 'package:drogr/crypto/double_ratchet.dart';
import 'package:drogr/crypto/secure_bytes.dart';
import 'package:drogr/services/chunking_service.dart';
import 'package:drogr/services/signaling_service.dart';

// ─── Mock DataChannel ────────────────────────────────────────────────────────

/// A fake RTCDataChannel that buffers sent messages and exposes them.
class MockDataChannel {
  final List<Uint8List> sentMessages = [];
  int bufferedAmount = 0;
  bool _isOpen = true;

  bool get isOpen => _isOpen;

  /// Simulate sending a binary message.
  void send(Uint8List data) {
    if (!_isOpen) throw StateError('MockDataChannel: channel is closed');
    sentMessages.add(Uint8List.fromList(data));
    bufferedAmount += data.length;
  }

  /// Simulate the buffer draining by [amount] bytes.
  void drainBuffer(int amount) {
    bufferedAmount = (bufferedAmount - amount).clamp(0, bufferedAmount);
  }

  /// Simulate closing the channel.
  void close() {
    _isOpen = false;
  }

  /// Clear all sent messages.
  void clear() {
    sentMessages.clear();
    bufferedAmount = 0;
  }
}

// ─── Mock Signaling (In-Memory Dead-Drop) ────────────────────────────────────

/// An in-memory signaling "dead-drop" that two MockSignalingPeers share.
class MockDeadDrop {
  final Map<String, List<({SignalType type, Uint8List payload})>> _drops = {};

  void post(String roomId, SignalType type, Uint8List payload) {
    _drops.putIfAbsent(roomId, () => []);
    _drops[roomId]!.add((type: type, payload: Uint8List.fromList(payload)));
  }

  ({SignalType type, Uint8List payload})? poll(String roomId) {
    final queue = _drops[roomId];
    if (queue == null || queue.isEmpty) return null;
    return queue.removeAt(0);
  }

  void clear() => _drops.clear();
}

// ─── Loopback Ratchet Pair ───────────────────────────────────────────────────

/// Creates an Alice/Bob DoubleRatchet pair initialized from the same secret.
/// Both can encrypt/decrypt each other's messages.
Future<(DoubleRatchet alice, DoubleRatchet bob)> createRatchetPair(
    String secret) async {
  final sessionKeys = await CryptoService.deriveSessionKeys(secret);

  final alice = DoubleRatchet();
  final bob = DoubleRatchet();

  final ratchetSeed = sessionKeys.symmetricKey.sublist(0, 32);

  // Alice init
  final bobPublicKey = await sessionKeys.baseKeyPair.extractPublicKey();
  await alice.initializeAlice(
    sharedSecret: ratchetSeed,
    bobIdentityPublicKey: bobPublicKey as dynamic,
  );

  // Bob init
  final bobKeyPair = await sessionKeys.baseKeyPair.extract();
  await bob.initializeBob(
    sharedSecret: SecureBytes(Uint8List.fromList(ratchetSeed.bytes)),
    bobIdentityKeyPair: bobKeyPair as dynamic,
  );

  return (alice, bob);
}

// ─── Loopback Chunking Test Helper ───────────────────────────────────────────

/// Simulates a full chunked send → receive round-trip using two DoubleRatchet
/// instances (Alice sends, Bob receives) without real WebRTC.
class LoopbackChunkingHarness {
  final DoubleRatchet aliceRatchet;
  final DoubleRatchet bobRatchet;
  late final ChunkingService aliceChunking;
  late final ChunkingService bobChunking;

  final List<Uint8List> reassembledPayloads = [];
  final List<(String, int, int)> progressEvents = [];

  /// All encrypted chunks "sent" by Alice.
  final List<Uint8List> wireChunks = [];

  /// Simulated buffered amount.
  int simulatedBufferedAmount = 0;

  /// How many times backpressure was triggered (buffer was full).
  int backpressurePauseCount = 0;

  LoopbackChunkingHarness({
    required this.aliceRatchet,
    required this.bobRatchet,
  }) {
    aliceChunking = ChunkingService(
      ratchet: aliceRatchet,
      onComplete: (_) {},
    );

    bobChunking = ChunkingService(
      ratchet: bobRatchet,
      onComplete: (data) => reassembledPayloads.add(data),
      onProgress: (id, recv, total) => progressEvents.add((id, recv, total)),
    );
  }

  /// Send [data] from Alice, capture wire chunks, then feed them to Bob.
  /// This bypasses real WebRTC but exercises the full chunk/encrypt/decrypt/reassemble flow.
  Future<void> sendAndReceive(Uint8List data) async {
    final payloadPerChunk = aliceChunking.maxChunkSize - 28; // header size (4 magic + 16 id + 4 seq + 4 total)
    final totalChunks = (data.length / payloadPerChunk).ceil();

    // Manually chunk + encrypt (mirrors ChunkingService.sendChunked)
    final rng = Random.secure();
    final transferId = Uint8List(16);
    for (int i = 0; i < 16; i++) {
      transferId[i] = rng.nextInt(256);
    }

    for (int seq = 0; seq < totalChunks; seq++) {
      final start = seq * payloadPerChunk;
      final end = (start + payloadPerChunk).clamp(0, data.length);
      final chunkPayload = data.sublist(start, end);

      // Build frame with magic prefix 'VCHK'
      final buf = BytesBuilder(copy: false);
      buf.add(Uint8List.fromList([0x56, 0x43, 0x48, 0x4B])); // magic
      buf.add(transferId);
      final seqBytes = Uint8List(4);
      ByteData.sublistView(seqBytes).setUint32(0, seq, Endian.big);
      buf.add(seqBytes);
      final totalBytes = Uint8List(4);
      ByteData.sublistView(totalBytes).setUint32(0, totalChunks, Endian.big);
      buf.add(totalBytes);
      buf.add(chunkPayload);
      final frame = buf.toBytes();

      // Encrypt through Alice's ratchet
      final ratchetMsg = await aliceRatchet.encrypt(frame);
      final encrypted = ratchetMsg.encode();
      wireChunks.add(encrypted);
    }

    // Feed all wire chunks to Bob's chunking service
    for (final chunk in wireChunks) {
      await bobChunking.handleIncoming(chunk);
    }
  }

  void dispose() {
    aliceChunking.dispose();
    bobChunking.dispose();
  }
}
