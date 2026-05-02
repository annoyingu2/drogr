// ─────────────────────────────────────────────────────────────────────────────
// ChunkingService — File/Message Segmentation with Backpressure Control
//
// WebRTC DataChannels have a strict per-message size limit (typically 16–64 KB
// depending on platform). Sending a large file as a single Uint8List will
// crash or silently drop the connection.
//
// This service:
//   1. Splits payloads into sequenced chunks of ≤ [maxChunkSize] bytes.
//   2. Monitors RTCDataChannel.bufferedAmount and waits for the
//      bufferedAmountLow event before sending the next batch.
//   3. Reassembles incoming chunks in order, handling out-of-order arrivals.
//   4. Each chunk is individually encrypted through the Double Ratchet before
//      being handed to the data channel.
//
// Wire Format (per chunk):
//   [16-byte transferId | 4-byte seqNum | 4-byte totalChunks | payload]
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter_webrtc/flutter_webrtc.dart';

import '../crypto/double_ratchet.dart';

// ─── Constants ───────────────────────────────────────────────────────────────

/// Ghost-level hard cap for any single file transfer (1 MB).
/// Keeps traffic looking like tiny IoT pings rather than heavy data streams,
/// preventing public broker bans and keeping payloads inside the 2-second
/// delivery window.  Enforced before chunking even begins.
const int maxTransferSize = 1024 * 1024; // 1 MB

/// Safe ceiling for a single DataChannel message payload.
/// Most 2026 mobile WebRTC stacks support 16 KB reliably.
const int defaultMaxChunkSize = 16 * 1024; // 16 KB

/// Threshold below which we consider the send buffer "low" enough to resume.
const int defaultBufferLowThreshold = 64 * 1024; // 64 KB

/// Header: 4 (magic) + 16 (transferId) + 4 (seqNum) + 4 (totalChunks) = 28 bytes.
const int _headerSize = 28;

/// Magic bytes at the start of every chunk frame: 'VCHK'
const List<int> _chunkMagic = [0x56, 0x43, 0x48, 0x4B];

// ─── Transfer Tracking ──────────────────────────────────────────────────────

/// Tracks an in-progress inbound reassembly.
class _InboundTransfer {
  final String transferId;
  final int totalChunks;
  final Map<int, Uint8List> receivedChunks = {};
  final Completer<Uint8List> completer = Completer<Uint8List>();

  _InboundTransfer({required this.transferId, required this.totalChunks});

  bool get isComplete => receivedChunks.length == totalChunks;

  /// Reassemble all chunks in order into a single Uint8List.
  Uint8List reassemble() {
    final buf = BytesBuilder(copy: false);
    for (int i = 0; i < totalChunks; i++) {
      final chunk = receivedChunks[i];
      if (chunk == null) {
        throw StateError('Missing chunk $i of $totalChunks in transfer $transferId');
      }
      buf.add(chunk);
    }
    return buf.toBytes();
  }
}

// ─── Chunking Service ────────────────────────────────────────────────────────

class ChunkingService {
  final DoubleRatchet _ratchet;
  final int maxChunkSize;
  final int bufferLowThreshold;

  /// Active inbound transfers keyed by transferId hex string.
  final Map<String, _InboundTransfer> _inbound = {};

  /// Callback when a complete file/message has been reassembled.
  void Function(Uint8List data)? onComplete;

  /// Callback for progress updates: (transferId, receivedChunks, totalChunks).
  void Function(String transferId, int received, int total)? onProgress;

  // ── Message Replay Buffer ────────────────────────────────────────────────
  // Holds the last N encrypted chunks that haven't been ACK'd by the peer.
  // During a Seamless Swap, the ~100ms gap between Connection A teardown and
  // Connection B coming up could lose in-flight packets. This buffer allows
  // those chunks to be replayed once Connection B reports `connected`.
  static const int _maxReplayBufferSize = 64;
  final List<Uint8List> _replayBuffer = [];
  bool _replayEnabled = false;

  ChunkingService({
    required DoubleRatchet ratchet,
    this.maxChunkSize = defaultMaxChunkSize,
    this.bufferLowThreshold = defaultBufferLowThreshold,
    this.onComplete,
    this.onProgress,
  }) : _ratchet = ratchet;

  /// Enable the replay buffer (call before a Seamless Swap begins).
  void enableReplayBuffer() {
    _replayEnabled = true;
  }

  /// Replay all buffered chunks on [channel], then disable the buffer.
  ///
  /// Call this once Connection B reports `connected`.
  Future<void> flushReplayBuffer(RTCDataChannel channel) async {
    for (final chunk in _replayBuffer) {
      await _waitForBufferDrain(channel);
      channel.send(RTCDataChannelMessage.fromBinary(chunk));
    }
    _replayBuffer.clear();
    _replayEnabled = false;
  }

  /// Discard the replay buffer without sending.
  void clearReplayBuffer() {
    for (final chunk in _replayBuffer) {
      chunk.fillRange(0, chunk.length, 0);
    }
    _replayBuffer.clear();
    _replayEnabled = false;
  }

  /// Number of chunks currently in the replay buffer.
  int get replayBufferLength => _replayBuffer.length;

  // ═══════════════════════════════════════════════════════════════════════════
  // SENDING (with backpressure)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Send a large payload over [channel], chunked and individually encrypted.
  ///
  /// Returns a Future that completes when all chunks have been sent
  /// (i.e., handed to the DataChannel's send buffer).
  ///
  /// Throws a [StateError] if [data] exceeds [maxTransferSize] (1 MB).
  Future<void> sendChunked({
    required RTCDataChannel channel,
    required Uint8List data,
  }) async {
    // ── 0. Ghost-cap enforcement ────────────────────────────────────────
    if (data.length > maxTransferSize) {
      throw StateError(
        'Ghost Limit Exceeded: payload is ${data.length} bytes '
        '(max ${maxTransferSize ~/ 1024} KB)',
      );
    }

    // ── 1. Generate a random 16-byte transfer ID ────────────────────────
    final rng = Random.secure();
    final transferId = Uint8List(16);
    for (int i = 0; i < 16; i++) {
      transferId[i] = rng.nextInt(256);
    }

    // ── 2. Calculate chunk parameters ───────────────────────────────────
    final payloadPerChunk = maxChunkSize - _headerSize;
    final totalChunks = (data.length / payloadPerChunk).ceil();

    // ── 3. Send each chunk with backpressure control ────────────────────
    for (int seq = 0; seq < totalChunks; seq++) {
      final start = seq * payloadPerChunk;
      final end = min(start + payloadPerChunk, data.length);
      final chunkPayload = data.sublist(start, end);

      // Build the wire frame: [transferId | seqNum | totalChunks | payload]
      final frame = _buildFrame(transferId, seq, totalChunks, chunkPayload);

      // Encrypt through the Double Ratchet.
      final ratchetMsg = await _ratchet.encrypt(frame);
      final encrypted = ratchetMsg.encode();

      // ── Backpressure: wait if the send buffer is too full ─────────────
      await _waitForBufferDrain(channel);

      // Send.
      channel.send(RTCDataChannelMessage.fromBinary(encrypted));

      // If replay buffer is active, keep a copy of the encrypted chunk.
      if (_replayEnabled) {
        _replayBuffer.add(Uint8List.fromList(encrypted));
        // Evict oldest if over capacity.
        while (_replayBuffer.length > _maxReplayBufferSize) {
          final evicted = _replayBuffer.removeAt(0);
          evicted.fillRange(0, evicted.length, 0);
        }
      }
    }
  }

  /// Block until [channel.bufferedAmount] drops below [bufferLowThreshold].
  Future<void> _waitForBufferDrain(RTCDataChannel channel) async {
    // Fast path: buffer is already low.
    if ((channel.bufferedAmount ?? 0) < bufferLowThreshold) return;

    // Slow path: poll every 10ms until the buffer drains.
    // In an ideal world we'd use the bufferedAmountLow callback, but
    // flutter_webrtc doesn't expose it as a stream — so we poll.
    final completer = Completer<void>();
    Timer.periodic(const Duration(milliseconds: 10), (timer) {
      if ((channel.bufferedAmount ?? 0) < bufferLowThreshold) {
        timer.cancel();
        completer.complete();
      }
    });
    await completer.future;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // RECEIVING (reassembly)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Call this for every incoming DataChannel message.
  ///
  /// It decrypts, identifies the transfer, buffers the chunk, and fires
  /// [onComplete] when all chunks for a transfer have arrived.
  Future<void> handleIncoming(Uint8List encrypted) async {
    // Decrypt through the Double Ratchet.
    final ratchetMsg = RatchetMessage.decode(encrypted);
    final frame = await _ratchet.decrypt(ratchetMsg);
    handleDecryptedFrame(frame);
  }

  /// Process an already-decrypted chunk frame.
  ///
  /// Use this when the caller has already decrypted through the ratchet
  /// (e.g., in [P2PConnector._onDataChannelMessage]).
  void handleDecryptedFrame(Uint8List frame) {
    // Parse the header.
    final (transferId, seqNum, totalChunks, payload) = _parseFrame(frame);
    final idHex = _bytesToHex(transferId);

    // Get or create the inbound transfer tracker.
    final transfer = _inbound.putIfAbsent(
      idHex,
      () => _InboundTransfer(transferId: idHex, totalChunks: totalChunks),
    );

    // Store the chunk (idempotent — duplicates are harmless).
    transfer.receivedChunks[seqNum] = payload;

    // Progress callback.
    onProgress?.call(idHex, transfer.receivedChunks.length, totalChunks);

    // If all chunks are in, reassemble and deliver.
    if (transfer.isComplete) {
      final assembled = transfer.reassemble();
      _inbound.remove(idHex);
      onComplete?.call(assembled);
    }
  }

  /// Returns true if [frame] looks like a chunk frame (starts with
  /// the 'VCHK' magic and has a valid header).
  static bool isChunkFrame(Uint8List frame) {
    if (frame.length < _headerSize) return false;
    return frame[0] == 0x56 && frame[1] == 0x43 &&
           frame[2] == 0x48 && frame[3] == 0x4B;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // WIRE FORMAT
  // ═══════════════════════════════════════════════════════════════════════════

  Uint8List _buildFrame(
    Uint8List transferId,
    int seqNum,
    int totalChunks,
    Uint8List payload,
  ) {
    final buf = BytesBuilder(copy: false);
    buf.add(Uint8List.fromList(_chunkMagic)); // 4 bytes magic
    buf.add(transferId); // 16 bytes
    buf.add(_uint32Bytes(seqNum)); // 4 bytes
    buf.add(_uint32Bytes(totalChunks)); // 4 bytes
    buf.add(payload);
    return buf.toBytes();
  }

  (Uint8List transferId, int seqNum, int totalChunks, Uint8List payload)
      _parseFrame(Uint8List frame) {
    final transferId = frame.sublist(4, 20); // skip 4-byte magic
    final seqNum = _readUint32(frame, 20);
    final totalChunks = _readUint32(frame, 24);
    final payload = frame.sublist(_headerSize);
    return (transferId, seqNum, totalChunks, payload);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // CLEANUP
  // ═══════════════════════════════════════════════════════════════════════════

  /// Discard all incomplete inbound transfers and zero their buffers.
  void dispose() {
    for (final transfer in _inbound.values) {
      for (final chunk in transfer.receivedChunks.values) {
        chunk.fillRange(0, chunk.length, 0);
      }
    }
    _inbound.clear();
    clearReplayBuffer();
  }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

Uint8List _uint32Bytes(int value) {
  final bytes = Uint8List(4);
  ByteData.sublistView(bytes).setUint32(0, value, Endian.big);
  return bytes;
}

int _readUint32(Uint8List data, int offset) =>
    ByteData.sublistView(data, offset, offset + 4).getUint32(0, Endian.big);

String _bytesToHex(Uint8List bytes) =>
    bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
