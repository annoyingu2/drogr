// ─────────────────────────────────────────────────────────────────────────────
// MessageSequencer — Ordered-delivery guarantor for multi-path messaging
//
// Problem: When P2P (WebRTC DataChannel) and MQTT relay run simultaneously,
// or when a network hiccup causes packet reordering, messages can arrive
// out of order. The Double Ratchet requires STRICT sequential decryption —
// if message #10 arrives before #9, decrypting #10 first desynchronizes the
// chain keys and breaks the session permanently.
//
// Solution: Every outgoing message gets a 4-byte big-endian sequence number
// prepended: [seqNum (4 bytes) | payload]. On receive, the sequencer
// extracts the seqNum and either delivers the message immediately (if it's
// the expected next) or buffers it in RAM until the gap is filled.
//
// Wire format:
//   Byte 0-3: uint32 big-endian sequence number (wraps at 2^32)
//   Byte 4+:  original payload (ratchet ciphertext)
//
// Stale buffer cleanup: if the buffer holds > 100 messages, the oldest
// entries are dropped to prevent unbounded RAM growth from lost messages.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;

/// Maximum number of out-of-order messages buffered in RAM before pruning.
/// Set to 100 to tolerate reordering during large file transfers (1 MB at
/// 16 KB chunks = ~64 messages), while still capping RAM usage.
const int _kMaxBufferSize = 100;

/// Timeout duration for buffered messages before they are discarded.
const Duration _kBufferTimeout = Duration(seconds: 30);

/// If the expected seqNum hasn't arrived within this duration and we have
/// buffered messages waiting, skip ahead to the next available message.
/// This prevents permanent blocking when a message is truly lost.
const Duration _kGapSkipTimeout = Duration(seconds: 5);

class MessageSequencer {
  // ── Outgoing state ──────────────────────────────────────────────────────
  int _outSeqNum = 0;

  // ── Incoming state ──────────────────────────────────────────────────────
  int _expectedSeqNum = 0;

  /// Buffer for out-of-order messages: seqNum → (payload, receivedAt).
  final SplayTreeMap<int, _BufferedMessage> _buffer = SplayTreeMap();

  /// Timer that fires when we've been waiting too long for the expected seqNum.
  Timer? _gapTimer;

  /// Callback invoked for each message delivered in order.
  final void Function(Uint8List payload) onDeliver;

  MessageSequencer({required this.onDeliver});

  // ═══════════════════════════════════════════════════════════════════════════
  // OUTGOING: Wrap payload with sequence number
  // ═══════════════════════════════════════════════════════════════════════════

  /// Prepend a 4-byte big-endian sequence number to the payload.
  Uint8List wrap(Uint8List payload) {
    final seqNum = _outSeqNum++;
    final wrapped = Uint8List(4 + payload.length);
    // Write seqNum as big-endian uint32.
    wrapped[0] = (seqNum >> 24) & 0xFF;
    wrapped[1] = (seqNum >> 16) & 0xFF;
    wrapped[2] = (seqNum >> 8) & 0xFF;
    wrapped[3] = seqNum & 0xFF;
    wrapped.setRange(4, wrapped.length, payload);
    return wrapped;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // INCOMING: Unwrap and deliver in order
  // ═══════════════════════════════════════════════════════════════════════════

  /// Process an incoming sequenced message.
  ///
  /// Extracts the 4-byte seqNum, then either:
  ///   - Delivers immediately if it matches [_expectedSeqNum]
  ///   - Buffers if it's a future message (gap detected)
  ///   - Drops if it's a duplicate/past message
  void receive(Uint8List sequencedData) {
    if (sequencedData.length < 5) {
      // Too short to contain a seqNum + at least 1 byte of payload.
      if (kDebugMode) debugPrint('[Sequencer] dropping runt message (${sequencedData.length} bytes)');
      return;
    }

    final seqNum = _readSeqNum(sequencedData);
    final payload = Uint8List.sublistView(sequencedData, 4);

    if (seqNum == _expectedSeqNum) {
      // In-order: deliver immediately and flush any buffered continuations.
      _deliver(seqNum, payload);
      _flushBuffer();
    } else if (seqNum > _expectedSeqNum) {
      // Future message: buffer it.
      if (kDebugMode) {
        debugPrint(
          '[Sequencer] buffering msg #$seqNum (expected #$_expectedSeqNum, '
          'gap=${seqNum - _expectedSeqNum})',
        );
      }
      _buffer[seqNum] = _BufferedMessage(payload, DateTime.now());
      _pruneBuffer();
      // Start a gap-skip timer: if the expected message doesn't arrive
      // within _kGapSkipTimeout, skip ahead to avoid permanent blocking.
      _startGapTimer();
    } else {
      // Past/duplicate message: drop silently.
      if (kDebugMode) {
        debugPrint('[Sequencer] dropping duplicate/past msg #$seqNum (expected #$_expectedSeqNum)');
      }
    }
  }

  /// Deliver a message and advance the expected sequence number.
  void _deliver(int seqNum, Uint8List payload) {
    _expectedSeqNum = seqNum + 1;
    onDeliver(payload);
  }

  /// Flush consecutive buffered messages starting from [_expectedSeqNum].
  void _flushBuffer() {
    _gapTimer?.cancel();
    _gapTimer = null;
    while (_buffer.containsKey(_expectedSeqNum)) {
      final buffered = _buffer.remove(_expectedSeqNum)!;
      if (kDebugMode) {
        debugPrint('[Sequencer] delivering buffered msg #$_expectedSeqNum');
      }
      _deliver(_expectedSeqNum, buffered.payload);
    }
    // If there are still buffered messages waiting, restart the gap timer.
    if (_buffer.isNotEmpty) {
      _startGapTimer();
    }
  }

  /// Start (or restart) the gap-skip timer. If the expected seqNum doesn't
  /// arrive within [_kGapSkipTimeout], skip ahead to the next buffered message.
  void _startGapTimer() {
    _gapTimer?.cancel();
    _gapTimer = Timer(_kGapSkipTimeout, () {
      if (_buffer.isEmpty) return;
      final nextAvailable = _buffer.firstKey()!;
      if (kDebugMode) {
        debugPrint(
          '[Sequencer] gap timeout — skipping from #$_expectedSeqNum '
          'to #$nextAvailable (${nextAvailable - _expectedSeqNum} lost)',
        );
      }
      // Advance expected to the next available and flush.
      _expectedSeqNum = nextAvailable;
      _flushBuffer();
    });
  }

  /// Prune the buffer: remove stale entries and cap total size.
  void _pruneBuffer() {
    // Remove entries older than the timeout.
    final now = DateTime.now();
    _buffer.removeWhere((seqNum, msg) {
      final stale = now.difference(msg.receivedAt) > _kBufferTimeout;
      if (stale && kDebugMode) {
        debugPrint('[Sequencer] pruning stale buffered msg #$seqNum');
      }
      return stale;
    });

    // If still too large, drop the oldest entries.
    while (_buffer.length > _kMaxBufferSize) {
      final oldest = _buffer.firstKey()!;
      _buffer.remove(oldest);
      if (kDebugMode) {
        debugPrint('[Sequencer] pruning overflow buffered msg #$oldest');
      }
    }
  }

  /// Read a big-endian uint32 from the first 4 bytes.
  static int _readSeqNum(Uint8List data) {
    return (data[0] << 24) | (data[1] << 16) | (data[2] << 8) | data[3];
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // DIAGNOSTICS
  // ═══════════════════════════════════════════════════════════════════════════

  /// Number of messages currently held in the reorder buffer.
  int get bufferedCount => _buffer.length;

  /// The next expected incoming sequence number.
  int get expectedSeqNum => _expectedSeqNum;

  /// The next outgoing sequence number.
  int get nextOutSeqNum => _outSeqNum;

  /// Reset all state (e.g., on session teardown).
  void reset() {
    _outSeqNum = 0;
    _expectedSeqNum = 0;
    _buffer.clear();
    _gapTimer?.cancel();
    _gapTimer = null;
  }
}

/// Internal buffered message with timestamp for stale-entry pruning.
class _BufferedMessage {
  final Uint8List payload;
  final DateTime receivedAt;

  const _BufferedMessage(this.payload, this.receivedAt);
}
