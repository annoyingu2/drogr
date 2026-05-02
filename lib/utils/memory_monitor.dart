// ─────────────────────────────────────────────────────────────────────────────
// MemoryMonitor — WeakReference-Based GC Audit for Sensitive Buffers
//
// Uses Dart's WeakReference + Finalizer to verify that Uint8List key material
// is truly eligible for garbage collection after clearAll() is called.
//
// Usage in tests:
//   1. Track buffers via [track(buffer, label)].
//   2. Call clearAll() on the ChatController / DoubleRatchet / etc.
//   3. Force a GC nudge via [nudgeGC()].
//   4. Check [survivingBuffers] — should be empty.
//
// NOTE: Dart does not guarantee deterministic GC. This is a "best effort"
// audit. In CI, run with `--enable-asserts` and a short delay after nudgeGC().
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:typed_data';

/// A tracked buffer entry.
class _TrackedEntry {
  final String label;
  final WeakReference<Uint8List> ref;
  final int originalLength;

  _TrackedEntry({
    required this.label,
    required this.ref,
    required this.originalLength,
  });
}

/// Result of a memory audit sweep.
class MemoryAuditResult {
  /// Buffers that survived clearAll() and are still reachable.
  final List<String> survivingLabels;

  /// Buffers that were zeroed correctly (all bytes == 0) but still reachable.
  final List<String> zeroedButAliveLabels;

  /// Buffers that were collected by the GC (good).
  final List<String> collectedLabels;

  /// Total number of tracked buffers.
  final int totalTracked;

  const MemoryAuditResult({
    required this.survivingLabels,
    required this.zeroedButAliveLabels,
    required this.collectedLabels,
    required this.totalTracked,
  });

  /// True if ALL tracked buffers are either collected or zeroed.
  bool get isClean =>
      survivingLabels.isEmpty ||
      (survivingLabels.length == zeroedButAliveLabels.length);

  @override
  String toString() {
    final buf = StringBuffer('MemoryAuditResult:\n');
    buf.writeln('  Total tracked: $totalTracked');
    buf.writeln('  Collected (GC\'d): ${collectedLabels.length}');
    buf.writeln('  Zeroed but alive: ${zeroedButAliveLabels.length}');
    buf.writeln('  SURVIVING (LEAK): ${survivingLabels.length - zeroedButAliveLabels.length}');
    if (survivingLabels.isNotEmpty) {
      for (final label in survivingLabels) {
        final isZeroed = zeroedButAliveLabels.contains(label);
        buf.writeln('    • $label ${isZeroed ? "(zeroed)" : "⚠ NON-ZERO"}');
      }
    }
    return buf.toString();
  }
}

class MemoryMonitor {
  final List<_TrackedEntry> _entries = [];

  /// Track a [Uint8List] buffer with a human-readable [label].
  ///
  /// Call this BEFORE handing the buffer to a service (e.g., message key,
  /// chain key, plaintext).
  void track(Uint8List buffer, String label) {
    _entries.add(_TrackedEntry(
      label: label,
      ref: WeakReference(buffer),
      originalLength: buffer.length,
    ));
  }

  /// Attempt to nudge the garbage collector by allocating and discarding
  /// a large amount of memory. This is NOT guaranteed to trigger a full
  /// GC cycle, but it increases the probability in test environments.
  void nudgeGC() {
    // Allocate ~50 MB of garbage to pressure the GC.
    final garbage = <List<int>>[];
    for (int i = 0; i < 50; i++) {
      garbage.add(List<int>.filled(1024 * 1024, 0));
    }
    garbage.clear();
  }

  /// Run the audit. Returns a [MemoryAuditResult] describing which buffers
  /// survived, which were zeroed, and which were collected.
  MemoryAuditResult audit() {
    final surviving = <String>[];
    final zeroedButAlive = <String>[];
    final collected = <String>[];

    for (final entry in _entries) {
      final target = entry.ref.target;
      if (target == null) {
        // Collected by GC — ideal outcome.
        collected.add(entry.label);
      } else {
        // Still reachable — check if it was at least zeroed.
        surviving.add(entry.label);
        if (_isZeroed(target)) {
          zeroedButAlive.add(entry.label);
        }
      }
    }

    return MemoryAuditResult(
      survivingLabels: surviving,
      zeroedButAliveLabels: zeroedButAlive,
      collectedLabels: collected,
      totalTracked: _entries.length,
    );
  }

  /// Check if every byte in [buffer] is zero.
  bool _isZeroed(Uint8List buffer) {
    for (final byte in buffer) {
      if (byte != 0) return false;
    }
    return true;
  }

  /// Reset the monitor (discard all tracked entries).
  void clear() => _entries.clear();
}
