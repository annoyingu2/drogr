// ─────────────────────────────────────────────────────────────────────────────
// TimeSyncGuard — Clock-Skew Detection for Anti-Tamper Protection
//
// Compares the device's system clock against server-reported time via HTTP
// Date headers. If the local clock drifts > 5 minutes from reality, burn
// timers and the Double Ratchet may behave unpredictably:
//   • Messages could "nuke" themselves immediately (clock in the future).
//   • Burn timers could never fire (clock in the past).
//   • Ratchet chain counters could desync if timestamps gate any logic.
//
// Usage: Call TimeSyncGuard.check() once per session startup. Returns the
// detected skew Duration, or null if unreachable. The caller decides how
// to warn the user (system message, banner, etc.).
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:io';

import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;

/// Maximum tolerable clock drift before we warn the user.
const Duration _kMaxDrift = Duration(minutes: 5);

class TimeSyncGuard {
  TimeSyncGuard._();

  /// Check device clock against remote server Date headers.
  ///
  /// Tries multiple hosts (the same MQTT brokers we already connect to,
  /// so this leaks no additional metadata). Returns the measured skew
  /// (positive = device is ahead, negative = behind), or null if every
  /// probe failed or probes disagree significantly (unreliable data).
  static Future<Duration?> measureSkew() async {
    // We probe hosts we already connect to — no new metadata leakage.
    const probeHosts = [
      'https://broker.emqx.io',
      'https://broker.hivemq.com',
    ];

    final skews = <Duration>[];

    for (final url in probeHosts) {
      try {
        final client = HttpClient()
          ..connectionTimeout = const Duration(seconds: 5);
        final request = await client.headUrl(Uri.parse(url));
        final localBefore = DateTime.now().toUtc();
        final response = await request.close();
        final localAfter = DateTime.now().toUtc();
        await response.drain<void>();
        client.close(force: true);

        final dateHeader = response.headers.value('date');
        if (dateHeader == null) continue;

        final serverTime = HttpDate.parse(dateHeader);
        // Use the midpoint of before/after to cancel out network RTT.
        final localMid = localBefore.add(
          localAfter.difference(localBefore) ~/ 2,
        );
        final skew = localMid.difference(serverTime);

        if (kDebugMode) {
          debugPrint(
            '[TimeSyncGuard] $url → server=$serverTime, '
            'local=$localMid, skew=${skew.inSeconds}s',
          );
        }
        skews.add(skew);
      } catch (e) {
        if (kDebugMode) {
          debugPrint('[TimeSyncGuard] probe $url failed: $e');
        }
        continue;
      }
    }

    // Need at least 2 probes to cross-validate — a single broker
    // may return stale/incorrect Date headers.
    if (skews.length < 2) {
      if (kDebugMode) debugPrint('[TimeSyncGuard] insufficient probes (${skews.length}) — skipping');
      return null;
    }

    // If the two probes disagree by more than 3 minutes, the Date headers
    // are unreliable (stale cache, CDN, etc.) — don't trust either.
    final disagreement = (skews[0] - skews[1]).abs();
    if (disagreement > const Duration(minutes: 3)) {
      if (kDebugMode) {
        debugPrint('[TimeSyncGuard] probes disagree by ${disagreement.inSeconds}s — unreliable');
      }
      return null;
    }

    // Return the average of the two probes.
    final avgMicroseconds = (skews[0].inMicroseconds + skews[1].inMicroseconds) ~/ 2;
    return Duration(microseconds: avgMicroseconds);
  }

  /// Returns true if the device clock is dangerously skewed (> 5 min).
  static Future<bool> isSkewed() async {
    final skew = await measureSkew();
    if (skew == null) return false; // Can't determine — assume OK.
    return skew.abs() > _kMaxDrift;
  }

  /// Human-readable description of a skew value.
  static String describeSkew(Duration skew) {
    final mins = skew.inMinutes.abs();
    final direction = skew.isNegative ? 'behind' : 'ahead';
    return 'Your device clock is ~$mins min $direction. '
        'Burn timers and crypto may behave unexpectedly.';
  }
}
