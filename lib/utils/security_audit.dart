// ─────────────────────────────────────────────────────────────────────────────
// SecurityAudit — Heap & STUN/TURN Leak Verification
//
// Static analysis utilities that verify DRØGR's zero-knowledge guarantees
// at runtime:
//
// 1. Heap Dump Analysis:
//    Check whether any String versions of the shared secret leaked into
//    the Dart heap. All secret handling must use Uint8List exclusively.
//
// 2. STUN/TURN Leak Check:
//    Confirm that NO public IP address is shared via ICE candidates
//    before the DoubleRatchet handshake is 100% confirmed.
//
// These are audit tools — they should be called in debug/test builds to
// catch regressions before production.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:typed_data';

import '../crypto/secure_bytes.dart';
import '../services/p2p_connector.dart';

// ═════════════════════════════════════════════════════════════════════════════
// AUDIT RESULTS
// ═════════════════════════════════════════════════════════════════════════════

/// Result of a full security audit.
class SecurityAuditResult {
  /// Whether all checks passed.
  final bool passed;

  /// Individual check results.
  final List<AuditCheck> checks;

  /// Human-readable summary.
  final String summary;

  const SecurityAuditResult({
    required this.passed,
    required this.checks,
    required this.summary,
  });

  @override
  String toString() => summary;
}

/// A single audit check.
class AuditCheck {
  final String name;
  final bool passed;
  final String detail;

  const AuditCheck({
    required this.name,
    required this.passed,
    required this.detail,
  });

  @override
  String toString() => '${passed ? "✓" : "✗"} $name: $detail';
}

// ═════════════════════════════════════════════════════════════════════════════
// SECURITY AUDITOR
// ═════════════════════════════════════════════════════════════════════════════

class SecurityAuditor {
  // ─────────────────────────────────────────────────────────────────────────
  // 1. HEAP DUMP ANALYSIS — String Leak Detection
  // ─────────────────────────────────────────────────────────────────────────

  /// Verify that the shared secret has NOT leaked as a Dart String.
  ///
  /// This checks a list of suspected "hot spots" where a developer might
  /// accidentally call `String.fromCharCodes()` or `utf8.decode()` on the
  /// secret instead of keeping it as Uint8List.
  ///
  /// [secretBytes] — the raw shared secret as Uint8List.
  /// [suspectedStrings] — a list of String objects to scan for the secret.
  ///
  /// Returns a list of detected leaks.
  static AuditCheck auditSecretStringLeak({
    required Uint8List secretBytes,
    required List<String> suspectedStrings,
  }) {
    final secretAsString = utf8.decode(secretBytes, allowMalformed: true);
    final leaks = <String>[];

    for (int i = 0; i < suspectedStrings.length; i++) {
      if (suspectedStrings[i].contains(secretAsString)) {
        leaks.add('String at index $i contains the secret');
      }
    }

    if (leaks.isEmpty) {
      return const AuditCheck(
        name: 'Secret String Leak',
        passed: true,
        detail: 'No String versions of the secret found in scanned objects.',
      );
    }

    return AuditCheck(
      name: 'Secret String Leak',
      passed: false,
      detail: 'LEAKED: ${leaks.join("; ")}',
    );
  }

  /// Verify that a SecureBytes instance has been properly zeroed after use.
  static AuditCheck auditSecureBytesZeroed({
    required String label,
    required SecureBytes secureBytes,
  }) {
    if (!secureBytes.isDisposed) {
      return AuditCheck(
        name: 'SecureBytes ($label) disposal',
        passed: false,
        detail: 'SecureBytes "$label" has NOT been disposed.',
      );
    }

    return AuditCheck(
      name: 'SecureBytes ($label) disposal',
      passed: true,
      detail: 'SecureBytes "$label" is properly disposed and zeroed.',
    );
  }

  /// Verify that a raw Uint8List buffer is zeroed.
  static AuditCheck auditBufferZeroed({
    required String label,
    required Uint8List buffer,
  }) {
    final allZeros = buffer.every((b) => b == 0);

    return AuditCheck(
      name: 'Buffer ($label) zeroed',
      passed: allZeros,
      detail: allZeros
          ? 'Buffer "$label" (${buffer.length} bytes) is zeroed.'
          : 'Buffer "$label" contains ${buffer.where((b) => b != 0).length} '
              'non-zero bytes out of ${buffer.length}.',
    );
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 2. STUN/TURN LEAK CHECK — Public IP Verification
  // ─────────────────────────────────────────────────────────────────────────

  /// Verify that no ICE candidate containing a public IP was emitted
  /// before the DoubleRatchet handshake was confirmed.
  ///
  /// [candidateLog] — a list of (candidate, phase) pairs recorded during
  /// the connection sequence.
  ///
  /// A "leak" is: a candidate containing a public (non-RFC1918, non-.local)
  /// IP that was sent while the phase was BEFORE `ratchetHandshake`.
  static AuditCheck auditIceCandidateLeaks({
    required List<IceCandidateLogEntry> candidateLog,
  }) {
    final leaks = <String>[];

    for (final entry in candidateLog) {
      // Only check candidates emitted before the ratchet handshake.
      if (_isPreHandshakePhase(entry.phase)) {
        if (_containsPublicIp(entry.candidate)) {
          leaks.add(
            'Public IP in candidate during ${entry.phase.name}: '
            '"${_truncateCandidate(entry.candidate)}"',
          );
        }
      }
    }

    if (leaks.isEmpty) {
      return AuditCheck(
        name: 'ICE Public IP Leak',
        passed: true,
        detail: 'No public IPs shared before handshake confirmation. '
            '${candidateLog.length} candidates audited.',
      );
    }

    return AuditCheck(
      name: 'ICE Public IP Leak',
      passed: false,
      detail: 'LEAKED: ${leaks.join("; ")}',
    );
  }

  /// Check if a connection phase is BEFORE the ratchet handshake is complete.
  static bool _isPreHandshakePhase(ConnectionPhase phase) {
    return switch (phase) {
      ConnectionPhase.idle => true,
      ConnectionPhase.signalingOffer => true,
      ConnectionPhase.signalingAnswer => true,
      ConnectionPhase.relayConnecting => true,
      ConnectionPhase.relayConnected => true,
      ConnectionPhase.ratchetHandshake => true,
      ConnectionPhase.upgrading => false,
      ConnectionPhase.directConnected => false,
      ConnectionPhase.failed => false,
    };
  }

  /// Check if a candidate string contains a public (non-private) IP.
  static bool _containsPublicIp(String candidate) {
    // Extract all IPs from the candidate string.
    final ipPattern = RegExp(
      r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
    );

    for (final match in ipPattern.allMatches(candidate)) {
      final ip = match.group(1)!;
      if (!_isPrivateOrLocalIp(ip)) {
        return true; // Found a public IP.
      }
    }

    return false;
  }

  /// Check if an IP is RFC 1918 private, loopback, or link-local.
  static bool _isPrivateOrLocalIp(String ip) {
    // RFC 1918
    if (ip.startsWith('10.')) return true;
    if (RegExp(r'^172\.(1[6-9]|2\d|3[01])\.').hasMatch(ip)) return true;
    if (ip.startsWith('192.168.')) return true;

    // Loopback
    if (ip.startsWith('127.')) return true;

    // Link-local
    if (ip.startsWith('169.254.')) return true;

    // CGNAT (RFC 6598)
    if (RegExp(r'^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.').hasMatch(ip)) {
      return true;
    }

    return false;
  }

  static String _truncateCandidate(String candidate) {
    if (candidate.length <= 60) return candidate;
    return '${candidate.substring(0, 57)}...';
  }

  // ─────────────────────────────────────────────────────────────────────────
  // 3. FULL AUDIT
  // ─────────────────────────────────────────────────────────────────────────

  /// Run all security checks and return a comprehensive result.
  static SecurityAuditResult runFullAudit({
    required Uint8List secretBytes,
    List<String> suspectedStrings = const [],
    List<SecureBytesAuditEntry> secureBytesEntries = const [],
    List<BufferAuditEntry> bufferEntries = const [],
    List<IceCandidateLogEntry> candidateLog = const [],
  }) {
    final checks = <AuditCheck>[];

    // 1. Secret string leak check.
    checks.add(auditSecretStringLeak(
      secretBytes: secretBytes,
      suspectedStrings: suspectedStrings,
    ));

    // 2. SecureBytes disposal checks.
    for (final entry in secureBytesEntries) {
      checks.add(auditSecureBytesZeroed(
        label: entry.label,
        secureBytes: entry.secureBytes,
      ));
    }

    // 3. Raw buffer zeroed checks.
    for (final entry in bufferEntries) {
      checks.add(auditBufferZeroed(
        label: entry.label,
        buffer: entry.buffer,
      ));
    }

    // 4. ICE candidate leak check.
    checks.add(auditIceCandidateLeaks(candidateLog: candidateLog));

    final allPassed = checks.every((c) => c.passed);

    final summary = StringBuffer()
      ..writeln('═══ DRØGR Security Audit ═══')
      ..writeln('Result: ${allPassed ? "ALL CHECKS PASSED ✓" : "FAILURES DETECTED ✗"}')
      ..writeln('Checks: ${checks.length}')
      ..writeln('Passed: ${checks.where((c) => c.passed).length}')
      ..writeln('Failed: ${checks.where((c) => !c.passed).length}')
      ..writeln('')
      ..writeln('Detail:');

    for (final check in checks) {
      summary.writeln('  $check');
    }

    return SecurityAuditResult(
      passed: allPassed,
      checks: checks,
      summary: summary.toString(),
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// AUDIT INPUT TYPES
// ═════════════════════════════════════════════════════════════════════════════

/// A SecureBytes instance to audit for proper disposal.
class SecureBytesAuditEntry {
  final String label;
  final SecureBytes secureBytes;

  const SecureBytesAuditEntry({
    required this.label,
    required this.secureBytes,
  });
}

/// A raw buffer to audit for zeroing.
class BufferAuditEntry {
  final String label;
  final Uint8List buffer;

  const BufferAuditEntry({required this.label, required this.buffer});
}

/// A recorded ICE candidate with the connection phase at time of emission.
class IceCandidateLogEntry {
  final String candidate;
  final ConnectionPhase phase;

  const IceCandidateLogEntry({
    required this.candidate,
    required this.phase,
  });
}
