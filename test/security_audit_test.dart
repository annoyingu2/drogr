// ─────────────────────────────────────────────────────────────────────────────
// Integration Test 5: Security Audit — Heap Dump & STUN/TURN Leak Verification
//
// Verifies:
//   1. No String version of the shared secret exists in scanned objects.
//   2. No public IP is emitted via ICE candidates before the DoubleRatchet
//      handshake is confirmed.
//   3. SecureBytes are properly zeroed after disposal.
//   4. Full audit pipeline produces pass/fail results.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:drogr/crypto/secure_bytes.dart';
import 'package:drogr/services/p2p_connector.dart';
import 'package:drogr/utils/security_audit.dart';

void main() {
  group('Security Audit — Heap Dump Analysis', () {
    test('no String leak when secret is handled as Uint8List only', () {
      final secret = Uint8List.fromList(utf8.encode('my-super-secret-passphrase'));

      // These strings do NOT contain the secret — audit should pass.
      final suspects = [
        'unrelated string',
        'another harmless value',
        'DRØGR app title',
      ];

      final result = SecurityAuditor.auditSecretStringLeak(
        secretBytes: secret,
        suspectedStrings: suspects,
      );

      expect(result.passed, isTrue);
      expect(result.detail, contains('No String versions'));
    });

    test('detects String leak when secret appears in a scanned object', () {
      final secret = Uint8List.fromList(utf8.encode('leaked-secret'));

      final suspects = [
        'some prefix leaked-secret some suffix', // LEAK!
        'clean string',
      ];

      final result = SecurityAuditor.auditSecretStringLeak(
        secretBytes: secret,
        suspectedStrings: suspects,
      );

      expect(result.passed, isFalse);
      expect(result.detail, contains('LEAKED'));
      expect(result.detail, contains('index 0'));
    });

    test('SecureBytes disposal audit passes after dispose()', () {
      final sb = SecureBytes(Uint8List.fromList([1, 2, 3, 4]));
      sb.dispose();

      final result = SecurityAuditor.auditSecureBytesZeroed(
        label: 'test-key',
        secureBytes: sb,
      );

      expect(result.passed, isTrue);
    });

    test('SecureBytes disposal audit fails before dispose()', () {
      final sb = SecureBytes(Uint8List.fromList([1, 2, 3, 4]));

      final result = SecurityAuditor.auditSecureBytesZeroed(
        label: 'test-key',
        secureBytes: sb,
      );

      expect(result.passed, isFalse);
      expect(result.detail, contains('NOT been disposed'));

      sb.dispose(); // Clean up.
    });

    test('buffer zeroed audit passes for zeroed buffer', () {
      final buf = Uint8List(32); // Already all zeros.

      final result = SecurityAuditor.auditBufferZeroed(
        label: 'root-key',
        buffer: buf,
      );

      expect(result.passed, isTrue);
    });

    test('buffer zeroed audit fails for non-zeroed buffer', () {
      final buf = Uint8List.fromList([0, 0, 42, 0]);

      final result = SecurityAuditor.auditBufferZeroed(
        label: 'chain-key',
        buffer: buf,
      );

      expect(result.passed, isFalse);
      expect(result.detail, contains('1 non-zero'));
    });
  });

  group('Security Audit — STUN/TURN Leak Check', () {
    test('no leak when relay-phase candidates are private IPs only', () {
      final log = [
        // During relay phase — only private IPs and relay candidates.
        const IceCandidateLogEntry(
          candidate: 'candidate:1 1 udp 2122260223 192.168.1.100 54321 typ host',
          phase: ConnectionPhase.relayConnecting,
        ),
        const IceCandidateLogEntry(
          candidate: 'candidate:2 1 udp 1686052607 10.0.0.5 12345 typ srflx',
          phase: ConnectionPhase.relayConnected,
        ),
        // After handshake — public IP is fine.
        const IceCandidateLogEntry(
          candidate: 'candidate:3 1 udp 41819903 203.0.113.42 9999 typ relay',
          phase: ConnectionPhase.directConnected,
        ),
      ];

      final result = SecurityAuditor.auditIceCandidateLeaks(
        candidateLog: log,
      );

      expect(result.passed, isTrue);
      expect(result.detail, contains('3 candidates audited'));
    });

    test('detects leak when public IP appears before handshake', () {
      final log = [
        const IceCandidateLogEntry(
          candidate: 'candidate:1 1 udp 2122260223 203.0.113.42 54321 typ host',
          phase: ConnectionPhase.relayConnecting, // BEFORE handshake!
        ),
      ];

      final result = SecurityAuditor.auditIceCandidateLeaks(
        candidateLog: log,
      );

      expect(result.passed, isFalse);
      expect(result.detail, contains('LEAKED'));
      expect(result.detail, contains('203.0.113.42'));
    });

    test('public IP after upgrading phase is allowed', () {
      final log = [
        const IceCandidateLogEntry(
          candidate: 'candidate:1 1 udp 41819903 8.8.8.8 9999 typ relay',
          phase: ConnectionPhase.upgrading,
        ),
        const IceCandidateLogEntry(
          candidate: 'candidate:2 1 udp 41819903 1.1.1.1 8888 typ relay',
          phase: ConnectionPhase.directConnected,
        ),
      ];

      final result = SecurityAuditor.auditIceCandidateLeaks(
        candidateLog: log,
      );

      expect(result.passed, isTrue);
    });

    test('loopback and link-local IPs are not flagged', () {
      final log = [
        const IceCandidateLogEntry(
          candidate: 'candidate:1 1 udp 2122260223 127.0.0.1 3000 typ host',
          phase: ConnectionPhase.relayConnecting,
        ),
        const IceCandidateLogEntry(
          candidate: 'candidate:2 1 udp 2122260223 169.254.1.1 5000 typ host',
          phase: ConnectionPhase.ratchetHandshake,
        ),
      ];

      final result = SecurityAuditor.auditIceCandidateLeaks(
        candidateLog: log,
      );

      expect(result.passed, isTrue);
    });

    test('RFC 1918 172.16-31.x.x range is correctly identified as private', () {
      final log = [
        const IceCandidateLogEntry(
          candidate: 'candidate:1 1 udp 2122260223 172.16.0.1 3000 typ host',
          phase: ConnectionPhase.signalingOffer,
        ),
        const IceCandidateLogEntry(
          candidate: 'candidate:2 1 udp 2122260223 172.31.255.255 3000 typ host',
          phase: ConnectionPhase.signalingAnswer,
        ),
      ];

      final result = SecurityAuditor.auditIceCandidateLeaks(
        candidateLog: log,
      );

      expect(result.passed, isTrue);
    });

    test('172.32.x.x is NOT private — should be flagged', () {
      final log = [
        const IceCandidateLogEntry(
          candidate: 'candidate:1 1 udp 2122260223 172.32.0.1 3000 typ host',
          phase: ConnectionPhase.relayConnecting,
        ),
      ];

      final result = SecurityAuditor.auditIceCandidateLeaks(
        candidateLog: log,
      );

      expect(result.passed, isFalse);
      expect(result.detail, contains('172.32.0.1'));
    });
  });

  group('Security Audit — Full Audit Pipeline', () {
    test('full audit passes when everything is clean', () {
      final secret = Uint8List.fromList(utf8.encode('clean-session'));
      final sb = SecureBytes(Uint8List.fromList([10, 20, 30]));
      sb.dispose();

      final result = SecurityAuditor.runFullAudit(
        secretBytes: secret,
        suspectedStrings: ['no leak here'],
        secureBytesEntries: [
          SecureBytesAuditEntry(label: 'sym-key', secureBytes: sb),
        ],
        bufferEntries: [
          BufferAuditEntry(label: 'zeroed-buf', buffer: Uint8List(16)),
        ],
        candidateLog: [
          const IceCandidateLogEntry(
            candidate: 'candidate:1 1 udp 2122260223 10.0.0.1 5000 typ host',
            phase: ConnectionPhase.relayConnected,
          ),
        ],
      );

      expect(result.passed, isTrue);
      expect(result.summary, contains('ALL CHECKS PASSED'));
    });

    test('full audit fails when any check fails', () {
      final secret = Uint8List.fromList(utf8.encode('oops-leaked'));

      final result = SecurityAuditor.runFullAudit(
        secretBytes: secret,
        suspectedStrings: ['the secret is oops-leaked!'], // LEAK
        candidateLog: [],
      );

      expect(result.passed, isFalse);
      expect(result.summary, contains('FAILURES DETECTED'));
    });
  });
}
