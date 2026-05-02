// ─────────────────────────────────────────────────────────────────────────────
// TurnCredentialService — IPv6-First ICE Strategy
//
// Zero accounts. Zero API keys. Zero TURN servers. The CGNAT killer.
//
// Strategy:
//   1. IPv6 Direct (the 90% fix): Both Vodafone DE and Orange RO provide
//      native IPv6 in 2026. With IPv6, every phone gets a globally unique
//      address — no NAT, no TURN needed. STUN just discovers the address.
//      IPv6 is a protocol, not a service. It doesn't "go down".
//
//   2. IPv4 STUN fallback: If IPv6 isn't available, try STUN-discovered
//      IPv4 addresses. Works when at least one side has a public IPv4 or
//      when the NAT is cone-type (not symmetric).
//
//   3. The SDP is post-processed to prioritize IPv6 candidates so the
//      ICE agent tries the global-to-global IPv6 path first.
// ─────────────────────────────────────────────────────────────────────────────

import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;

// ─── Data Types ──────────────────────────────────────────────────────────────

/// A set of time-limited TURN credentials (kept for API compatibility).
class TurnCredentials {
  final String username;
  final String credential;
  final List<String> urls;
  final DateTime expiresAt;

  const TurnCredentials({
    required this.username,
    required this.credential,
    required this.urls,
    required this.expiresAt,
  });

  bool isExpired({Duration margin = const Duration(seconds: 30)}) =>
      DateTime.now().isAfter(expiresAt.subtract(margin));

  Map<String, dynamic> toIceServerConfig() => {
        'urls': urls,
        'username': username,
        'credential': credential,
      };
}

// ─── ICE Strategy Service ─────────────────────────────────────────────────

class TurnCredentialService {
  bool _disposed = false;

  TurnCredentialService();

  // ═══════════════════════════════════════════════════════════════════════════
  // PUBLIC API
  // ═══════════════════════════════════════════════════════════════════════════

  /// STUN-only ICE server list for IPv6-first strategy.
  ///
  /// Google STUN supports both IPv4 and IPv6 (dual-stack).
  /// When a phone has IPv6, STUN returns its global IPv6 address as a
  /// server-reflexive candidate. The ICE agent then connects directly
  /// IPv6-to-IPv6, bypassing CGNAT entirely.
  ///
  /// No TURN servers are included because:
  ///   - All known free public TURN servers are dead (Viagenie, Bistri,
  ///     OpenRelay) or require paid accounts (Cloudflare, Metered).
  ///   - IPv6 direct connection doesn't need relay.
  ///   - IPv4 STUN still works for non-symmetric NAT.
  static List<Map<String, dynamic>> getHardcodedIceServers() {
    return [
      // Google STUN — dual-stack (IPv4 + IPv6), most reliable
      {
        'urls': [
          'stun:stun.l.google.com:19302',
          'stun:stun1.l.google.com:19302',
          'stun:stun2.l.google.com:19302',
          'stun:stun3.l.google.com:19302',
          'stun:stun4.l.google.com:19302',
        ],
      },
      // Cloudflare STUN — anycast, dual-stack
      {
        'urls': ['stun:stun.cloudflare.com:3478'],
      },
    ];
  }

  /// Get the ICE servers list.
  Future<List<Map<String, dynamic>>> getIceServers() async {
    _assertNotDisposed();
    return getHardcodedIceServers();
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // IPv6 SDP UTILITIES
  // ═══════════════════════════════════════════════════════════════════════════

  /// Check if an ICE candidate string contains an IPv6 address.
  ///
  /// ICE candidate format: `candidate:... <ip> <port> ...`
  /// IPv6 addresses contain colons (e.g. 2001:db8::1).
  /// We check the connection-address field (5th space-separated token).
  static bool isIpv6Candidate(String candidate) {
    // IPv6 addresses in ICE candidates contain colons in the IP field.
    // The IP is typically at index 4 (0-based) in the candidate string.
    final parts = candidate.split(' ');
    if (parts.length > 4) {
      final ip = parts[4];
      // IPv6 addresses contain colons. IPv4 addresses contain dots.
      return ip.contains(':');
    }
    return false;
  }

  /// Check if an IPv6 address is link-local (fe80::) — should be filtered.
  static bool isLinkLocalIpv6(String candidate) {
    final parts = candidate.split(' ');
    if (parts.length > 4) {
      return parts[4].toLowerCase().startsWith('fe80');
    }
    return false;
  }

  /// Reorder SDP to prioritize IPv6 candidates.
  ///
  /// This puts IPv6 `a=candidate:` lines before IPv4 ones within each
  /// media section, so the ICE agent tries the global-to-global IPv6
  /// path first. IPv4 candidates are kept as fallback.
  static String reorderSdpIpv6First(String sdp) {
    final lines = sdp.split('\r\n');
    final result = <String>[];
    final ipv6Candidates = <String>[];
    final ipv4Candidates = <String>[];

    for (final line in lines) {
      if (line.startsWith('a=candidate:')) {
        if (isIpv6Candidate(line) && !isLinkLocalIpv6(line)) {
          ipv6Candidates.add(line);
        } else {
          ipv4Candidates.add(line);
        }
      } else {
        // When we hit a non-candidate line after collecting candidates,
        // flush them in IPv6-first order.
        if (ipv6Candidates.isNotEmpty || ipv4Candidates.isNotEmpty) {
          result.addAll(ipv6Candidates);
          result.addAll(ipv4Candidates);
          ipv6Candidates.clear();
          ipv4Candidates.clear();
        }
        result.add(line);
      }
    }

    // Flush any trailing candidates.
    if (ipv6Candidates.isNotEmpty || ipv4Candidates.isNotEmpty) {
      result.addAll(ipv6Candidates);
      result.addAll(ipv4Candidates);
    }

    final reordered = result.join('\r\n');
    if (kDebugMode) {
      final v6Count = RegExp(r'a=candidate:.*?\s[\da-fA-F]*:[\da-fA-F]*:')
          .allMatches(reordered)
          .length;
      final v4Count = RegExp(r'a=candidate:.*?\s\d+\.\d+\.\d+\.\d+')
          .allMatches(reordered)
          .length;
      debugPrint('[ICE] SDP reordered: $v6Count IPv6 candidates, '
          '$v4Count IPv4 candidates');
    }
    return reordered;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LIFECYCLE
  // ═══════════════════════════════════════════════════════════════════════════

  void startAutoRefresh() {} // No-op — credentials are static.
  void stopAutoRefresh() {} // No-op.

  void _assertNotDisposed() {
    if (_disposed) {
      throw StateError('TurnCredentialService: used after dispose');
    }
  }

  void dispose() {
    _disposed = true;
    if (kDebugMode) {
      debugPrint('[ICE] TurnCredentialService disposed');
    }
  }
}

class TurnCredentialException implements Exception {
  final String message;
  const TurnCredentialException(this.message);

  @override
  String toString() => 'TurnCredentialException: $message';
}
