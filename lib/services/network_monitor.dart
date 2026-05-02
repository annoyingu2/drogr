// ─────────────────────────────────────────────────────────────────────────────
// NetworkMonitor — Connection Robustness ("Elevator Test")
//
// Uses connectivity_plus to detect Wi-Fi ↔ Mobile Data transitions.
// When the underlying transport changes (e.g. leaving a building), the
// P2PConnector triggers an ICE Restart WITHOUT dropping the DoubleRatchet
// session state.
//
// The DoubleRatchet is NOT reset — only the ICE transport layer is
// renegotiated. This preserves forward-secrecy chain continuity.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';

import 'package:connectivity_plus/connectivity_plus.dart';

import 'p2p_connector.dart';

/// Callback fired when the network transport type changes.
typedef OnNetworkTransition = void Function(
  NetworkTransport previous,
  NetworkTransport current,
);

/// Simplified transport type for DRØGR's needs.
enum NetworkTransport { wifi, mobile, ethernet, vpn, none, other }

class NetworkMonitor {
  final Connectivity _connectivity;
  final P2PConnector _connector;

  StreamSubscription<List<ConnectivityResult>>? _subscription;
  NetworkTransport _currentTransport = NetworkTransport.none;
  bool _disposed = false;

  /// Optional callback for UI indicators.
  OnNetworkTransition? onTransition;

  /// Number of ICE restarts triggered by network transitions.
  int _iceRestartCount = 0;
  int get iceRestartCount => _iceRestartCount;

  /// Cooldown to prevent rapid-fire restarts (e.g., flapping networks).
  static const Duration _restartCooldown = Duration(seconds: 5);
  DateTime _lastRestartTime = DateTime.fromMillisecondsSinceEpoch(0);

  NetworkMonitor({
    required P2PConnector connector,
    Connectivity? connectivity,
    this.onTransition,
  })  : _connector = connector,
        _connectivity = connectivity ?? Connectivity();

  NetworkTransport get currentTransport => _currentTransport;

  // ═══════════════════════════════════════════════════════════════════════════
  // INITIALISATION
  // ═══════════════════════════════════════════════════════════════════════════

  /// Start monitoring network connectivity changes.
  Future<void> start() async {
    _assertNotDisposed();

    // Determine the initial transport.
    final initial = await _connectivity.checkConnectivity();
    _currentTransport = _mapResults(initial);

    // Listen for changes.
    _subscription = _connectivity.onConnectivityChanged.listen(
      _handleConnectivityChange,
    );
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // NETWORK TRANSITION HANDLER
  // ═══════════════════════════════════════════════════════════════════════════

  void _handleConnectivityChange(List<ConnectivityResult> results) {
    final newTransport = _mapResults(results);

    // Ignore if transport didn't actually change.
    if (newTransport == _currentTransport) return;

    // Ignore transitions to/from "none" — those are brief disconnects.
    if (newTransport == NetworkTransport.none) {
      _currentTransport = newTransport;
      onTransition?.call(_currentTransport, newTransport);
      return;
    }

    final previous = _currentTransport;
    _currentTransport = newTransport;

    // Notify UI.
    onTransition?.call(previous, newTransport);

    // Only trigger ICE restart if the connection is active.
    if (_connector.phase == ConnectionPhase.directConnected ||
        _connector.phase == ConnectionPhase.relayConnected) {
      _triggerIceRestart();
    }
  }

  /// Trigger an ICE restart with cooldown protection.
  void _triggerIceRestart() {
    final now = DateTime.now();
    if (now.difference(_lastRestartTime) < _restartCooldown) {
      return; // Cooldown active — skip.
    }
    _lastRestartTime = now;
    _iceRestartCount++;

    // Delegate to P2PConnector's ICE restart method.
    _connector.performIceRestart();
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // HELPERS
  // ═══════════════════════════════════════════════════════════════════════════

  /// Map connectivity_plus results to our simplified transport enum.
  NetworkTransport _mapResults(List<ConnectivityResult> results) {
    if (results.isEmpty || results.contains(ConnectivityResult.none)) {
      return NetworkTransport.none;
    }
    if (results.contains(ConnectivityResult.wifi)) {
      return NetworkTransport.wifi;
    }
    if (results.contains(ConnectivityResult.mobile)) {
      return NetworkTransport.mobile;
    }
    if (results.contains(ConnectivityResult.ethernet)) {
      return NetworkTransport.ethernet;
    }
    if (results.contains(ConnectivityResult.vpn)) {
      return NetworkTransport.vpn;
    }
    return NetworkTransport.other;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LIFECYCLE
  // ═══════════════════════════════════════════════════════════════════════════

  void _assertNotDisposed() {
    if (_disposed) throw StateError('NetworkMonitor: used after dispose');
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    await _subscription?.cancel();
    _subscription = null;
  }
}
