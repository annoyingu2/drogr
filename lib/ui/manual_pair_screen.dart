// ─────────────────────────────────────────────────────────────────────────────
// ManualPairScreen — Automatic P2P Pairing via Anonymous MQTT Signaling
//
// Both peers enter the same shared secret. The app then:
//   1. Derives an MQTT topic from the secret (sha256 hash).
//   2. Connects to a free public MQTT broker (EMQX / HiveMQ).
//   3. Exchanges encrypted SDP offers/answers over the MQTT topic.
//   4. Attempts direct P2P via WebRTC (10-second window).
//   5. If P2P fails, silently pivots to MQTT relay mode.
//
// No copy-paste. No servers to host. No accounts. Universal connectivity.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';

import 'package:flutter/material.dart';

import '../services/mqtt_signaling_service.dart';
import 'chat_screen.dart' show DrogrColors;

/// Callback when pairing completes. Passes back the role (initiator or not).
typedef OnPairComplete = void Function({
  required String localSdp,
  required String remoteSdp,
  required bool isInitiator,
});

class ManualPairScreen extends StatefulWidget {
  /// Generate a WebRTC SDP offer (caller creates P2PConnector internally).
  final Future<String> Function() generateOffer;

  /// Process a remote offer and generate an answer SDP.
  final Future<String> Function(String offerSdp) handleOffer;

  /// Apply the remote answer (initiator only).
  final Future<void> Function(String answerSdp) applyAnswer;

  /// MQTT signaling service for automatic SDP exchange and relay fallback.
  final MqttSignalingService mqttService;

  /// Called when pairing is complete (both SDPs exchanged).
  final VoidCallback onConnected;

  /// Called when the connection fails (ICE timeout, etc).
  /// If provided, ManualPairScreen will show an error with retry option.
  final Stream<void>? onConnectionFailed;

  /// When true, automatically create a room (publish an offer) as soon as
  /// the MQTT broker is connected — no manual tap required.  Used for
  /// auto-reconnect after the peer disconnects mid-chat.
  final bool autoCreate;

  const ManualPairScreen({
    super.key,
    required this.generateOffer,
    required this.handleOffer,
    required this.applyAnswer,
    required this.mqttService,
    required this.onConnected,
    this.onConnectionFailed,
    this.autoCreate = false,
  });

  @override
  State<ManualPairScreen> createState() => _ManualPairScreenState();
}

enum _PairStep {
  mqttConnecting,  // Connecting to MQTT broker
  chooseRole,      // User picks initiator/responder
  // Initiator flow:
  generatingOffer, // Creating WebRTC SDP offer
  waitingForPeer,  // Offer published; waiting for peer's answer on MQTT
  // Responder flow:
  waitingForOffer, // Subscribed; waiting for initiator's offer on MQTT
  processingOffer, // Received offer; generating + publishing answer
  // Done:
  connecting,      // SDP exchanged; P2P attempt (10s) then MQTT relay
  connected,
  error,
}

class _ManualPairScreenState extends State<ManualPairScreen> {
  _PairStep _step = _PairStep.mqttConnecting;
  String? _error;
  StreamSubscription<void>? _failSub;
  StreamSubscription<String>? _offerSub;
  StreamSubscription<String>? _answerSub;
  Timer? _republishTimer; // Re-publishes the SDP offer every 3s

  @override
  void initState() {
    super.initState();
    // Listen for connection failure from P2PConnector.
    _failSub = widget.onConnectionFailed?.listen((_) {
      if (mounted &&
          _step != _PairStep.chooseRole &&
          _step != _PairStep.connected) {
        setState(() {
          _error = 'Connection could not be established.';
          _step = _PairStep.error;
        });
      }
    });

    // Start connecting to the MQTT broker.
    _connectMqtt();
  }

  @override
  void dispose() {
    _failSub?.cancel();
    _offerSub?.cancel();
    _answerSub?.cancel();
    _republishTimer?.cancel();
    super.dispose();
  }

  // ══════════════════════════════════════════════════════════════════════════
  // MQTT CONNECTION
  // ══════════════════════════════════════════════════════════════════════════

  Future<void> _connectMqtt() async {
    try {
      await widget.mqttService.connect();
      if (mounted) {
        if (widget.autoCreate) {
          // Skip role-choice screen — immediately create a room.
          _createInvite();
        } else {
          setState(() => _step = _PairStep.chooseRole);
        }
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = 'Could not reach signaling relay.\n$e';
          _step = _PairStep.error;
        });
      }
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  // INITIATOR FLOW
  // ══════════════════════════════════════════════════════════════════════════

  Future<void> _createInvite() async {
    setState(() => _step = _PairStep.generatingOffer);
    try {
      // Generate WebRTC SDP offer (creates P2PConnector in main.dart).
      final sdp = await widget.generateOffer();

      // Listen for the peer's answer on MQTT.
      _answerSub?.cancel();
      _answerSub = widget.mqttService.onSdpAnswer.listen((answerSdp) async {
        _answerSub?.cancel();
        _offerSub?.cancel(); // No longer need to watch for glare.
        _republishTimer?.cancel(); // Got an answer — stop re-publishing.
        if (!mounted) return;
        setState(() => _step = _PairStep.connecting);
        try {
          await widget.applyAnswer(answerSdp);
        } catch (e) {
          if (mounted) {
            setState(() {
              _error = 'Failed to apply peer response: $e';
              _step = _PairStep.error;
            });
          }
        }
      });

      // ── Glare handling: also listen for a competing offer ─────────────
      // If the remote peer also pressed CREATE, their retained offer will
      // arrive here. handleOffer() uses Perfect Negotiation to decide
      // which side wins (polite peer rolls back, impolite ignores).
      _offerSub?.cancel();
      _offerSub = widget.mqttService.onSdpOffer.listen((offerSdp) async {
        _offerSub?.cancel();
        _answerSub?.cancel();
        _republishTimer?.cancel();
        if (!mounted) return;
        try {
          final answerSdp = await widget.handleOffer(offerSdp);
          if (answerSdp.isEmpty) return; // Impolite peer — ignore.
          // Polite peer rolled back and generated an answer.
          setState(() => _step = _PairStep.connecting);
        } catch (e) {
          if (mounted) {
            setState(() {
              _error = 'Glare resolution failed: $e';
              _step = _PairStep.error;
            });
          }
        }
      });

      // Publish the encrypted offer to the MQTT topic.
      await widget.mqttService.publishOffer(sdp);

      // Re-publish the offer every 3 seconds while waiting for the peer.
      // Public MQTT brokers can drop messages under load; periodic
      // re-publishing ensures the joiner eventually receives the offer.
      _republishTimer?.cancel();
      _republishTimer = Timer.periodic(const Duration(seconds: 3), (_) {
        if (_step == _PairStep.waitingForPeer && mounted) {
          widget.mqttService.publishOffer(sdp);
        } else {
          _republishTimer?.cancel();
        }
      });

      if (mounted) {
        setState(() => _step = _PairStep.waitingForPeer);
      }
    } catch (e) {
      _republishTimer?.cancel();
      if (mounted) {
        setState(() {
          _error = 'Failed to create invite: $e';
          _step = _PairStep.error;
        });
      }
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  // RESPONDER FLOW
  // ══════════════════════════════════════════════════════════════════════════

  void _joinRoom() {
    setState(() => _step = _PairStep.waitingForOffer);

    // Listen for the initiator's offer on MQTT.
    _offerSub?.cancel();
    _offerSub = widget.mqttService.onSdpOffer.listen((offerSdp) async {
      _offerSub?.cancel();
      if (!mounted) return;
      _processIncomingOffer(offerSdp);
    });

    // ── Replay any retained offer that arrived before we subscribed ────
    // Broadcast streams don't buffer events, so if the broker delivered
    // the retained SDP offer during connect() (before _joinRoom ran),
    // it was lost. Replay it now.
    final pending = widget.mqttService.consumePendingOffer();
    if (pending != null) {
      _offerSub?.cancel();
      _processIncomingOffer(pending);
    }
  }

  Future<void> _processIncomingOffer(String offerSdp) async {
    if (!mounted) return;
    setState(() => _step = _PairStep.processingOffer);
    try {
      // Process the offer (creates P2PConnector in main.dart).
      final answerSdp = await widget.handleOffer(offerSdp);

      // Publish the encrypted answer to the MQTT topic.
      await widget.mqttService.publishAnswer(answerSdp);

      if (mounted) {
        setState(() => _step = _PairStep.connecting);
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = 'Failed to process invite: $e';
          _step = _PairStep.error;
        });
      }
    }
  }

  // ══════════════════════════════════════════════════════════════════════════
  // BUILD
  // ══════════════════════════════════════════════════════════════════════════

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: DrogrColors.background,
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 24),
          child: _buildStep(),
        ),
      ),
    );
  }

  Widget _buildStep() {
    return switch (_step) {
      _PairStep.mqttConnecting => _buildLoading('Connecting to relay…'),
      _PairStep.chooseRole => _buildChooseRole(),
      _PairStep.generatingOffer => _buildLoading('Creating secure offer…'),
      _PairStep.waitingForPeer => _buildWaiting('Waiting for peer…',
          'Encrypted invite published.\n'
          'Re-broadcasting every 3 s\u2026\n\n'
          '\u{1F7E2} Channel active \u2014 listening for answer'),
      _PairStep.waitingForOffer => _buildWaiting('Listening\u2026',
          'Scanning for encrypted invite.\n\n'
          '\u{1F7E2} Channel active \u2014 waiting for offer'),
      _PairStep.processingOffer => _buildLoading('Processing invite…'),
      _PairStep.connecting => _buildLoading('Establishing connection…'),
      _PairStep.connected => _buildLoading('Connected!'),
      _PairStep.error => _buildError(),
    };
  }

  // ── Step: Choose Role ─────────────────────────────────────────────────

  Widget _buildChooseRole() {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.link, color: DrogrColors.accent, size: 48),
          const SizedBox(height: 16),
          const Text(
            'PAIR DEVICES',
            style: TextStyle(
              color: DrogrColors.textPrimary,
              fontSize: 20,
              fontWeight: FontWeight.w600,
              letterSpacing: 3,
              fontFamily: 'monospace',
            ),
          ),
          const SizedBox(height: 8),
          const Text(
            'Both phones enter the same secret.\nConnection is fully automatic.',
            textAlign: TextAlign.center,
            style: TextStyle(
              color: DrogrColors.textSecondary,
              fontSize: 13,
            ),
          ),
          const SizedBox(height: 48),

          // CREATE ROOM button (initiator)
          SizedBox(
            width: double.infinity,
            height: 56,
            child: ElevatedButton.icon(
              icon: const Icon(Icons.upload_rounded, size: 20),
              label: const Text(
                'CREATE ROOM',
                style: TextStyle(
                  letterSpacing: 2,
                  fontWeight: FontWeight.w600,
                ),
              ),
              style: ElevatedButton.styleFrom(
                backgroundColor: DrogrColors.accent,
                foregroundColor: Colors.black,
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(4),
                ),
              ),
              onPressed: _createInvite,
            ),
          ),
          const SizedBox(height: 16),

          // JOIN ROOM button (responder)
          SizedBox(
            width: double.infinity,
            height: 56,
            child: OutlinedButton.icon(
              icon: const Icon(Icons.download_rounded, size: 20),
              label: const Text(
                'JOIN ROOM',
                style: TextStyle(
                  letterSpacing: 2,
                  fontWeight: FontWeight.w600,
                ),
              ),
              style: OutlinedButton.styleFrom(
                foregroundColor: DrogrColors.accent,
                side: const BorderSide(color: DrogrColors.accent),
                shape: RoundedRectangleBorder(
                  borderRadius: BorderRadius.circular(4),
                ),
              ),
              onPressed: _joinRoom,
            ),
          ),
        ],
      ),
    );
  }

  // ── Step: Waiting for Peer ──────────────────────────────────────────────

  Widget _buildWaiting(String title, String subtitle) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const CircularProgressIndicator(
            color: DrogrColors.accent,
            strokeWidth: 2,
          ),
          const SizedBox(height: 24),
          Text(
            title,
            style: const TextStyle(
              color: DrogrColors.accent,
              fontSize: 14,
              letterSpacing: 2,
              fontFamily: 'monospace',
            ),
          ),
          const SizedBox(height: 12),
          Text(
            subtitle,
            textAlign: TextAlign.center,
            style: const TextStyle(
              color: DrogrColors.textSecondary,
              fontSize: 12,
              height: 1.5,
            ),
          ),
          const SizedBox(height: 32),
          TextButton(
            onPressed: () {
              _offerSub?.cancel();
              _answerSub?.cancel();
              setState(() {
                _step = _PairStep.chooseRole;
              });
            },
            child: const Text(
              '← BACK',
              style: TextStyle(
                color: DrogrColors.textSecondary,
                letterSpacing: 1,
              ),
            ),
          ),
        ],
      ),
    );
  }
  // ── Loading / Error ───────────────────────────────────────────────────

  Widget _buildLoading(String message) {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const CircularProgressIndicator(
            color: DrogrColors.accent,
            strokeWidth: 2,
          ),
          const SizedBox(height: 24),
          Text(
            message,
            style: const TextStyle(
              color: DrogrColors.accent,
              fontSize: 14,
              letterSpacing: 2,
              fontFamily: 'monospace',
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildError() {
    return Center(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Icon(Icons.error_outline, color: DrogrColors.danger, size: 48),
          const SizedBox(height: 16),
          Text(
            _error ?? 'Unknown error',
            textAlign: TextAlign.center,
            style: const TextStyle(
              color: DrogrColors.danger,
              fontSize: 14,
            ),
          ),
          const SizedBox(height: 20),
          OutlinedButton.icon(
            icon: const Icon(Icons.help_outline, size: 16),
            label: const Text(
              'TROUBLESHOOTING',
              style: TextStyle(letterSpacing: 1),
            ),
            style: OutlinedButton.styleFrom(
              foregroundColor: DrogrColors.textSecondary,
              side: const BorderSide(color: DrogrColors.border),
              padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 10),
            ),
            onPressed: () {
              showDialog(
                context: context,
                builder: (_) => AlertDialog(
                  backgroundColor: DrogrColors.surface,
                  title: const Text(
                    'Connection Blocked',
                    style: TextStyle(
                      color: DrogrColors.textPrimary,
                      fontSize: 16,
                      fontWeight: FontWeight.bold,
                    ),
                  ),
                  content: const Text(
                    'Your current network (likely IPv4 WiFi) is blocking a '
                    'direct connection.\n\n'
                    'To fix this, briefly switch to 5G/Mobile Data or ensure '
                    'your router has IPv6 enabled.',
                    style: TextStyle(
                      color: DrogrColors.textSecondary,
                      fontSize: 14,
                      height: 1.5,
                    ),
                  ),
                  actions: [
                    TextButton(
                      onPressed: () => Navigator.of(context).pop(),
                      child: const Text(
                        'GOT IT',
                        style: TextStyle(
                          color: DrogrColors.accent,
                          letterSpacing: 1,
                        ),
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
          const SizedBox(height: 12),
          TextButton(
            onPressed: () {
              _offerSub?.cancel();
              _answerSub?.cancel();
              setState(() {
                _error = null;
                _step = _PairStep.mqttConnecting;
              });
              _connectMqtt();
            },
            child: const Text(
              '← TRY AGAIN',
              style: TextStyle(
                color: DrogrColors.accent,
                letterSpacing: 1,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
