// ─────────────────────────────────────────────────────────────────────────────
// P2PConnector — WebRTC State Machine with Staggered ICE & Seamless Swap
//
// Connection lifecycle:
//   1. Create Connection A with iceTransportPolicy: relay (hides IPs).
//   2. Open a DataChannel and perform the Double Ratchet handshake.
//   3. Once the ratchet is verified, send "UPGRADE_READY" over the channel.
//   4. Dispose Connection A, create Connection B with iceTransportPolicy: all.
//   5. All subsequent traffic flows over Connection B (direct P2P).
//
// mDNS hardening: During the relay phase, any ICE candidate containing
// ".local" is silently discarded.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;
import 'package:flutter/widgets.dart' show AppLifecycleListener;
import 'package:flutter_webrtc/flutter_webrtc.dart';

import '../crypto/double_ratchet.dart';
import '../utils/security_audit.dart';
import 'chat_foreground_service.dart';
import 'chunking_service.dart';
import 'message_sequencer.dart';
import 'mqtt_signaling_service.dart';
import 'signaling_service.dart';
import 'turn_service.dart';

/// Connection phase (drives the UI status indicator).
enum ConnectionPhase {
  idle,
  signalingOffer,
  signalingAnswer,
  relayConnecting,
  relayConnected,
  ratchetHandshake,
  upgrading,
  directConnected,
  failed,
}

/// Callback signatures for the connector.
typedef OnPhaseChange = void Function(ConnectionPhase phase);
typedef OnMessageReceived = void Function(Uint8List plaintext);

class P2PConnector {
  // ── Dependencies ────────────────────────────────────────────────────────
  final SignalingService? _signaling;
  final DoubleRatchet _ratchet;
  final String _roomId;

  // ── TURN credential service (ephemeral, auto-refreshing) ────────────────
  final TurnCredentialService? _turnService;

  // ── MQTT signaling & relay service ──────────────────────────────────────
  final MqttSignalingService? _mqttService;

  // ── Chunking service (file transfer with backpressure) ──────────────────
  late final ChunkingService _chunking;

  // ── Fallback static ICE servers (used if TurnCredentialService is null) ──
  final List<Map<String, dynamic>> _fallbackIceServers;

  // ── Callbacks ───────────────────────────────────────────────────────────
  OnPhaseChange? onPhaseChange;
  OnMessageReceived? onMessageReceived;

  /// When true, skip relay-only phase (use iceTransportPolicy 'all') and
  /// skip the Seamless Swap upgrade. For local testing without TURN servers.
  final bool devMode;

  /// When true, SDP exchange happens via copy-paste (no signaling server).
  /// ICE candidates are gathered into the SDP; the swap is skipped.
  final bool manualMode;

  // ── Internal state ──────────────────────────────────────────────────────
  RTCPeerConnection? _peerConnection;
  RTCDataChannel? _dataChannel;
  ConnectionPhase _phase = ConnectionPhase.idle;
  bool _isInitiator = false;
  bool _disposed = false;
  bool _upgradeInProgress = false;

  /// When true, data flows through the HTTP dev server instead of WebRTC.
  /// Activated automatically when ICE fails in dev mode.
  bool _relayMode = false;

  /// When true, data flows through the MQTT broker instead of WebRTC.
  /// Activated automatically when P2P fails within 10 seconds.
  bool _isMqttRelay = false;

  // ── Perfect Negotiation (glare handling) ────────────────────────────────
  /// True while this peer is in the process of creating an SDP offer.
  /// Used to detect "glare" — both peers sending offers simultaneously.
  bool _makingOffer = false;

  // ── Session Lock ("Occupied" state) ─────────────────────────────────────
  /// Once the DataChannel opens, the session is locked. All further
  /// incoming SDP offers, answers, and ICE candidates from MQTT are
  /// silently ignored. This prevents a 3rd party with the same shared
  /// secret from hijacking or disrupting the active 1-on-1 session.
  bool _isSessionLocked = false;

  /// Subscription for incoming MQTT ICE candidates (Trickle ICE).
  StreamSubscription<String>? _mqttIceCandidateSub;

  /// Subscription for incoming MQTT relay messages.
  /// Created early (in constructor) to avoid missing messages during
  /// the timing gap between initiator and responder relay activation.
  StreamSubscription<Uint8List>? _mqttRelaySub;

  /// Subscription for MQTT connection state changes.
  /// Used to pause/resume the relay watchdog when the broker drops.
  StreamSubscription<bool>? _mqttConnStateSub;

  /// Buffer for relay messages that arrive before relay mode is activated.
  /// Drained in [_activateMqttRelay] to ensure no messages are lost.
  final List<Uint8List> _pendingRelayMessages = [];

  /// Timer for polling relay messages in relay mode.
  Timer? _relayPollTimer;

  /// Periodic heartbeat timer for MQTT relay mode.
  /// Sends 0x01 every 5 seconds so the peer knows we're alive.
  Timer? _relayHeartbeatTimer;

  /// Watchdog timer for MQTT relay mode.
  /// If no message (including heartbeat) is received within 15 seconds,
  /// the peer is declared dead and [_setPhase(failed)] is called.
  Timer? _relayWatchdogTimer;

  /// Guards against concurrent relay poll/decrypt operations.
  bool _relayPollInProgress = false;

  /// Serialization lock for decrypt operations.
  /// Prevents concurrent _ratchet.decrypt() calls that corrupt chain keys.
  Future<void> _decryptLock = Future.value();

  /// Serialization lock for encrypt operations.
  /// Prevents concurrent _ratchet.encrypt() calls that corrupt chain keys.
  /// Without this, two nearly-simultaneous sendMessage() calls (e.g. a
  /// heartbeat timer + a relay-pending flush) can both read the same
  /// sendingChainKey, derive the same message key, and permanently
  /// desynchronize the ratchet — all subsequent decrypts on the peer fail.
  Future<void> _encryptLock = Future.value();

  /// Message sequencer: ensures ordered delivery across P2P + MQTT paths.
  /// Every outgoing message gets a 4-byte seqNum header; incoming messages
  /// are buffered and delivered strictly in order to protect the Double
  /// Ratchet chain key integrity.
  late final MessageSequencer _sequencer;

  /// App lifecycle listener — detects foreground/background transitions.
  AppLifecycleListener? _lifecycleListener;

  /// Whether the connection was ever successfully established.
  bool _wasConnected = false;

  /// ICE candidate log for security audit.
  final List<IceCandidateLogEntry> _candidateLog = [];

  /// Read-only access to the ICE candidate audit log.
  List<IceCandidateLogEntry> get candidateLog =>
      List.unmodifiable(_candidateLog);

  // ── Manual-mode ICE retry state ─────────────────────────────────────────
  // (removed — ICE retry with new PeerConnection changes ufrag, which
  //  the other peer can't recognize. Fix connectivity instead.)

  /// Timer for ICE failure timeout in manual mode.
  /// After ICE fails, we attempt one restart. If still failing, give up.
  Timer? _iceFailureTimer;
  Timer? _iceDisconnectTimer;
  bool _iceRestartAttempted = false;

  /// True while the ICE disconnect grace period is active.
  /// During this window, outgoing messages are buffered instead of thrown.
  bool _iceGracePeriod = false;

  /// Messages queued during the ICE disconnect grace period.
  /// Flushed when ICE recovers; drained to MQTT relay on failure.
  final List<Uint8List> _iceGraceQueue = [];

  /// Messages queued while MQTT relay is active but the ratchet can't
  /// encrypt yet (Bob before Alice's init ping). Flushed after Bob's
  /// first successful decrypt triggers the DH ratchet step.
  final List<Uint8List> _relayPendingSends = [];

  /// Periodic heartbeat timer for P2P DataChannel mode.
  /// Sends a 0x02 ping every 10 seconds to detect silent channel death.
  Timer? _p2pHeartbeatTimer;

  /// DataChannel heartbeat marker byte.
  static const int _heartbeatMarker = 0x02;

  /// 20-second connection timeout. If the DataChannel is not open
  /// within 20 seconds of generating/applying an SDP, declare failure.
  Timer? _connectionTimer;

  /// Control signaling blob for the "Upgrade-Ready" swap.
  static const String _upgradeReadySignal = '__DROGR_UPGRADE_READY__';

  /// System message marker: sent by Alice to trigger Bob's DH ratchet step.
  /// Bob's sendingChainKey is null until he decrypts Alice's first message.
  static const int _systemInitMarker = 0x01;

  P2PConnector({
    SignalingService? signaling,
    required DoubleRatchet ratchet,
    required String roomId,
    required List<Map<String, dynamic>> iceServers,
    TurnCredentialService? turnService,
    MqttSignalingService? mqttService,
    this.onPhaseChange,
    this.onMessageReceived,
    this.devMode = false,
    this.manualMode = false,
  })  : _signaling = signaling,
        _ratchet = ratchet,
        _roomId = roomId,
        _fallbackIceServers = iceServers,
        _turnService = turnService,
        _mqttService = mqttService {
    assert(!manualMode || signaling == null,
        'Manual mode does not require a signaling service');
    _chunking = ChunkingService(
      ratchet: _ratchet,
      onComplete: (data) => onMessageReceived?.call(data),
    );
    _sequencer = MessageSequencer(
      onDeliver: (payload) => _onSequencedMessageDelivered(payload),
    );

    // Subscribe to MQTT relay messages EARLY to avoid losing messages
    // during the timing gap between initiator/responder relay activation.
    // Messages arriving before relay is active are buffered and processed
    // when _activateMqttRelay() fires.
    if (_mqttService != null) {
      _mqttRelaySub = _mqttService.onRelayMessage.listen((data) {
        if (_isMqttRelay) {
          _handleMqttRelayMessage(data);
        } else {
          _pendingRelayMessages.add(Uint8List.fromList(data));
        }
      });

      // Subscribe to MQTT trickled ICE candidates — add them to the
      // PeerConnection as soon as they arrive from the remote peer.
      _mqttIceCandidateSub = _mqttService.onIceCandidate.listen((candidateStr) {
        // Session Lock: ignore late-arriving candidates after session is established.
        if (_isSessionLocked) return;
        if (_peerConnection != null && candidateStr.isNotEmpty) {
          _addRemoteCandidate(candidateStr);
          if (kDebugMode) debugPrint('[P2P] applied trickled ICE candidate from MQTT');
        }
      });

      // Subscribe to MQTT connection state to pause/resume relay watchdog.
      _mqttConnStateSub = _mqttService.onConnectionStateChanged.listen((connected) {
        if (_disposed || !_isMqttRelay) return;
        if (!connected) {
          // MQTT dropped — pause the watchdog so we don't false-positive.
          _relayWatchdogTimer?.cancel();
          _relayWatchdogTimer = null;
          if (kDebugMode) debugPrint('[P2P] MQTT dropped — pausing relay watchdog');
        } else {
          // MQTT reconnected — resume watchdog from now.
          if (kDebugMode) debugPrint('[P2P] MQTT reconnected — resuming relay watchdog');
          _resetRelayWatchdog();
        }
      });
    }
  }

  ConnectionPhase get phase => _phase;

  /// True when using HTTP relay fallback instead of WebRTC.
  /// The UI should show "Relay" (yellow) instead of "Direct P2P" (green).
  bool get isRelayFallback => _relayMode || _isMqttRelay;

  /// True when using the MQTT broker as a data relay.
  bool get isMqttRelay => _isMqttRelay;

  /// Whether the session is locked (1-on-1 established, ignoring new offers).
  bool get isSessionLocked => _isSessionLocked;

  /// Perfect Negotiation: "polite" role based on sender ID comparison.
  ///
  /// The peer with the **lexicographically lower** sender ID is "polite"
  /// and will roll back its own offer when a signaling glare occurs.
  /// The "impolite" peer ignores the colliding offer.
  ///
  /// Since sender IDs are random 8-byte tags generated independently,
  /// there's no coordination needed — both peers deterministically agree
  /// on who is polite without any extra signaling round trip.
  bool get _isPolite {
    if (_mqttService == null) return _isInitiator; // fallback for dev mode
    return _mqttService.senderIdHex.compareTo(_remoteSenderIdHex) < 0;
  }

  /// Hex-encoded sender ID of the remote peer, captured on first SDP receive.
  String get _remoteSenderIdHex =>
      _mqttService?.lastRemoteSenderIdHex ?? '';

  /// Whether the WebRTC data channel is currently open and usable.
  bool get isChannelAlive =>
      _dataChannel != null &&
      _dataChannel!.state == RTCDataChannelState.RTCDataChannelOpen;

  /// Best-effort nuke signal: send a single encrypted 0xFF byte over the
  /// DataChannel (or MQTT relay) so the peer can self-destruct too.
  /// Fails silently if the channel is already dead.
  Future<void> sendNukeSignal() async {
    try {
      await sendMessage(Uint8List.fromList([0xFF]));
    } catch (_) {
      // Channel already closed — nothing we can do.
    }
  }

  /// Register lifecycle listener. Call once after construction.
  void registerLifecycleObserver() {
    _lifecycleListener = AppLifecycleListener(
      onResume: _onAppResumed,
    );
  }

  /// Called when the app returns to the foreground.
  void _onAppResumed() {
    if (_disposed) return;
    if (!_wasConnected) return; // Never connected, nothing to check.

    // Give the ICE agent a moment to recover (TURN keepalive may still work).
    Future.delayed(const Duration(seconds: 2), () {
      if (_disposed) return;
      final iceState = _peerConnection?.iceConnectionState;
      final dcOpen = isChannelAlive;

      if (kDebugMode) {
        debugPrint('[P2P] resume health check: ICE=$iceState, DC open=$dcOpen');
      }

      if (!dcOpen ||
          iceState == RTCIceConnectionState.RTCIceConnectionStateFailed ||
          iceState == RTCIceConnectionState.RTCIceConnectionStateClosed) {
        if (kDebugMode) {
          debugPrint('[P2P] connection dead after resume — marking failed');
        }
        _setPhase(ConnectionPhase.failed);
      }
    });
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // PUBLIC API
  // ═══════════════════════════════════════════════════════════════════════════

  /// Start a new session as the **initiator** (creates the offer).
  Future<void> startAsInitiator() async {
    _isInitiator = true;
    await _createRelayConnection();
    await _createOffer();
  }

  /// Start a new session as the **responder** (waits for an offer).
  Future<void> startAsResponder() async {
    _isInitiator = false;
    await _createRelayConnection();
    _startListeningForOffer();
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // MANUAL PAIRING — SDP exchange via copy-paste (no signaling server)
  // ═══════════════════════════════════════════════════════════════════════════

  /// [Manual Mode] Create an SDP offer and wait for ICE gathering to complete.
  ///
  /// Returns the complete SDP (all ICE candidates embedded) for the user
  /// to share via any channel. Call [applyManualAnswer] when the peer's
  /// response arrives.
  Future<String> generateManualOffer() async {
    _isInitiator = true;
    _setPhase(ConnectionPhase.signalingOffer);

    await _createRelayConnection();

    _dataChannel = await _peerConnection!.createDataChannel(
      'drogr',
      RTCDataChannelInit()..ordered = true,
    );
    _setupDataChannelListeners(_dataChannel!);

    _makingOffer = true;
    final offer = await _peerConnection!.createOffer();
    await _peerConnection!.setLocalDescription(offer);
    _makingOffer = false;

    // With MQTT trickle ICE, candidates are published individually as
    // they arrive — no need to wait for gathering to complete.
    // Only wait for ICE gathering when no MQTT service is available
    // (candidates must be embedded in the SDP).
    if (_mqttService == null) {
      await _waitForIceGathering();
    }

    final desc = await _peerConnection!.getLocalDescription();
    if (kDebugMode) debugPrint('[P2P] manual offer generated (${desc!.sdp!.length} bytes)');

    // Post-process SDP: reorder candidates IPv6-first.
    final reorderedSdp = TurnCredentialService.reorderSdpIpv6First(desc!.sdp!);

    // If MQTT is available, also publish the offer via MQTT for the peer.
    if (_mqttService != null) {
      await _mqttService.publishOffer(reorderedSdp);
    }

    // Start the 10-second connection timeout.
    _startConnectionTimer();

    return reorderedSdp;
  }

  /// [Manual Mode] Process a remote offer and generate an SDP answer.
  ///
  /// Returns the complete answer SDP for the user to share back.
  /// The connection establishes automatically when the initiator applies
  /// the answer — ICE checks will succeed via TURN relay.
  Future<String> handleManualOffer(String offerSdp) async {
    // ── Perfect Negotiation: glare detection ──────────────────────────
    // If we're also in the middle of creating our own offer (both peers
    // pressed CREATE at the same time), one side must back down.
    final offerCollision = _makingOffer ||
        _peerConnection?.signalingState ==
            RTCSignalingState.RTCSignalingStateHaveLocalOffer;

    if (offerCollision) {
      if (!_isPolite) {
        // Impolite peer (higher senderIdHex): ignore the incoming offer.
        if (kDebugMode) {
          debugPrint('[P2P] glare — impolite peer ignoring incoming offer');
        }
        return ''; // caller should treat empty string as "no answer"
      }
      // Polite peer (lower senderIdHex): rollback our own offer.
      if (kDebugMode) {
        debugPrint('[P2P] glare — polite peer rolling back own offer');
      }
      await _peerConnection!.setLocalDescription(
        RTCSessionDescription(null, 'rollback'),
      );
    }

    _isInitiator = false;
    _setPhase(ConnectionPhase.signalingAnswer);

    // After a polite rollback the peer connection already exists (it was
    // created when we generated our own offer). Skip re-creation so we
    // don't discard the rolled-back connection.
    if (!offerCollision) {
      await _createRelayConnection();
    }

    await _peerConnection!.setRemoteDescription(
      RTCSessionDescription(offerSdp, 'offer'),
    );

    final answer = await _peerConnection!.createAnswer();
    await _peerConnection!.setLocalDescription(answer);

    // With MQTT trickle ICE, skip waiting for ICE gathering.
    if (_mqttService == null) {
      await _waitForIceGathering();
    }

    final desc = await _peerConnection!.getLocalDescription();
    final answerSdp = desc!.sdp!;
    if (kDebugMode) debugPrint('[P2P] manual answer generated (${answerSdp.length} bytes)');

    // Post-process SDP: reorder candidates IPv6-first.
    final reorderedSdp = TurnCredentialService.reorderSdpIpv6First(answerSdp);

    // If MQTT is available, also publish the answer via MQTT.
    if (_mqttService != null) {
      await _mqttService.publishAnswer(reorderedSdp);
    }

    // Transition to relayConnecting so _onIceConnectionState will
    // recognise ICE connected and advance to relayConnected.
    _setPhase(ConnectionPhase.relayConnecting);

    // Start the 10-second connection timeout for the responder too.
    _startConnectionTimer();

    return reorderedSdp;
  }

  /// [Manual Mode] Apply the peer's answer SDP to complete the connection.
  Future<void> applyManualAnswer(String answerSdp) async {
    _setPhase(ConnectionPhase.relayConnecting);

    await _peerConnection!.setRemoteDescription(
      RTCSessionDescription(answerSdp, 'answer'),
    );

    // Start the 10-second connection timeout.
    _startConnectionTimer();

    if (kDebugMode) debugPrint('[P2P] manual answer applied — waiting for ICE connection');
  }

  /// Wait for ICE gathering to complete (all candidates collected into SDP).
  Future<void> _waitForIceGathering() async {
    if (_peerConnection == null) return;

    final pc = _peerConnection!;

    // Already done?
    if (pc.iceGatheringState ==
        RTCIceGatheringState.RTCIceGatheringStateComplete) {
      return;
    }

    final completer = Completer<void>();

    final originalCallback = pc.onIceGatheringState;
    pc.onIceGatheringState = (RTCIceGatheringState state) {
      originalCallback?.call(state);
      if (state == RTCIceGatheringState.RTCIceGatheringStateComplete) {
        if (!completer.isCompleted) completer.complete();
      }
    };

    // Timeout after 30 seconds — use partial candidates if available.
    await completer.future.timeout(
      const Duration(seconds: 30),
      onTimeout: () {
        if (kDebugMode) {
          debugPrint('[P2P] ICE gathering timeout — using partial candidates');
        }
      },
    );
  }

  /// Send a plaintext message through the Double Ratchet → DataChannel.
  ///
  /// Every message is wrapped with a 4-byte sequence number by the
  /// [MessageSequencer] before encryption. The peer's sequencer will
  /// buffer and reorder if messages arrive out of order across the
  /// P2P and MQTT relay paths.
  ///
  /// Small messages (< 16 KB) are sent directly. Large payloads are
  /// automatically chunked with backpressure via [ChunkingService].
  Future<void> sendMessage(Uint8List plaintext) async {
    // ── MQTT relay mode: double-encrypt and send via MQTT broker ────────
    if (_isMqttRelay && _mqttService != null) {
      // Bob (responder) can't encrypt until Alice's init ping triggers
      // his DH ratchet step. Buffer the message; it will be flushed
      // in _handleMqttRelayMessage once the ratchet becomes ready.
      if (!_ratchet.canEncrypt) {
        _relayPendingSends.add(plaintext);
        if (kDebugMode) {
          debugPrint('[P2P] ratchet not ready — buffered relay message (${_relayPendingSends.length} queued)');
        }
        return;
      }
      // Serialize encrypt to prevent concurrent ratchet corruption.
      final completer = Completer<void>();
      _encryptLock = _encryptLock.then((_) async {
        try {
          final sequenced = _sequencer.wrap(plaintext);
          final ratchetMsg = await _ratchet.encrypt(sequenced);
          await _mqttService.publishRelayMessage(ratchetMsg.encode());
          completer.complete();
        } catch (e) {
          // Resolve the _encryptLock chain normally so subsequent sends
          // aren't deadlocked, but propagate the error to the caller
          // so the UI can show "message not sent".
          if (kDebugMode) debugPrint('[P2P] relay encrypt/publish error: $e');
          completer.completeError(e);
        }
      });
      await completer.future;
      return;
    }

    // ── HTTP relay mode: encrypt and send via HTTP relay ────────────────
    if (_relayMode) {
      final sequenced = _sequencer.wrap(plaintext);
      final ratchetMsg = await _ratchet.encrypt(sequenced);
      await _signaling?.relaySend(roomId: _roomId, data: ratchetMsg.encode());
      return;
    }

    // ── WebRTC data channel mode ────────────────────────────────────────
    if (_dataChannel == null || _dataChannel!.state != RTCDataChannelState.RTCDataChannelOpen) {
      // During ICE grace period, buffer instead of throwing.
      if (_iceGracePeriod) {
        _iceGraceQueue.add(plaintext);
        if (kDebugMode) {
          debugPrint('[P2P] ICE grace period — buffered message (${_iceGraceQueue.length} queued)');
        }
        return;
      }
      throw StateError('P2PConnector: data channel not open');
    }

    final sequenced = _sequencer.wrap(plaintext);
    if (sequenced.length > defaultMaxChunkSize - 64) {
      // Large payload → chunk it.
      await _chunking.sendChunked(channel: _dataChannel!, data: sequenced);
    } else {
      // Small message → serialize encrypt to prevent concurrent ratchet
      // corruption (e.g. heartbeat timer + user message firing together).
      final completer = Completer<void>();
      _encryptLock = _encryptLock.then((_) async {
        try {
          final ratchetMsg = await _ratchet.encrypt(sequenced);
          _dataChannel!.send(RTCDataChannelMessage.fromBinary(ratchetMsg.encode()));
          completer.complete();
        } catch (e) {
          if (kDebugMode) debugPrint('[P2P] DC encrypt/send error: $e');
          completer.completeError(e);
        }
      });
      await completer.future;
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // PHASE 1: RELAY-ONLY CONNECTION
  // ═══════════════════════════════════════════════════════════════════════════

  /// Resolve ICE servers: use TurnCredentialService if available, else fallback.
  Future<List<Map<String, dynamic>>> _resolveIceServers() async {
    if (_turnService != null) {
      return await _turnService.getIceServers();
    }
    return _fallbackIceServers;
  }

  /// Create a peer connection optimized for IPv6-first direct P2P.
  ///
  /// Strategy:
  ///   - `iceTransportPolicy: 'all'` — allow both relay and direct candidates
  ///   - `iceCandidatePoolSize: 10` — pre-gather local candidates so they
  ///     are ready the instant the room is created (sub-second handshake)
  ///   - STUN servers only (Google dual-stack, Cloudflare)
  ///   - IPv6 candidates are prioritized in the SDP via post-processing
  Future<void> _createRelayConnection() async {
    _setPhase(ConnectionPhase.relayConnecting);

    final iceServers = await _resolveIceServers();

    final config = <String, dynamic>{
      'iceServers': iceServers,
      // Use 'all' to allow both relay and direct candidates — Aggressive
      // Nomination picks the first working path (typically IPv6) without
      // exhaustively searching all candidate pairs.
      'iceTransportPolicy': 'all',
      'sdpSemantics': 'unified-plan',
      'bundlePolicy': 'max-bundle',
      'iceCandidatePoolSize': 10, // Pre-gather candidates for instant trickle
      'optional': [
        {'googIPv6': true},              // Prefer IPv6 on 5G/dual-stack
        {'googDscp': true},              // Enable DSCP QoS marking
        {'googImprovedWifiBwe': true},   // Better bandwidth estimation
      ],
    };

    _peerConnection = await createPeerConnection(config);
    _setupPeerConnectionListeners(_peerConnection!);
  }

  /// Wire up all PeerConnection event handlers.
  void _setupPeerConnectionListeners(RTCPeerConnection pc) {
    pc.onIceCandidate = _onIceCandidate;
    pc.onIceConnectionState = _onIceConnectionState;
    pc.onDataChannel = _onDataChannel;
    pc.onConnectionState = (RTCPeerConnectionState state) {
      if (kDebugMode) debugPrint('[P2P] PeerConnection state: $state');
    };
  }

  // ── ICE Candidate Handling (mDNS filter) ──────────────────────────────

  void _onIceCandidate(RTCIceCandidate candidate) {
    final candidateStr = candidate.candidate ?? '';
    if (kDebugMode) debugPrint('[P2P] ICE candidate: $candidateStr');

    // Once MQTT relay is active, ICE candidates are useless and each
    // publication pushes the MQTT message counter toward topic rotation.
    if (_isMqttRelay) return;

    // ── mDNS Hardening ──────────────────────────────────────────────────
    // Suppress .local candidates (mDNS leak) and link-local IPv6 (fe80::).
    // In dev mode, allow all candidates (localhost needs them).
    if (!devMode) {
      if (_phase != ConnectionPhase.directConnected &&
          candidateStr.contains('.local')) {
        return; // Silently discard.
      }

      // Filter link-local IPv6 (fe80::) — not routable, useless cross-network.
      if (TurnCredentialService.isLinkLocalIpv6(candidateStr)) {
        if (kDebugMode) debugPrint('[P2P] filtered link-local IPv6 candidate');
        return;
      }

      // Also filter RFC 1918 private IPs during relay phase.
      if (_phase != ConnectionPhase.directConnected &&
          _containsPrivateIp(candidateStr)) {
        return; // Silently discard.
      }
    }

    // Log IPv6 vs IPv4 for diagnostics.
    if (kDebugMode) {
      final kind = TurnCredentialService.isIpv6Candidate(candidateStr)
          ? 'IPv6' : 'IPv4';
      debugPrint('[P2P] ICE candidate ($kind): $candidateStr');
    }

    // Log the candidate for security audit.
    _candidateLog.add(IceCandidateLogEntry(
      candidate: candidateStr,
      phase: _phase,
    ));

    // In manual mode, candidates are gathered into the SDP — don't post.
    if (manualMode && _mqttService == null) return;

    // ── Trickle ICE via MQTT: publish candidates immediately ────────────
    // Do NOT wait for gathering to complete. Each candidate is encrypted
    // and sent to the MQTT topic as soon as it's generated.
    if (_mqttService != null) {
      _mqttService.publishIceCandidate(candidateStr).catchError((e) {
        if (kDebugMode) debugPrint('[P2P] MQTT trickle publish error: $e');
      });
      return;
    }

    // Send the candidate to the peer via signaling.
    _signaling?.post(
      roomId: _roomId,
      type: SignalType.iceCandidate,
      payload: Uint8List.fromList(utf8.encode(candidateStr)),
    );
  }

  /// Check if a candidate string contains an RFC 1918 private IP.
  bool _containsPrivateIp(String candidate) {
    final patterns = [
      RegExp(r'10\.\d{1,3}\.\d{1,3}\.\d{1,3}'),
      RegExp(r'172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}'),
      RegExp(r'192\.168\.\d{1,3}\.\d{1,3}'),
    ];
    return patterns.any((p) => p.hasMatch(candidate));
  }

  void _onIceConnectionState(RTCIceConnectionState state) {
    switch (state) {
      case RTCIceConnectionState.RTCIceConnectionStateConnected:
        _wasConnected = true;
        _iceFailureTimer?.cancel();
        _iceFailureTimer = null;
        _iceDisconnectTimer?.cancel();
        _iceDisconnectTimer = null;
        _iceRestartAttempted = false;

        // ── ICE recovered during grace period — flush queued messages ──
        if (_iceGracePeriod) {
          _iceGracePeriod = false;
          if (_iceGraceQueue.isNotEmpty && isChannelAlive) {
            if (kDebugMode) {
              debugPrint('[P2P] ICE recovered — flushing ${_iceGraceQueue.length} grace-queued msgs');
            }
            for (final msg in _iceGraceQueue) {
              sendMessage(msg).catchError((_) {});
            }
          }
          _iceGraceQueue.clear();
        }

        // In production, only transition from relayConnecting.
        // In dev mode, accept connected from any signaling phase.
        if (_phase == ConnectionPhase.relayConnecting ||
            (devMode && _phase != ConnectionPhase.directConnected)) {
          _setPhase(ConnectionPhase.relayConnected);
        }
      case RTCIceConnectionState.RTCIceConnectionStateFailed:
        _iceDisconnectTimer?.cancel();
        _iceDisconnectTimer = null;
        // MQTT relay is the live transport — ICE state is irrelevant.
        if (_isMqttRelay) break;
        if (manualMode) {
          if (_wasConnected) {
            // Was connected before — connection lost, fail immediately.
            if (kDebugMode) {
              debugPrint('[P2P] ICE failed after prior connection — disconnected');
            }
            _setPhase(ConnectionPhase.failed);
          } else {
            // Never connected — let the 15s connection timer handle it.
            // Attempting an ICE restart as a last-ditch effort.
            if (!_iceRestartAttempted) {
              _iceRestartAttempted = true;
              if (kDebugMode) {
                debugPrint('[P2P] ICE failed (manual mode) — attempting restart');
              }
              () async {
                try {
                  final offer = await _peerConnection?.createOffer({
                    'iceRestart': true,
                  });
                  if (offer != null) {
                    await _peerConnection?.setLocalDescription(offer);
                  }
                } catch (e) {
                  if (kDebugMode) debugPrint('[P2P] ICE restart failed: $e');
                }
              }();
            }
            // Don't set failed here — the 15s connection timer will.
          }
        } else if (devMode && !_relayMode) {
          _startRelayFallback();
        } else {
          _setPhase(ConnectionPhase.failed);
        }
      case RTCIceConnectionState.RTCIceConnectionStateDisconnected:
        // MQTT relay is the live transport — ICE state is irrelevant.
        if (_isMqttRelay) break;
        // ICE disconnected is often transient on mobile networks (cell
        // tower handoff, brief Wi-Fi drop). Give ICE 6 seconds to recover
        // before declaring failure.
        if (_iceDisconnectTimer != null) break; // Already waiting.
        _iceGracePeriod = true;
        if (kDebugMode) {
          debugPrint('[P2P] ICE disconnected — starting 6s grace period');
        }
        _iceDisconnectTimer?.cancel();
        _iceDisconnectTimer = Timer(const Duration(seconds: 6), () {
          _iceDisconnectTimer = null;
          if (_disposed) return;

          // ── Auto ICE restart before giving up ─────────────────────
          // Attempt one ICE restart during the grace period.
          // If it recovers, _onIceStateChange(connected) clears the flag.
          if (!_iceRestartAttempted && _peerConnection != null && !_isMqttRelay) {
            _iceRestartAttempted = true;
            if (kDebugMode) {
              debugPrint('[P2P] grace period expired — attempting ICE restart');
            }
            _peerConnection!.createOffer({'iceRestart': true}).then((offer) async {
              await _peerConnection!.setLocalDescription(offer);
              _mqttService?.publishOffer(offer.sdp ?? '');
            }).catchError((_) {
              if (kDebugMode) debugPrint('[P2P] ICE restart during grace failed');
            });
            // Give the restart 8 more seconds to succeed.
            _iceDisconnectTimer = Timer(const Duration(seconds: 8), () {
              _iceDisconnectTimer = null;
              if (_disposed) return;
              _failAfterGracePeriod();
            });
            return;
          }

          _failAfterGracePeriod();
        });
      default:
        break;
    }
  }

  /// Handle failure after the ICE disconnect grace period expires.
  void _failAfterGracePeriod() {
    _iceGracePeriod = false;
    // MQTT relay is the live transport — ICE failure is harmless.
    if (_isMqttRelay) {
      _iceGraceQueue.clear();
      if (kDebugMode) debugPrint('[P2P] ICE grace expired but relay active — ignoring');
      return;
    }
    if (kDebugMode) {
      debugPrint('[P2P] ICE disconnect grace period expired — failing');
    }

    // Drain buffered messages to MQTT relay if available.
    if (_iceGraceQueue.isNotEmpty &&
        _mqttService != null &&
        _mqttService.isConnected) {
      if (kDebugMode) {
        debugPrint('[P2P] draining ${_iceGraceQueue.length} grace-queued msgs to MQTT relay');
      }
      _activateMqttRelay();
      for (final msg in _iceGraceQueue) {
        sendMessage(msg).catchError((_) {});
      }
      _iceGraceQueue.clear();
      return;
    }
    _iceGraceQueue.clear();

    if (manualMode) {
      if (_wasConnected) {
        _setPhase(ConnectionPhase.failed);
      }
    } else if (!_upgradeInProgress && !_relayMode) {
      if (devMode) {
        _startRelayFallback();
      } else {
        _setPhase(ConnectionPhase.failed);
      }
    }
  }

  // ── Offer / Answer ────────────────────────────────────────────────────

  Future<void> _createOffer() async {
    _setPhase(ConnectionPhase.signalingOffer);

    // Create a data channel on the initiator side.
    _dataChannel = await _peerConnection!.createDataChannel(
      'drogr',
      RTCDataChannelInit()..ordered = true,
    );
    _setupDataChannelListeners(_dataChannel!);

    _makingOffer = true;
    final offer = await _peerConnection!.createOffer();
    await _peerConnection!.setLocalDescription(offer);
    _makingOffer = false;

    // Post the offer to the signaling dead-drop.
    await _signaling?.post(
      roomId: _roomId,
      type: SignalType.offer,
      payload: Uint8List.fromList(utf8.encode(offer.sdp ?? '')),
    );

    // Poll for the answer.
    _startListeningForAnswer();
  }

  void _startListeningForOffer() {
    _setPhase(ConnectionPhase.signalingOffer);

    _signaling?.startPolling(
      roomId: _roomId,
      onReceive: (type, payload) async {
        switch (type) {
          case SignalType.offer:
            _signaling.stopPolling();
            await _handleOffer(utf8.decode(payload));
          case SignalType.iceCandidate:
            await _addRemoteCandidate(utf8.decode(payload));
          case SignalType.answer:
            break; // Unexpected as responder.
          case SignalType.decoy:
            break; // Ignore decoy traffic.
        }
      },
    );
  }

  Future<void> _handleOffer(String sdp) async {
    // ── Perfect Negotiation: glare detection ──────────────────────────
    final offerCollision = _makingOffer ||
        _peerConnection?.signalingState ==
            RTCSignalingState.RTCSignalingStateHaveLocalOffer;

    if (offerCollision) {
      if (!_isPolite) {
        if (kDebugMode) {
          debugPrint('[P2P] glare — impolite peer ignoring incoming offer');
        }
        return;
      }
      if (kDebugMode) {
        debugPrint('[P2P] glare — polite peer rolling back own offer');
      }
      await _peerConnection!.setLocalDescription(
        RTCSessionDescription(null, 'rollback'),
      );
    }

    await _peerConnection!.setRemoteDescription(
      RTCSessionDescription(sdp, 'offer'),
    );

    final answer = await _peerConnection!.createAnswer();
    await _peerConnection!.setLocalDescription(answer);

    _setPhase(ConnectionPhase.signalingAnswer);

    await _signaling?.post(
      roomId: _roomId,
      type: SignalType.answer,
      payload: Uint8List.fromList(utf8.encode(answer.sdp ?? '')),
    );

    // Continue polling for ICE candidates.
    _signaling?.startPolling(
      roomId: _roomId,
      onReceive: (type, payload) async {
        if (type == SignalType.iceCandidate) {
          await _addRemoteCandidate(utf8.decode(payload));
        }
      },
    );
  }

  void _startListeningForAnswer() {
    _signaling?.startPolling(
      roomId: _roomId,
      onReceive: (type, payload) async {
        switch (type) {
          case SignalType.answer:
            _signaling.stopPolling();
            await _handleAnswer(utf8.decode(payload));
          case SignalType.iceCandidate:
            await _addRemoteCandidate(utf8.decode(payload));
          case SignalType.offer:
            break; // Unexpected as initiator.
          case SignalType.decoy:
            break; // Ignore decoy traffic.
        }
      },
    );
  }

  Future<void> _handleAnswer(String sdp) async {
    await _peerConnection!.setRemoteDescription(
      RTCSessionDescription(sdp, 'answer'),
    );

    // Continue polling for ICE candidates.
    _signaling?.startPolling(
      roomId: _roomId,
      onReceive: (type, payload) async {
        if (type == SignalType.iceCandidate) {
          await _addRemoteCandidate(utf8.decode(payload));
        }
      },
    );
  }

  Future<void> _addRemoteCandidate(String candidateStr) async {
    if (candidateStr.isEmpty) return;
    final candidate = RTCIceCandidate(candidateStr, '', 0);
    await _peerConnection!.addCandidate(candidate);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // DEV-MODE RELAY FALLBACK (HTTP data relay when WebRTC can't connect)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Timer for polling signaling while in relay mode (detects peer reconnection).
  Timer? _reconnectPollTimer;

  /// Activate HTTP relay mode when ICE fails in dev mode.
  /// Messages are encrypted through the Double Ratchet and relayed through
  /// the dev signaling server instead of a WebRTC data channel.
  void _startRelayFallback() {
    if (_relayMode) return;
    _relayMode = true;

    // Stop signaling polling (no longer need ICE candidates).
    _signaling?.stopPolling();

    // Close the failed WebRTC connection.
    _dataChannel?.close();
    _peerConnection?.close();
    _dataChannel = null;
    _peerConnection = null;

    // Start polling for relay messages.
    _relayPollTimer = Timer.periodic(
      const Duration(milliseconds: 300),
      (_) => _pollRelayMessages(),
    );

    // Also poll signaling for new offers — if the peer reconnects,
    // they will post a fresh offer that we need to pick up.
    _startReconnectSignalingPoll();

    // Mark as connected — the UI will show "Connected" status.
    _setPhase(ConnectionPhase.directConnected);

    // Initiator (Alice) sends a ratchet init ping so Bob can derive
    // his sending chain key and start sending immediately.
    if (_isInitiator) {
      _sendRatchetInitPing();
    }
  }

  /// Poll signaling in the background while in relay mode.
  /// If a new offer arrives, it means the peer reconnected — handle it.
  void _startReconnectSignalingPoll() {
    _reconnectPollTimer?.cancel();
    _reconnectPollTimer = Timer.periodic(
      const Duration(seconds: 2),
      (_) async {
        if (_disposed || !_relayMode) return;
        try {
          final result = await _signaling?.poll(roomId: _roomId);
          if (result != null && result.type == SignalType.offer) {
            if (kDebugMode) debugPrint('[P2P] peer reconnected — new offer detected in relay mode');
            await _handleReconnectionOffer(utf8.decode(result.payload));
          }
        } catch (_) {
          // Best-effort poll — ignore errors.
        }
      },
    );
  }

  /// Handle a new SDP offer received while in relay mode.
  /// The peer force-closed and reconnected — establish a fresh connection.
  Future<void> _handleReconnectionOffer(String sdp) async {
    if (kDebugMode) debugPrint('[P2P] handling reconnection offer');

    // Stop relay mode.
    _relayPollTimer?.cancel();
    _relayPollTimer = null;
    _reconnectPollTimer?.cancel();
    _reconnectPollTimer = null;
    _relayMode = false;

    // Clean up any leftover WebRTC resources.
    _dataChannel?.close();
    await _peerConnection?.close();
    _dataChannel = null;
    _peerConnection = null;

    // Create a fresh peer connection (we are the responder now).
    _isInitiator = false;
    await _createRelayConnection();

    // Handle the offer — creates answer, sends it, polls for ICE.
    await _handleOffer(sdp);

    if (kDebugMode) debugPrint('[P2P] reconnection answer sent');
  }

  /// Start the 10-second connection timeout.
  /// If the DataChannel doesn't open in time, pivot to MQTT relay.
  void _startConnectionTimer() {
    _connectionTimer?.cancel();
    _connectionTimer = Timer(const Duration(seconds: 10), () {
      if (_disposed) return;
      // Only act if we haven't connected yet.
      if (_phase != ConnectionPhase.directConnected &&
          _phase != ConnectionPhase.relayConnected) {

        // ── Guard: only pivot to relay if signaling completed ──────────
        // If the phase is still signalingOffer, it means no peer answered
        // our SDP offer — there's nobody on the other end. Pivoting to
        // MQTT relay would create a ghost room where messages go nowhere.
        if (_phase == ConnectionPhase.signalingOffer) {
          if (kDebugMode) {
            debugPrint('[P2P] 10s timeout — no answer received, failing');
          }
          _setPhase(ConnectionPhase.failed);
          return;
        }

        if (_mqttService != null && _mqttService.isConnected) {
          // ── Silent MQTT relay pivot ─────────────────────────────────
          if (kDebugMode) {
            debugPrint('[P2P] 10s timeout — pivoting to MQTT relay mode');
          }
          _activateMqttRelay();
        } else {
          // No MQTT available — hard failure.
          if (kDebugMode) {
            debugPrint('[P2P] 10s timeout — no MQTT fallback, failing');
          }
          _setPhase(ConnectionPhase.failed);
        }
      }
    });
  }

  /// Activate MQTT relay mode: all messages flow through the MQTT broker.
  void _activateMqttRelay() {
    _isMqttRelay = true;

    // ── Freeze topic rotation: peers must stay on the same topic ─────────
    _mqttService?.isRelayActive = true;

    // ── Session Lock: also lock in relay mode ────────────────────────────
    _isSessionLocked = true;
    _mqttService?.isSessionLocked = true;
    if (kDebugMode) debugPrint('[P2P] session locked (relay mode) — ignoring further signaling');

    // Process any relay messages that arrived before relay activation.
    // These were buffered by the early subscription in the constructor.
    if (_pendingRelayMessages.isNotEmpty) {
      if (kDebugMode) {
        debugPrint('[P2P] processing ${_pendingRelayMessages.length} buffered relay messages');
      }
      for (final msg in _pendingRelayMessages) {
        _handleMqttRelayMessage(msg);
      }
      _pendingRelayMessages.clear();
    }

    // The subscription was already set up in the constructor.
    // No need to re-subscribe — the listener now routes directly
    // to _handleMqttRelayMessage since _isMqttRelay is true.

    // Mark as relay-connected so the UI transitions to the chat screen.
    _setPhase(ConnectionPhase.relayConnected);

    // ── Relay heartbeat: send 0x01 every 5s so the peer knows we're alive
    _relayHeartbeatTimer?.cancel();
    _relayHeartbeatTimer = Timer.periodic(const Duration(seconds: 5), (_) {
      if (_disposed || !_isMqttRelay) {
        _relayHeartbeatTimer?.cancel();
        return;
      }
      sendMessage(Uint8List.fromList([_systemInitMarker])).catchError((_) {});
    });

    // ── Relay watchdog: if nothing received in 15s, peer is dead
    _resetRelayWatchdog();

    // Send ratchet init ping so the peer can derive their sending chain.
    // Delay slightly to give the responder time to activate relay on
    // their end, in case both timers fire near-simultaneously.
    if (_isInitiator) {
      Future.delayed(const Duration(seconds: 1), () {
        if (!_disposed) _sendRatchetInitPing();
      });
    }
  }

  /// Handle an incoming relay message from the MQTT broker.
  ///
  /// Decrypts the ratchet ciphertext, then feeds the sequenced plaintext
  /// into the [MessageSequencer] for ordered delivery.
  Future<void> _handleMqttRelayMessage(Uint8List ratchetCiphertext) async {
    if (_disposed) return;
    // Reset the watchdog — peer is still alive.
    if (_isMqttRelay) _resetRelayWatchdog();

    // Serialize decryption to prevent concurrent ratchet state corruption.
    _decryptLock = _decryptLock.then((_) async {
      if (_disposed) return;
      try {
        final ratchetMsg = RatchetMessage.decode(ratchetCiphertext);
        final sequencedPlaintext = await _ratchet.decrypt(ratchetMsg);
        // Feed into sequencer — it will call _onSequencedMessageDelivered
        // in order, buffering any out-of-sequence messages.
        _sequencer.receive(sequencedPlaintext);

        // After a successful decrypt, the DH ratchet step may have just
        // derived Bob's sendingChainKey. Flush any messages that were
        // buffered while the ratchet wasn't ready.
        if (_ratchet.canEncrypt && _relayPendingSends.isNotEmpty) {
          if (kDebugMode) {
            debugPrint('[P2P] ratchet ready — flushing ${_relayPendingSends.length} buffered relay messages');
          }
          final pending = List<Uint8List>.from(_relayPendingSends);
          _relayPendingSends.clear();
          for (final msg in pending) {
            await sendMessage(msg);
          }
        }
      } catch (e) {
        if (kDebugMode) debugPrint('[P2P] MQTT relay decrypt error: $e');
      }
    });
    await _decryptLock;
  }

  /// Reset (or start) the relay watchdog timer.
  /// If no relay message arrives within 60 seconds, declare the peer dead.
  void _resetRelayWatchdog() {
    _relayWatchdogTimer?.cancel();
    _relayWatchdogTimer = Timer(const Duration(seconds: 60), () {
      if (_disposed || !_isMqttRelay) return;
      if (kDebugMode) debugPrint('[P2P] relay watchdog fired — peer dead');
      _setPhase(ConnectionPhase.failed);
    });
  }

  /// Start a periodic heartbeat on the P2P DataChannel.
  /// Sends a 0x02 marker every 10 seconds so the remote peer can detect
  /// silent channel death. Also lets the local peer discover a dead channel
  /// early (sendMessage throws on closed DC).
  void _startP2pHeartbeat() {
    _p2pHeartbeatTimer?.cancel();
    _p2pHeartbeatTimer = Timer.periodic(const Duration(seconds: 10), (_) {
      if (_disposed || _isMqttRelay || _relayMode) {
        _p2pHeartbeatTimer?.cancel();
        return;
      }
      sendMessage(Uint8List.fromList([_heartbeatMarker])).catchError((_) {});
    });
  }

  /// Send a system init ping (0x01) so the peer can perform the DH ratchet
  /// step and derive their sending chain key.
  Future<void> _sendRatchetInitPing() async {
    try {
      final initMsg = Uint8List.fromList([_systemInitMarker]);
      await sendMessage(initMsg);
    } catch (_) {
      // Best-effort — peer will still work, just can't send first.
    }
  }

  /// Poll the dev server for relay messages, decrypt, and deliver via sequencer.
  Future<void> _pollRelayMessages() async {
    if (_disposed || _relayPollInProgress) return;
    _relayPollInProgress = true;
    try {
      final data = await _signaling?.relayPoll(roomId: _roomId);
      if (data != null) {
        final ratchetMsg = RatchetMessage.decode(data);
        final sequencedPlaintext = await _ratchet.decrypt(ratchetMsg);
        _sequencer.receive(sequencedPlaintext);
      }
    } catch (e) {
      if (kDebugMode) debugPrint('[P2P] relay poll error: $e');
    } finally {
      _relayPollInProgress = false;
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // DATA CHANNEL & DOUBLE RATCHET HANDSHAKE
  // ═══════════════════════════════════════════════════════════════════════════

  void _onDataChannel(RTCDataChannel channel) {
    _dataChannel = channel;
    _setupDataChannelListeners(channel);
  }

  void _setupDataChannelListeners(RTCDataChannel channel) {
    channel.onDataChannelState = (state) {
      if (state == RTCDataChannelState.RTCDataChannelOpen) {
        _onDataChannelOpen();
      }
    };

    channel.onMessage = _onDataChannelMessage;
  }

  /// Triggered when the data channel opens — begin the Double Ratchet handshake.
  ///
  /// This is the ONLY place where `onConnected` / phase transitions to
  /// connected states should occur. The DataChannel being open is the
  /// ground-truth indicator that the connection is usable.
  void _onDataChannelOpen() {
    // Cancel the connection timeout — we made it.
    _connectionTimer?.cancel();
    _connectionTimer = null;

    // ── Session Lock: "close the door" to 3rd-party join attempts ────────
    // Once the 1-on-1 link is established, ignore all further signaling
    // messages from MQTT. Anyone else with the shared secret who tries to
    // join will see no response — the room is occupied.
    _isSessionLocked = true;
    _mqttService?.isSessionLocked = true;
    if (kDebugMode) debugPrint('[P2P] session locked — ignoring further signaling');

    // Delay cleanup of retained SDP by 3 seconds to ensure the P2P link
    // is fully stable before burning the MQTT signaling metadata behind us.
    // A premature wipe during network jitter could prevent reconnection.
    Future.delayed(const Duration(seconds: 3), () {
      _mqttService?.cleanupRetainedSdp();
    });

    _setPhase(ConnectionPhase.ratchetHandshake);
    // The ratchet was already initialized by the caller (Alice/Bob init).
    // Mark relay-connected and ready for messaging.
    if (_ratchet.isHandshakeComplete) {
      if (devMode || manualMode) {
        // In dev/manual mode, skip the relay→direct upgrade.
        _setPhase(ConnectionPhase.directConnected);
        _startP2pHeartbeat();
        // Initiator (Alice) sends a ratchet init ping so Bob can derive
        // his sending chain key and start sending immediately.
        if (_isInitiator) {
          _sendRatchetInitPing();
        }
      } else {
        _setPhase(ConnectionPhase.relayConnected);
        _startP2pHeartbeat();
        // Initiator triggers the upgrade sequence.
        if (_isInitiator) {
          _initiateUpgrade();
        }
      }
    }
  }

  void _onDataChannelMessage(RTCDataChannelMessage message) {
    final data = message.binary;

    // Check for upgrade control signal.
    try {
      final text = utf8.decode(data);
      if (text == _upgradeReadySignal) {
        _handleUpgradeSignal();
        return;
      }
    } catch (_) {
      // Not a UTF-8 string — treat as ratchet message.
    }

    // Chain decrypts sequentially to prevent concurrent ratchet mutations.
    // Without this, rapid messages (e.g. file chunks) trigger overlapping
    // decrypt() calls that corrupt chain keys and dispose SecureBytes.
    _decryptLock = _decryptLock.then((_) => _decryptAndRoute(data));
  }

  Future<void> _decryptAndRoute(Uint8List data) async {
    if (_disposed) return;
    try {
      final ratchetMsg = RatchetMessage.decode(data);
      final sequencedPlaintext = await _ratchet.decrypt(ratchetMsg);

      // Feed into sequencer — it will call _onSequencedMessageDelivered
      // in order, buffering any out-of-sequence messages.
      _sequencer.receive(sequencedPlaintext);
    } catch (e) {
      if (kDebugMode) debugPrint('[P2P] dc decrypt error: $e');
    }
  }

  /// Called by the [MessageSequencer] when a message is ready for delivery
  /// in the correct order. Routes to call signaling, chunking, or the
  /// application-level [onMessageReceived] callback.
  void _onSequencedMessageDelivered(Uint8List plaintext) {
    // Silently drop heartbeat pings — they keep the channel alive, not for UI.
    if (plaintext.length == 1 && plaintext[0] == _heartbeatMarker) return;

    // Check if this is a chunked transfer frame.
    if (ChunkingService.isChunkFrame(plaintext)) {
      _chunking.handleDecryptedFrame(plaintext);
    } else {
      onMessageReceived?.call(plaintext);
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // PHASE 2: SEAMLESS SWAP (RELAY → DIRECT)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Initiator sends the upgrade signal and begins the swap.
  void _initiateUpgrade() {
    _setPhase(ConnectionPhase.upgrading);

    // Enable the replay buffer BEFORE the swap to capture any in-flight chunks.
    _chunking.enableReplayBuffer();

    _dataChannel!.send(
      RTCDataChannelMessage.fromBinary(
        Uint8List.fromList(utf8.encode(_upgradeReadySignal)),
      ),
    );

    // Give the peer a moment to receive the signal, then swap.
    Future.delayed(const Duration(milliseconds: 100), _performSwap);
  }

  /// Responder received the upgrade signal — swap on their end too.
  void _handleUpgradeSignal() {
    _setPhase(ConnectionPhase.upgrading);
    _chunking.enableReplayBuffer();
    _performSwap();
  }

  /// The "Seamless Swap":
  /// 1. Close Connection A (relay-only).
  /// 2. Create Connection B (iceTransportPolicy: all).
  /// 3. Re-establish the data channel.
  Future<void> _performSwap() async {
    _upgradeInProgress = true;

    // Save a reference to the old connection.
    final oldPc = _peerConnection;
    final oldDc = _dataChannel;

    // ── Create Connection B (direct/all) ────────────────────────────────
    final iceServers = await _resolveIceServers();

    final config = <String, dynamic>{
      'iceServers': iceServers,
      'iceTransportPolicy': 'all', // ← Allow direct P2P now.
      'sdpSemantics': 'unified-plan',
      'bundlePolicy': 'max-bundle',
      'optional': [
        {'googIPv6': true},              // Prefer IPv6 on 5G/dual-stack
        {'googDscp': true},              // Enable DSCP QoS marking
        {'googImprovedWifiBwe': true},   // Better bandwidth estimation
      ],
    };

    _peerConnection = await createPeerConnection(config);
    _setupPeerConnectionListeners(_peerConnection!);

    // Create a fresh data channel on the new connection.
    if (_isInitiator) {
      _dataChannel = await _peerConnection!.createDataChannel(
      'drogr',
        RTCDataChannelInit()..ordered = true,
      );
      _setupDataChannelListeners(_dataChannel!);

      final offer = await _peerConnection!.createOffer();
      await _peerConnection!.setLocalDescription(offer);

      await _signaling?.post(
        roomId: _roomId,
        type: SignalType.offer,
        payload: Uint8List.fromList(utf8.encode(offer.sdp ?? '')),
      );

      _signaling?.startPolling(
        roomId: _roomId,
        onReceive: (type, payload) async {
          switch (type) {
            case SignalType.answer:
              _signaling.stopPolling();
              await _peerConnection!.setRemoteDescription(
                RTCSessionDescription(utf8.decode(payload), 'answer'),
              );
              _setPhase(ConnectionPhase.directConnected);
              _upgradeInProgress = false;
              // Replay any chunks buffered during the swap gap.
              if (_dataChannel != null) {
                await _chunking.flushReplayBuffer(_dataChannel!);
              }
            case SignalType.iceCandidate:
              await _addRemoteCandidate(utf8.decode(payload));
            default:
              break;
          }
        },
      );
    } else {
      _signaling?.startPolling(
        roomId: _roomId,
        onReceive: (type, payload) async {
          switch (type) {
            case SignalType.offer:
              _signaling.stopPolling();
              await _peerConnection!.setRemoteDescription(
                RTCSessionDescription(utf8.decode(payload), 'offer'),
              );
              final answer = await _peerConnection!.createAnswer();
              await _peerConnection!.setLocalDescription(answer);
              await _signaling.post(
                roomId: _roomId,
                type: SignalType.answer,
                payload: Uint8List.fromList(utf8.encode(answer.sdp ?? '')),
              );
              _setPhase(ConnectionPhase.directConnected);
              _upgradeInProgress = false;
              // Replay any chunks buffered during the swap gap.
              if (_dataChannel != null) {
                await _chunking.flushReplayBuffer(_dataChannel!);
              }
            case SignalType.iceCandidate:
              await _addRemoteCandidate(utf8.decode(payload));
            default:
              break;
          }
        },
      );
    }

    // ── Tear down Connection A ──────────────────────────────────────────
    oldDc?.close();
    await oldPc?.close();
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LIFECYCLE
  // ═══════════════════════════════════════════════════════════════════════════

  void _setPhase(ConnectionPhase phase) {
    _phase = phase;
    onPhaseChange?.call(phase);

    // ── Unlock session when connection fails ──────────────────────────
    // If the peer disconnected (ICE failed/closed), unlock the MQTT
    // service so a reconnecting peer's signaling messages are accepted.
    if (phase == ConnectionPhase.failed && _isSessionLocked) {
      _isSessionLocked = false;
      _mqttService?.isRelayActive = false;
      _mqttService?.resetForRePair();
      if (kDebugMode) debugPrint('[P2P] session unlocked after failure');
    }

    // ── Cancel relay/signaling subscriptions on failure ───────────────
    // Prevents a dead connector from consuming messages meant for a new
    // session after re-pair.
    if (phase == ConnectionPhase.failed) {
      _mqttRelaySub?.cancel();
      _mqttRelaySub = null;
      _mqttIceCandidateSub?.cancel();
      _mqttIceCandidateSub = null;
      _mqttConnStateSub?.cancel();
      _mqttConnStateSub = null;
      _relayPollTimer?.cancel();
      _reconnectPollTimer?.cancel();
      _relayHeartbeatTimer?.cancel();
      _relayWatchdogTimer?.cancel();
      _p2pHeartbeatTimer?.cancel();
      _p2pHeartbeatTimer = null;
      _iceGracePeriod = false;
      _iceGraceQueue.clear();
      _relayPendingSends.clear();
    }

    // ── Chat foreground service lifecycle ──────────────────────────────
    // Start when connected (any mode), stop when session ends or fails.
    if (phase == ConnectionPhase.directConnected ||
        phase == ConnectionPhase.relayConnected) {
      ChatForegroundService.start();
    } else if (phase == ConnectionPhase.failed ||
               phase == ConnectionPhase.idle) {
      ChatForegroundService.stop();
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // ICE RESTART (Network Transition)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Trigger an ICE restart without dropping the DoubleRatchet session.
  ///
  /// Called by [NetworkMonitor] when the underlying transport changes
  /// (e.g., Wi-Fi → 5G). The ratchet state is preserved — only the ICE
  /// transport layer is renegotiated.
  Future<void> performIceRestart() async {
    if (_disposed) return;
    if (_peerConnection == null) return;

    // MQTT relay is the live transport — ICE restarts are useless and
    // generate candidate publications that push the MQTT message count
    // toward the topic-rotation threshold, desynchronizing peers.
    if (_isMqttRelay) return;

    // Only restart if we have an active connection.
    if (_phase != ConnectionPhase.directConnected &&
        _phase != ConnectionPhase.relayConnected) {
      return;
    }

    try {
      // Create a new offer with iceRestart: true.
      final offer = await _peerConnection!.createOffer({
        'iceRestart': true,
      });
      await _peerConnection!.setLocalDescription(offer);

      // Post the restart offer to the signaling dead-drop.
      await _signaling?.post(
        roomId: _roomId,
        type: SignalType.offer,
        payload: Uint8List.fromList(utf8.encode(offer.sdp ?? '')),
      );

      // Listen for the peer's answer to the restart.
      _signaling?.startPolling(
        roomId: _roomId,
        onReceive: (type, payload) async {
          if (type == SignalType.answer) {
            _signaling.stopPolling();
            await _peerConnection!.setRemoteDescription(
              RTCSessionDescription(utf8.decode(payload), 'answer'),
            );
          } else if (type == SignalType.iceCandidate) {
            await _addRemoteCandidate(utf8.decode(payload));
          }
        },
      );
    } catch (_) {
      // ICE restart failure is non-fatal — the existing connection may
      // still work if the transport change was brief.
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LIFECYCLE — DISPOSE
  // ═══════════════════════════════════════════════════════════════════════════

  /// Tear down everything. Zero sensitive state.
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;

    // Stop chat foreground service (if running).
    ChatForegroundService.stop();

    _lifecycleListener?.dispose();
    _lifecycleListener = null;
    _iceFailureTimer?.cancel();
    _iceFailureTimer = null;
    _iceDisconnectTimer?.cancel();
    _iceDisconnectTimer = null;
    _connectionTimer?.cancel();
    _connectionTimer = null;
    _relayPollTimer?.cancel();
    _reconnectPollTimer?.cancel();
    _relayHeartbeatTimer?.cancel();
    _relayWatchdogTimer?.cancel();
    _p2pHeartbeatTimer?.cancel();
    _p2pHeartbeatTimer = null;
    _iceGracePeriod = false;
    _iceGraceQueue.clear();
    _relayPendingSends.clear();
    _mqttRelaySub?.cancel();
    _mqttRelaySub = null;
    _mqttIceCandidateSub?.cancel();
    _mqttIceCandidateSub = null;
    _mqttConnStateSub?.cancel();
    _mqttConnStateSub = null;
    _signaling?.stopPolling();
    _dataChannel?.close();
    await _peerConnection?.close();
    _ratchet.dispose();
    _chunking.dispose();
    _sequencer.reset();
    _turnService?.dispose();

    _peerConnection = null;
    _dataChannel = null;
  }
}
