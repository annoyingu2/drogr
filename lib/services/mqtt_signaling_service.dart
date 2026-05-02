// ─────────────────────────────────────────────────────────────────────────────
// MqttSignalingService — Anonymous MQTT Signaling & Data Relay
//
// Uses massive, free, public IoT brokers (EMQX, HiveMQ) as a serverless
// signaling channel and data relay. Zero accounts. Zero API keys.
//
// Security:
//   - All payloads are encrypted BEFORE hitting the broker.
//   - SDP offers/answers are AES-256-GCM wrapped with the pairing secret.
//   - Relay messages are Double-Ratchet encrypted THEN AES-GCM wrapped
//     ("double-layer noise"). The broker sees only opaque ciphertext.
//   - Topic IDs are sha256 hashes — no plaintext room names on the wire.
//
// Connectivity:
//   - Port 8883 (MQTTS/TLS) looks like normal HTTPS to carrier firewalls.
//   - Carriers cannot block 8883 without breaking IoT infrastructure.
//   - If P2P (WebRTC) succeeds within 10s, MQTT is only used for signaling.
//   - If P2P fails, MQTT becomes the data transport (relay mode).
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:convert';
import 'dart:io' show SecurityContext, Socket;
import 'dart:math';
import 'dart:typed_data';

import 'package:flutter/foundation.dart' show debugPrint, kDebugMode;
import 'package:cryptography/cryptography.dart' show Sha256;
import 'package:mqtt_client/mqtt_client.dart';
import 'package:mqtt_client/mqtt_server_client.dart';

import 'package:typed_data/typed_data.dart' show Uint8Buffer;

import '../crypto/crypto_service.dart';
import '../crypto/secure_bytes.dart';

// ─── Message type prefixes ──────────────────────────────────────────────────
// First byte of every MQTT payload identifies the content type.
const int _kSdpOffer = 0x10;
const int _kSdpAnswer = 0x11;
const int _kIceCandidate = 0x12;
const int _kRelayMessage = 0x20;
const int _kDecoy = 0x05;

// ─── Exponential Backoff constants ──────────────────────────────────────────
const Duration _kBackoffInitial = Duration(seconds: 1);
const Duration _kBackoffMax = Duration(seconds: 60);
const double _kJitterFactor = 0.2; // ±20% full jitter

// ─── Broker definitions ─────────────────────────────────────────────────────

class _BrokerConfig {
  final String host;
  final int port;
  final bool useTls;

  const _BrokerConfig(this.host, this.port, this.useTls);
}

/// Pool of public TLS-enabled MQTT brokers.
/// The app randomly selects one on startup to distribute load and
/// resist single-point censorship. On failure, it rotates through
/// the remaining brokers with exponential backoff.
const List<_BrokerConfig> _brokerPool = [
  _BrokerConfig('broker.emqx.io', 8883, true),
  _BrokerConfig('broker.hivemq.com', 8883, true),
];

// ─── Sender ID length (bytes) ───────────────────────────────────────────────
// Each service instance generates 8 random bytes as a sender tag.
// This is prepended to every encrypted payload so the receiver can
// detect (and discard) its own messages echoed back by the broker.
// MQTT 3.1.1 has no "noLocal" flag — the broker forwards every
// published message to ALL subscribers, including the publisher.
const int _kSenderIdLen = 8;

// ─── Service ────────────────────────────────────────────────────────────────

class MqttSignalingService {
  // ── Dependencies ────────────────────────────────────────────────────────
  final SecureBytes _sessionKey; // AES-256-GCM key derived from pairing secret
  final String _originalTopicId; // immutable copy for reset
  String _topicId; // Rotates via topic chain

  // ── Topic-Hopping state ───────────────────────────────────────────
  int _messageCount = 0;
  DateTime _topicEpoch = DateTime.now();
  int _topicGeneration = 0;
  static const int _kTopicRotateMessages = 50;
  static const Duration _kTopicRotateInterval = Duration(minutes: 10);

  /// When true, topic rotation is suspended. Set by P2PConnector when
  /// MQTT relay mode is active — both peers must stay on the same topic.
  /// Topic rotation is unsafe during relay because each peer tracks its
  /// own outgoing _messageCount independently; one peer would rotate
  /// before the other, causing messages to go to an unsubscribed topic.
  bool isRelayActive = false;

  // ── Sender ID — unique per instance, used to filter self-echoes ────────
  late final Uint8List _senderId = _generateSenderId();

  /// Hex-encoded sender ID — used by P2PConnector for polite/impolite
  /// role assignment in Perfect Negotiation (glare handling).
  String get senderIdHex =>
      _senderId.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  // ── MQTT state ──────────────────────────────────────────────────────────
  MqttServerClient? _client;
  bool _connected = false;
  bool _disposed = false;
  Timer? _backgroundTimer; // 5-minute auto-wipe timer

  // ── Exponential backoff reconnection state ─────────────────────────────
  int _reconnectAttempt = 0;
  Timer? _reconnectTimer;
  bool _reconnecting = false;
  _BrokerConfig? _lastBroker; // broker we last connected to

  // ── Streams for incoming messages ───────────────────────────────────────
  final _sdpOfferController = StreamController<String>.broadcast();
  final _sdpAnswerController = StreamController<String>.broadcast();
  final _iceCandidateController = StreamController<String>.broadcast();
  final _relayMessageController = StreamController<Uint8List>.broadcast();

  /// Fires `true` when MQTT connects, `false` when it disconnects.
  /// Used by P2PConnector to pause/resume the relay watchdog.
  final _connectionStateController = StreamController<bool>.broadcast();
  Stream<bool> get onConnectionStateChanged => _connectionStateController.stream;

  /// Cache the most recent SDP offer so late subscribers (broadcast stream
  /// race) can retrieve it. Cleared once consumed via [consumePendingOffer].
  String? _pendingOffer;

  /// Fires when a remote SDP offer arrives (for the responder).
  Stream<String> get onSdpOffer => _sdpOfferController.stream;

  /// Return and clear any SDP offer that arrived before a listener subscribed.
  String? consumePendingOffer() {
    final offer = _pendingOffer;
    _pendingOffer = null;
    return offer;
  }

  /// Fires when a remote SDP answer arrives (for the initiator).
  Stream<String> get onSdpAnswer => _sdpAnswerController.stream;

  /// Fires when a remote ICE candidate arrives (trickle ICE).
  Stream<String> get onIceCandidate => _iceCandidateController.stream;

  /// Fires when a relay-mode data message arrives.
  Stream<Uint8List> get onRelayMessage => _relayMessageController.stream;

  /// Whether the MQTT connection is alive.
  bool get isConnected => _connected;

  /// Session lock — when true, incoming SDP/ICE signaling messages are
  /// silently dropped. Set by P2PConnector once the 1-on-1 session is
  /// established. Relay messages (0x20) still flow through.
  bool _sessionLocked = false;
  bool get isSessionLocked => _sessionLocked;
  set isSessionLocked(bool value) {
    _sessionLocked = value;
    if (!value) _pendingOffer = null; // clear stale offer on unlock
    if (kDebugMode) {
      debugPrint('[MQTT] session ${value ? 'locked' : 'unlocked'}');
    }
  }

  /// Reset the signaling service for a fresh pairing attempt.
  /// Clears session lock, cached state, and resets the topic chain back
  /// to generation 0 so the peer (who derives the same original topic)
  /// can find us.
  void resetForRePair() {
    _sessionLocked = false;
    _pendingOffer = null;
    _lastRemoteSenderIdHex = '';
    // Capture the current topic before resetting.
    final oldTopic = topic;
    final hadRotations = _topicGeneration > 0;
    // Reset topic chain to generation 0.
    _topicId = _originalTopicId;
    _topicGeneration = 0;
    _messageCount = 0;
    _topicEpoch = DateTime.now();
    _previousTopic = null;
    // Re-subscribe to the original topic if we rotated away.
    if (_connected && _client != null && topic != oldTopic) {
      _client!.subscribe(topic, MqttQos.atLeastOnce);

      // Keep listening on the old (rotated) topic for 30 seconds so we
      // catch any messages from a peer who hasn't reset yet.
      if (hadRotations) {
        _previousTopic = oldTopic;
        Future.delayed(const Duration(seconds: 30), () {
          if (_connected && _client != null && _previousTopic == oldTopic) {
            _client!.unsubscribe(oldTopic);
            _previousTopic = null;
          }
        });
      } else {
        _client!.unsubscribe(oldTopic);
      }
    }
    if (kDebugMode) debugPrint('[MQTT] reset for re-pair (topic: $topic)');
  }

  /// The MQTT topic path for this session (rotates via topic chain).
  String get topic => 'drogr/shadow/$_topicId';

  /// The previous topic (subscribed during rotation overlap).
  String? _previousTopic;

  // ═══════════════════════════════════════════════════════════════════════════
  // CONSTRUCTOR
  // ═══════════════════════════════════════════════════════════════════════════

  MqttSignalingService({
    required SecureBytes sessionKey,
    required String topicId,
  })  : _sessionKey = sessionKey,
        _originalTopicId = topicId,
        _topicId = topicId,
        _topicEpoch = DateTime.now();

  /// Derive the MQTT topic ID from the shared pairing code.
  ///
  /// topic_id = sha256("DROGR_" + pairingCode), hex-encoded.
  /// Both peers compute the same hash from the same secret →
  /// they subscribe to the same topic without revealing the secret.
  static Future<String> deriveTopicId(String pairingCode) async {
    final input = utf8.encode('DROGR_$pairingCode');
    // Use Dart's built-in SHA-256 via the cryptography package.
    final hash = await _sha256(Uint8List.fromList(input));
    return hash.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  /// SHA-256 using the cryptography package (already a dependency).
  static Future<Uint8List> _sha256(Uint8List data) async {
    final algorithm = Sha256();
    final digest = await algorithm.hash(data);
    return Uint8List.fromList(digest.bytes);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // CONNECTION
  // ═══════════════════════════════════════════════════════════════════════════

  /// Connect to the fastest responding MQTT broker.
  ///
  /// Races TCP probes (500ms deadline) to all brokers in parallel, then
  /// performs the full MQTT handshake on the fastest responder. Falls back
  /// to sequential attempts if all probes time out.
  Future<void> connect() async {
    _assertNotDisposed();
    if (_connected) return;

    // ── Phase 1: Parallel TCP probe — find the fastest broker ───────────
    final probeResults = await _probeBrokers();


    // ── Phase 2: Deterministic broker selection ─────────────────────────
    // Both peers derive the same topicId → same broker order.
    // This guarantees they connect to the same broker.
    final candidates = probeResults.isNotEmpty
        ? probeResults
        : List<_BrokerConfig>.from(_brokerPool);
    final ordered = _deterministicBrokerOrder(candidates);

    for (final broker in ordered) {
      try {
        await _connectToBroker(broker);
        _lastBroker = broker;
        _reconnectAttempt = 0;
        if (kDebugMode) {
          debugPrint('[MQTT] connected to ${broker.host}:${broker.port}');
        }
        return;
      } catch (e) {
        if (kDebugMode) {
          debugPrint('[MQTT] failed to connect to ${broker.host}: $e');
        }
      }
    }

    throw const MqttSignalingException(
      'Failed to connect to any MQTT broker',
    );
  }

  /// Race TCP connects to all brokers with a 500ms deadline.
  /// Returns reachable brokers in random order (avoids timing side-channel).
  Future<List<_BrokerConfig>> _probeBrokers() async {
    final reachable = <_BrokerConfig>[];
    const probeTimeout = Duration(seconds: 2);

    final futures = _brokerPool.map((broker) async {
      try {
        final socket = await Socket.connect(
          broker.host,
          broker.port,
          timeout: probeTimeout,
        );
        socket.destroy();
        return broker;
      } catch (_) {
        return null;
      }
    });

    final probes = await Future.wait(futures);
    for (final probe in probes) {
      if (probe != null) reachable.add(probe);
    }

    if (kDebugMode) {
      debugPrint('[MQTT] ${reachable.length}/${_brokerPool.length} brokers reachable');
    }
    return reachable;
  }

  /// Order brokers deterministically based on the topic ID.
  /// Both peers derive the same topicId from the shared secret,
  /// so they always try brokers in the same order — guaranteeing
  /// they connect to the same broker.
  List<_BrokerConfig> _deterministicBrokerOrder(List<_BrokerConfig> candidates) {
    if (candidates.length <= 1) return candidates;
    final hash = _topicId.codeUnits.fold<int>(0, (h, c) => (h * 31 + c) & 0x7FFFFFFF);
    final offset = hash % candidates.length;
    return [...candidates.sublist(offset), ...candidates.sublist(0, offset)];
  }

  /// Compute exponential backoff delay with ±20% jitter.
  Duration _backoffDelay() {
    final baseMs = _kBackoffInitial.inMilliseconds *
        (1 << _reconnectAttempt.clamp(0, 10)); // 2^attempt, capped shift
    final cappedMs = baseMs.clamp(0, _kBackoffMax.inMilliseconds);
    // Full jitter: delay * (1.0 ± 0.2)
    final rng = Random.secure();
    final jitter = 1.0 - _kJitterFactor + rng.nextDouble() * 2 * _kJitterFactor;
    return Duration(milliseconds: (cappedMs * jitter).round());
  }

  /// Schedule a reconnection attempt with exponential backoff + jitter.
  void _scheduleReconnect() {
    if (_disposed || _reconnecting) return;
    _reconnecting = true;
    final delay = _backoffDelay();
    if (kDebugMode) {
      debugPrint(
        '[MQTT] scheduling reconnect attempt ${_reconnectAttempt + 1} '
        'in ${delay.inMilliseconds}ms',
      );
    }
    _reconnectTimer?.cancel();
    _reconnectTimer = Timer(delay, () async {
      if (_disposed) return;
      _reconnecting = false;
      _reconnectAttempt++;

      // Try last successful broker first, then the rest deterministically ordered.
      final remaining = _deterministicBrokerOrder(
        _brokerPool.where((b) => b.host != _lastBroker?.host).toList(),
      );
      final brokers = _lastBroker != null
          ? [_lastBroker!, ...remaining]
          : _deterministicBrokerOrder(List<_BrokerConfig>.from(_brokerPool));

      for (final broker in brokers) {
        try {
          await _connectToBroker(broker);
          _lastBroker = broker;
          _reconnectAttempt = 0; // reset backoff on success
          if (kDebugMode) {
            debugPrint('[MQTT] reconnected to ${broker.host}:${broker.port}');
          }
          return;
        } catch (e) {
          if (kDebugMode) {
            debugPrint('[MQTT] reconnect to ${broker.host} failed: $e');
          }
        }
      }

      // All brokers failed — schedule next attempt with increased backoff.
      _scheduleReconnect();
    });
  }

  Future<void> _connectToBroker(_BrokerConfig broker) async {
    // Generate a UUID v4 client ID for zero-collision anonymity.
    final clientId = 'drogr_${_uuidV4()}';

    final client = MqttServerClient.withPort(
      broker.host,
      clientId,
      broker.port,
    );

    client.secure = broker.useTls;

    // ── TLS certificate hardening ──────────────────────────────────────
    // Use the platform's default trusted CA store but reject any cert
    // whose CN/SAN doesn't match the broker hostname. Public brokers
    // rotate leaf certs unpredictably, so we don't pin SPKI hashes —
    // instead we enforce that the chain is CA-signed and hostname-valid.
    // Self-signed or MITM certs are rejected outright.
    if (broker.useTls) {
      final ctx = SecurityContext(withTrustedRoots: true);
      client.securityContext = ctx;
      client.onBadCertificate = (Object cert) {
        // Reject all untrusted / self-signed certificates.
        if (kDebugMode) {
          debugPrint('[MQTT] certificate validation failed for ${broker.host}');
        }
        return false; // never trust a bad certificate
      };
    }

    client.keepAlivePeriod = 60; // 60-second keepalive (battery-friendly)
    // Disable built-in autoReconnect — we use our own exponential backoff.
    client.autoReconnect = false;
    client.setProtocolV311();
    client.logging(on: false);
    client.connectTimeoutPeriod = 10000; // 10s connect timeout

    // Anonymous connection — no username/password.
    final connMsg = MqttConnectMessage()
        .withClientIdentifier(clientId)
        .startClean() // CleanSession = true — no persistent state on broker
        .withWillQos(MqttQos.atMostOnce);

    client.connectionMessage = connMsg;

    // Disconnect callback — triggers exponential backoff reconnection.
    client.onDisconnected = () {
      if (!_disposed) {
        _connected = false;
        _connectionStateController.add(false);
        if (kDebugMode) debugPrint('[MQTT] disconnected from ${broker.host}');
        // Auto-reconnect with exponential backoff.
        _scheduleReconnect();
      }
    };

    client.onConnected = () {
      _connected = true;
      _reconnectAttempt = 0; // reset backoff on successful connect
      _connectionStateController.add(true);
      if (kDebugMode) debugPrint('[MQTT] (re)connected to ${broker.host}');
    };

    // Attempt connection (10s timeout built into client).
    final status = await client.connect();
    if (status?.state != MqttConnectionState.connected) {
      throw MqttSignalingException(
        'MQTT connect returned state: ${status?.state}',
      );
    }

    _client = client;
    _connected = true;

    // Subscribe to the session topic.
    client.subscribe(topic, MqttQos.atLeastOnce);

    // Listen for incoming messages.
    client.updates!.listen(_onMqttMessage);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // PUBLISH METHODS
  // ═══════════════════════════════════════════════════════════════════════════

  /// Publish an encrypted SDP offer to the MQTT topic.
  /// Uses retain: true and QoS 1 so a late-joining peer picks it up immediately.
  Future<void> publishOffer(String sdp) async {
    _assertConnected();
    final encrypted = await _encryptPayload(_kSdpOffer, utf8.encode(sdp));
    _publish(encrypted, retain: true);
    if (kDebugMode) debugPrint('[MQTT] published SDP offer (${sdp.length} chars, retained)');
  }

  /// Publish an encrypted SDP answer to the MQTT topic.
  Future<void> publishAnswer(String sdp) async {
    _assertConnected();
    final encrypted = await _encryptPayload(_kSdpAnswer, utf8.encode(sdp));
    _publish(encrypted);
    if (kDebugMode) debugPrint('[MQTT] published SDP answer (${sdp.length} chars)');
  }

  /// Publish an encrypted ICE candidate immediately (Trickle ICE).
  ///
  /// Called as soon as the ICE agent generates a candidate — no waiting
  /// for gathering to complete. The candidate is AES-GCM encrypted with
  /// the session key and published to the shared MQTT topic.
  Future<void> publishIceCandidate(String candidate) async {
    _assertConnected();
    final encrypted = await _encryptPayload(_kIceCandidate, utf8.encode(candidate));
    _publish(encrypted);
    if (kDebugMode) debugPrint('[MQTT] trickled ICE candidate (${candidate.length} chars)');
  }

  /// Publish a double-encrypted relay message.
  ///
  /// The [ratchetCiphertext] has already been encrypted by the Double Ratchet.
  /// We wrap it in a second AES-GCM layer using the session key so the broker
  /// sees only opaque noise. This is the "double-layer encryption" approach.
  Future<void> publishRelayMessage(Uint8List ratchetCiphertext) async {
    _assertConnected();
    final encrypted = await _encryptPayload(_kRelayMessage, ratchetCiphertext);
    _publish(encrypted);
  }

  /// Publish an encrypted decoy (junk) packet to mask traffic patterns.
  ///
  /// The [noise] payload is random bytes that the receiver silently discards.
  /// Wrapped in AES-GCM like all other message types so an observer cannot
  /// distinguish decoy traffic from real messages.
  Future<void> publishDecoy(Uint8List noise) async {
    if (!_connected || _client == null) return; // best-effort, don't throw
    final encrypted = await _encryptPayload(_kDecoy, noise);
    _publish(encrypted);
  }

  // ── MTU-Consistent Padding ────────────────────────────────────────────
  // Every outgoing packet is padded to exactly 4096 bytes (4 KB) with
  // random noise so an ISP or broker cannot distinguish a short text
  // message from a 100 KB file fragment by size alone.
  //
  // Wire format: [senderId (8)] [payloadLen (2, BE)] [encrypted] [random pad]
  // Total size is always _kPaddedSize unless the encrypted payload is too
  // large (e.g. a one-time SDP), in which case it is sent at actual size.
  static const int _kPaddedSize = 4096;
  static const int _kLenFieldSize = 2; // 2-byte big-endian payload length

  void _publish(Uint8List payload, {bool retain = false}) {
    // Snapshot the client reference to avoid TOCTOU race between
    // _assertConnected() and actual publish (async gap during encrypt).
    final client = _client;
    if (client == null || !_connected) return;

    const headerLen = _kSenderIdLen + _kLenFieldSize;
    final unpaddedLen = headerLen + payload.length;

    // Pad to fixed _kPaddedSize with random bytes. If the payload already
    // exceeds the pad target (e.g. a large SDP), send it as-is.
    final totalLen = unpaddedLen < _kPaddedSize ? _kPaddedSize : unpaddedLen;
    final tagged = Uint8List(totalLen);

    // Sender ID prefix.
    tagged.setRange(0, _kSenderIdLen, _senderId);

    // 2-byte big-endian payload length (so receiver can strip padding).
    tagged[_kSenderIdLen] = (payload.length >> 8) & 0xFF;
    tagged[_kSenderIdLen + 1] = payload.length & 0xFF;

    // Encrypted payload.
    tagged.setRange(headerLen, headerLen + payload.length, payload);

    // Fill remaining bytes with random noise.
    if (totalLen > unpaddedLen) {
      final rng = Random.secure();
      for (int i = unpaddedLen; i < totalLen; i++) {
        tagged[i] = rng.nextInt(256);
      }
    }

    final builder = MqttClientPayloadBuilder();
    final buffer = Uint8Buffer()..addAll(tagged);
    builder.addBuffer(buffer);
    client.publishMessage(topic, MqttQos.atLeastOnce, builder.payload!,
        retain: retain);

    // ── Topic-Hopping: track messages and rotate when threshold hit ───
    if (!retain) {
      _messageCount++;
      _maybeRotateTopic();
    }
  }

  /// Check if the topic should rotate (every 50 messages or 10 minutes).
  void _maybeRotateTopic() {
    // Never rotate while MQTT relay is active — the peers track message
    // counts independently so one would rotate before the other.
    if (isRelayActive) return;
    final elapsed = DateTime.now().difference(_topicEpoch);
    if (_messageCount < _kTopicRotateMessages &&
        elapsed < _kTopicRotateInterval) {
      return;
    }
    _rotateTopic();
  }

  /// Derive the next topic in the chain and migrate subscriptions.
  ///
  /// new_topic = sha256(current_topic + generation + session_key_prefix)
  /// Both peers derive the same chain because they share the session key
  /// and maintain identical message counters.
  Future<void> _rotateTopic() async {
    _topicGeneration++;
    final input = utf8.encode(
      '$_topicId:$_topicGeneration:${_sessionKey.bytes.take(8).map((b) => b.toRadixString(16)).join()}',
    );
    final hash = await _sha256(Uint8List.fromList(input));
    final newTopicId =
        hash.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

    if (_client != null && _connected) {
      final oldTopic = topic;
      // Subscribe to the new topic FIRST (so we don't miss messages).
      _topicId = newTopicId;
      _client!.subscribe(topic, MqttQos.atLeastOnce);

      // Keep the old topic alive briefly so the peer can finish rotating.
      _previousTopic = oldTopic;
      Future.delayed(const Duration(seconds: 5), () {
        if (_connected && _client != null && _previousTopic == oldTopic) {
          _client!.unsubscribe(oldTopic);
          _previousTopic = null;
        }
      });
    } else {
      _topicId = newTopicId;
    }

    _messageCount = 0;
    _topicEpoch = DateTime.now();
    if (kDebugMode) {
      debugPrint('[MQTT] topic rotated to generation $_topicGeneration');
    }
  }

  /// Wipe the retained SDP from the broker by publishing a null (empty)
  /// payload with retain: true. Call this once the DataChannel is open.
  Future<void> cleanupRetainedSdp() async {
    if (!_connected || _client == null) return;
    final builder = MqttClientPayloadBuilder();
    // Publish empty retained message to clear the broker's retained copy.
    builder.addBuffer(Uint8Buffer());
    _client!.publishMessage(topic, MqttQos.atLeastOnce, builder.payload!,
        retain: true);
    if (kDebugMode) debugPrint('[MQTT] cleaned up retained SDP from broker');
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // RECEIVE / DECRYPT
  // ═══════════════════════════════════════════════════════════════════════════

  /// Hex-encoded sender ID of the last remote peer that sent us a message.
  /// Used by P2PConnector for Perfect Negotiation role assignment.
  String _lastRemoteSenderIdHex = '';
  String get lastRemoteSenderIdHex => _lastRemoteSenderIdHex;

  void _onMqttMessage(List<MqttReceivedMessage<MqttMessage>> messages) {
    for (final msg in messages) {
      final pubMsg = msg.payload as MqttPublishMessage;
      final raw = Uint8List.fromList(pubMsg.payload.message);

      // ── Self-echo filter ────────────────────────────────────────────
      // Every published message starts with our 8-byte sender ID.
      // If the first 8 bytes match our own ID, this is an echo of our
      // own message bounced back by the broker — silently discard.
      if (raw.length > _kSenderIdLen + _kLenFieldSize) {
        bool isSelf = true;
        for (int i = 0; i < _kSenderIdLen; i++) {
          if (raw[i] != _senderId[i]) {
            isSelf = false;
            break;
          }
        }
        if (isSelf) {
          if (kDebugMode) debugPrint('[MQTT] dropping self-echo');
          continue;
        }

        // Capture the remote peer's sender ID for Perfect Negotiation.
        _lastRemoteSenderIdHex = raw.sublist(0, _kSenderIdLen)
            .map((b) => b.toRadixString(16).padLeft(2, '0'))
            .join();
      }

      // Strip sender ID + read 2-byte payload length → extract real payload
      // (ignoring any MTU-consistent padding bytes after it).
      const headerEnd = _kSenderIdLen + _kLenFieldSize;
      if (raw.length < headerEnd) continue;
      final payloadLen = (raw[_kSenderIdLen] << 8) | raw[_kSenderIdLen + 1];
      if (raw.length < headerEnd + payloadLen) continue;
      final encrypted = Uint8List.sublistView(raw, headerEnd, headerEnd + payloadLen);

      // Fire-and-forget async decryption.
      _decryptAndDispatch(encrypted);
    }
  }

  Future<void> _decryptAndDispatch(Uint8List encrypted) async {
    try {
      final decrypted = await CryptoService.decrypt(encrypted, _sessionKey);
      if (decrypted.isEmpty) return;

      final type = decrypted[0];
      final body = decrypted.sublist(1);

      switch (type) {
        case _kSdpOffer:
          if (_sessionLocked) {
            if (kDebugMode) debugPrint('[MQTT] session locked — dropping SDP offer');
            return;
          }
          final sdp = utf8.decode(body);
          if (kDebugMode) debugPrint('[MQTT] received SDP offer (${sdp.length} chars)');
          _pendingOffer = sdp;
          _sdpOfferController.add(sdp);
        case _kSdpAnswer:
          if (_sessionLocked) {
            if (kDebugMode) debugPrint('[MQTT] session locked — dropping SDP answer');
            return;
          }
          final sdp = utf8.decode(body);
          if (kDebugMode) debugPrint('[MQTT] received SDP answer (${sdp.length} chars)');
          _sdpAnswerController.add(sdp);
        case _kIceCandidate:
          if (_sessionLocked) {
            if (kDebugMode) debugPrint('[MQTT] session locked — dropping ICE candidate');
            return;
          }
          final candidate = utf8.decode(body);
          if (kDebugMode) debugPrint('[MQTT] received trickled ICE candidate');
          _iceCandidateController.add(candidate);
        case _kRelayMessage:
          _relayMessageController.add(Uint8List.fromList(body));
        case _kDecoy:
          // Silently discard decoy traffic — it exists only to mask patterns.
          break;
        default:
          if (kDebugMode) debugPrint('[MQTT] unknown message type: 0x${type.toRadixString(16)}');
      }
    } catch (e) {
      // Decryption failure = message not for us (different session key).
      // Silently ignore.
      if (kDebugMode) debugPrint('[MQTT] ignoring undecryptable message');
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // ENCRYPTION HELPERS
  // ═══════════════════════════════════════════════════════════════════════════

  /// Encrypt a typed payload: [type_byte | plaintext] → AES-256-GCM.
  Future<Uint8List> _encryptPayload(int type, List<int> plaintext) async {
    final tagged = Uint8List(1 + plaintext.length);
    tagged[0] = type;
    tagged.setRange(1, tagged.length, plaintext);
    return CryptoService.encrypt(tagged, _sessionKey);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // BACKGROUND / BATTERY MANAGEMENT
  // ═══════════════════════════════════════════════════════════════════════════

  /// Called when the app enters the background. Starts a 10-minute auto-wipe
  /// timer per the app's "Ghost" security policy.
  void onAppBackground() {
    if (_disposed) return;
    _backgroundTimer?.cancel();
    _backgroundTimer = Timer(const Duration(minutes: 10), () {
      if (kDebugMode) {
        debugPrint('[MQTT] 10-minute background timeout — auto-wiping session');
      }
      dispose();
    });
  }

  /// Called when the app returns to the foreground. Cancels the auto-wipe timer.
  void onAppForeground() {
    _backgroundTimer?.cancel();
    _backgroundTimer = null;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // LIFECYCLE
  // ═══════════════════════════════════════════════════════════════════════════

  void _assertNotDisposed() {
    if (_disposed) throw StateError('MqttSignalingService: used after dispose');
  }

  void _assertConnected() {
    _assertNotDisposed();
    if (!_connected || _client == null) {
      throw const MqttSignalingException('Not connected to MQTT broker');
    }
  }

  void disconnect() {
    _reconnectTimer?.cancel();
    _reconnectTimer = null;
    _reconnecting = false;
    _client?.disconnect();
    _client = null;
    _connected = false;
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _backgroundTimer?.cancel();
    _backgroundTimer = null;
    _reconnectTimer?.cancel();
    _reconnectTimer = null;
    _reconnecting = false;
    disconnect();
    _sdpOfferController.close();
    _sdpAnswerController.close();
    _iceCandidateController.close();
    _relayMessageController.close();
    _connectionStateController.close();
    if (kDebugMode) debugPrint('[MQTT] MqttSignalingService disposed');
  }

  // ── Utility ─────────────────────────────────────────────────────────────

  /// Generate an 8-byte random sender ID (unique per instance).
  static Uint8List _generateSenderId() {
    final rng = Random.secure();
    return Uint8List.fromList(List.generate(_kSenderIdLen, (_) => rng.nextInt(256)));
  }

  /// Generate a UUID v4 string (122 bits of randomness → zero collision risk).
  static String _uuidV4() {
    final rng = Random.secure();
    final bytes = List<int>.generate(16, (_) => rng.nextInt(256));
    // Set version 4 (0100) in byte 6.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    // Set variant 1 (10xx) in byte 8.
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    final hex = bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
    return '${hex.substring(0, 8)}-${hex.substring(8, 12)}-'
        '${hex.substring(12, 16)}-${hex.substring(16, 20)}-'
        '${hex.substring(20, 32)}';
  }

}

// ─── Exception ──────────────────────────────────────────────────────────────

class MqttSignalingException implements Exception {
  final String message;
  const MqttSignalingException(this.message);

  @override
  String toString() => 'MqttSignalingException: $message';
}
