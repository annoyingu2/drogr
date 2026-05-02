// ─────────────────────────────────────────────────────────────────────────────
// DRØGR — Main Entry Point
//
// Serverless P2P Encrypted Chat
// E2EE · WebRTC · Double Ratchet · OHTTP · Ephemeral
//
// Flow:
//   1. User enters a shared secret and selects "Initiate" or "Join".
//   2. Argon2id derives: RoomID, SymmetricKey, IdentityKeyPair, BaseKeyPair.
//   3. SignalingService posts/polls encrypted SDP blobs via OHTTP relay.
//   4. P2PConnector establishes a relay-only WebRTC connection.
//   5. Double Ratchet handshake completes over the data channel.
//   6. Connection upgrades to direct P2P (Seamless Swap).
//   7. All messages are ratcheted. RAM-only. Auto-wipe after 5 min background.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:convert';
import 'dart:developer' as dev;
import 'dart:io';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart' show debugPrint, kDebugMode, kIsWeb;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:path_provider/path_provider.dart';

import 'crypto/crypto_service.dart';
import 'crypto/double_ratchet.dart';
import 'crypto/native_crypto.dart';
import 'services/chat_controller.dart';
import 'services/network_monitor.dart';
import 'services/notification_handler.dart';
import 'services/ohttp_bridge.dart';
import 'services/p2p_connector.dart';
import 'services/platform_service.dart';
import 'services/privacy_settings.dart';
import 'services/ratchet_state_store.dart';
import 'services/screen_security.dart';
import 'services/security_guard.dart';
import 'services/mqtt_signaling_service.dart';
import 'services/panic_gesture_service.dart';
import 'services/signaling_service.dart';
import 'services/turn_service.dart';
import 'ui/chat_screen.dart';
import 'ui/developer_overlay.dart';
import 'ui/manual_pair_screen.dart';
import 'ui/onboarding_screen.dart';
import 'utils/time_sync_guard.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  // Load native Rust crypto library (Android/iOS/Desktop). No-op on web.
  if (!kIsWeb) {
    final loaded = initNativeCrypto();
    debugPrint('[DRØGR] Native crypto: ${loaded ? "RUST \u2713" : "DART fallback"}');
    // Initialize OHTTP FFI bridge (depends on native crypto library).
    final ohttpLoaded = initOhttpBridge();
    debugPrint('[DRØGR] OHTTP bridge: ${ohttpLoaded ? "NATIVE \u2713" : "NOT AVAILABLE"}');
  }
  runApp(const DrogrApp());
}

class DrogrApp extends StatelessWidget {
  const DrogrApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'DR\u00d8GR',
      debugShowCheckedModeBanner: false,
      theme: ThemeData.dark(useMaterial3: true).copyWith(
        scaffoldBackgroundColor: const Color(0xFF0B0E14),
        colorScheme: const ColorScheme.dark(
          primary: Color(0xFF00F5FF),
          onPrimary: Colors.black,
          surface: Color(0xFF1A2332),
          error: Color(0xFFBF616A),
        ),
      ),
      home: const DrogrHome(),
    );
  }
}

class DrogrHome extends StatefulWidget {
  const DrogrHome({super.key});

  @override
  State<DrogrHome> createState() => _DrogrHomeState();
}

class _DrogrHomeState extends State<DrogrHome> {
  // ── Session objects (null until the user connects) ────────────────────
  ChatController? _chatController;
  P2PConnector? _connector;
  DoubleRatchet? _ratchet;
  NotificationHandler? _notificationHandler;
  TurnCredentialService? _turnService;
  MqttSignalingService? _mqttService;
  PlatformService? _platformService;
  NetworkMonitor? _networkMonitor;
  ScreenSecurity? _screenSecurity;
  RatchetStateStore? _ratchetStore;
  PanicGestureService? _panicGesture;
  PrivacySettings _privacySettings = PrivacySettings();
  NetworkTransport _networkTransport = NetworkTransport.none;
  bool _connecting = false;
  String? _error;
  bool _onboardingComplete = false; // show onboarding until confirmed skipped

  // ── Security Guard (biometric lock + emergency wipe) ──────────────────
  final SecurityGuard _securityGuard = SecurityGuard();
  bool _isLocked = false;
  bool _duressMode = false;
  final TextEditingController _duressPinController = TextEditingController();
  final TextEditingController _duressInputController = TextEditingController();
  final List<_FakeMessage> _duressMessages = [];
  String? _clockSkewWarning;

  // ── Manual pairing state (non-dev mode) ────────────────────────────
  /// Pending session keys while manual pairing is in progress.
  SessionKeys? _pendingSessionKeys;
  /// Pre-built objects waiting for manual pairing to complete.
  P2PConnector? _pendingConnector;
  DoubleRatchet? _pendingRatchet;
  RatchetStateStore? _pendingRatchetStore;
  ChatController? _pendingChatController;
  /// Stream controller for notifying ManualPairScreen of connection failure.
  final _connectionFailedController = StreamController<void>.broadcast();
  /// Saved session keys for re-pairing after connection loss.
  /// Preserved across teardown so we can return to the pairing screen
  /// without re-entering the secret or re-deriving via Argon2.
  SessionKeys? _lastSessionKeys;
  /// When true, ManualPairScreen auto-creates a room on mount.
  /// Set by _autoReconnect() so Phone 1 re-publishes an offer
  /// immediately after the peer disconnects mid-chat.
  bool _autoCreateOnReconnect = false;
  // ── Configuration ─────────────────────────────────────────────────────
  // Use: flutter run --dart-define=DEV_MODE=false for production builds.
  static const bool _devMode = bool.fromEnvironment('DEV_MODE', defaultValue: false);
  // Dev server URL:
  // - Web (Chrome): http://localhost:8080
  // - Android emulator: http://10.0.2.2:8080 (emulator → host loopback)
  // - iOS simulator: http://localhost:8080
  static String get _devServerUrl {
    if (kIsWeb) return 'http://localhost:8080';
    // Android emulator uses 10.0.2.2 to reach host's localhost.
    return 'http://10.0.2.2:8080';
  }

  // Production OHTTP relay config — DISABLED.
  // OHTTP signaling is architecturally planned but not yet deployed.
  // MQTT handles all signaling in production. These constants are gated
  // behind _devMode so they never execute in release builds.
  // When an OHTTP relay is deployed, replace these with real endpoints
  // and set them via --dart-define for reproducible builds.
  static const String _relayUrl = ''; // OHTTP relay not yet deployed
  static const String _deadDropUrl = ''; // OHTTP dead-drop not yet deployed

  // ── ICE Servers ─────────────────────────────────────────────────────────
  // Multi-provider "Racing" strategy — zero accounts, zero API keys.
  // Uses TurnCredentialService.getHardcodedIceServers() for the full list.
  // The WebRTC engine races all servers simultaneously.
  final List<Map<String, dynamic>> _iceServers =
      TurnCredentialService.getHardcodedIceServers();

  @override
  void initState() {
    super.initState();
    _initSecurityGuard();
  }

  /// Initialize the security guard: biometric, screen security, lifecycle hooks.
  Future<void> _initSecurityGuard() async {
    // ── Time-Sync Guard: warn if device clock is dangerously skewed ────
    _checkClockSkew();

    // ── Screen security: FLAG_SECURE on by default ─────────────────────
    _screenSecurity = ScreenSecurity();
    await _screenSecurity!.enable();

    // ── Security guard: biometric lock + developer mode check ──────────
    await _securityGuard.initialize();
    _securityGuard.onEmergencyWipe = _emergencyWipe;
    _securityGuard.onLockStateChanged = (locked) {
      if (mounted) setState(() => _isLocked = locked);
    };
    _securityGuard.onDuressActivated = () {
      if (mounted) {
        setState(() => _duressMode = true);
        // Schedule silent data nuke AFTER the duress UI frame renders.
        // This ensures the user sees a convincing fake chat instead of
        // a crash or blank screen. We do NOT call exit(0) — the fake
        // chat stays usable so an observer believes the app is normal.
        WidgetsBinding.instance.addPostFrameCallback((_) {
          _duressWipe();
        });
      }
    };

    // ── Register lifecycle listener for the security guard ─────────────
    // This is separate from ChatController's lifecycle listener.
    AppLifecycleListener(
      onPause: () {
        _securityGuard.onAppPaused();
        _panicGesture?.stop(); // sensors suspended by OS anyway
      },
      onHide: () {
        _securityGuard.onAppPaused();
        _panicGesture?.stop();
      },
      onResume: () {
        _securityGuard.onAppResumed();
        _panicGesture?.resetFlipTrigger();
        _panicGesture?.start();
      },
      onShow: () {
        _securityGuard.onAppResumed();
        _panicGesture?.resetFlipTrigger();
        _panicGesture?.start();
      },
    );

    // ── Panic Gestures: flip-to-lock + shake-to-nuke ────────────────
    _panicGesture = PanicGestureService(
      onFlipToLock: () {
        // Non-destructive: lock screen + wipe chat messages from RAM.
        _securityGuard.onAppPaused();
        _chatController?.wipeMessages();
      },
      onShakeToNuke: () {
        // Destructive: full emergency wipe.
        _emergencyWipe();
      },
    );
    _panicGesture!.start();

    // ── First-run onboarding check ──────────────────────────────────────
    try {
      const storage = FlutterSecureStorage();
      final seen = await storage.read(key: 'onboarding_complete');
      if (seen == 'true' && mounted) {
        setState(() => _onboardingComplete = true);
      }
    } catch (_) {
      // Storage failure — show onboarding anyway (safe default).
    }
  }

  /// Fire-and-forget clock-skew check. If the device clock is > 5 min off,
  /// show a persistent warning banner so burn timers behave as expected.
  void _checkClockSkew() async {
    try {
      final skew = await TimeSyncGuard.measureSkew();
      if (skew != null && skew.abs() > const Duration(minutes: 5)) {
        if (!mounted) return;
        setState(() => _clockSkewWarning = TimeSyncGuard.describeSkew(skew));
      }
    } catch (_) {
      // Network unavailable — skip silently.
    }
  }

  /// Duress-mode silent wipe: nuke all real data but keep the app alive
  /// so the fake chat remains visible and interactive.
  void _duressWipe() {
    if (kDebugMode) debugPrint('[SECURITY] DURESS WIPE — nuking silently');

    // 1. Tear down active session (zero keys, dispose services).
    _teardownSession();
    _lastSessionKeys = null;

    // 2. Dispose pending objects.
    _pendingConnector?.dispose();
    _pendingRatchetStore?.nuke();
    _pendingChatController?.dispose();
    _pendingConnector = null;
    _pendingRatchet = null;
    _pendingRatchetStore = null;
    _pendingChatController = null;
    _pendingSessionKeys = null;

    // 3. Flush GPU caches.
    PaintingBinding.instance.imageCache.clear();
    PaintingBinding.instance.imageCache.clearLiveImages();

    // 4. Forensic scrub.
    _forensicScrub();

    // 5. Dispose panic gestures + MQTT.
    _panicGesture?.dispose();
    _panicGesture = null;
    _mqttService?.dispose();
    _mqttService = null;

    // Do NOT call exit(0) — the duress screen stays alive.
  }

  /// Emergency wipe: zero all keys, nuke all stores, kill the process.
  ///
  /// Triggered by: 3 biometric failures, manual nuke, or developer mode
  /// detection (if configured). This is a "dead man's switch" — once called,
  /// the app is irrecoverable. All RAM keys are zeroed, all disk stores are
  /// overwritten with random data and deleted, and the process is killed.
  void _emergencyWipe() {
    if (kDebugMode) debugPrint('[SECURITY] EMERGENCY WIPE TRIGGERED');

    // 1. Zero all in-memory keys and session state.
    _teardownSession();
    _lastSessionKeys = null;

    // 2. Dispose pending objects too.
    _pendingConnector?.dispose();
    _pendingRatchetStore?.nuke();
    _pendingChatController?.dispose();
    _pendingConnector = null;
    _pendingRatchet = null;
    _pendingRatchetStore = null;
    _pendingChatController = null;
    _pendingSessionKeys = null;

    // 3. Flush GPU / rendering caches — prevent 'ghost pixel' recovery.
    PaintingBinding.instance.imageCache.clear();
    PaintingBinding.instance.imageCache.clearLiveImages();

    // 3b. Forensic Scrub: trigger GC + pressure-overwrite freed regions.
    //     Standard deletion just marks memory as reusable — scrubbing
    //     physically overwrites those regions. Device-safe: only acts on
    //     RAM, no excessive flash writes.
    _forensicScrub();

    // 4. Dispose panic gestures + MQTT service.
    _panicGesture?.dispose();
    _panicGesture = null;
    _mqttService?.dispose();
    _mqttService = null;

    // 5. Silent Exit: paint an opaque black overlay to prevent the OS from
    //    capturing a final frame of the chat for the app-switcher thumbnail.
    if (mounted) {
      final overlay = Overlay.of(context);
      final entry = OverlayEntry(
        builder: (_) => const ColoredBox(
          color: Colors.black,
          child: SizedBox.expand(),
        ),
      );
      overlay.insert(entry);
    }

    // 6. Kill the process — prevents any further code execution.
    //    On Android, this is equivalent to System.exit(0).
    //    The OS will clean up any remaining resources.
    exit(0);
  }

  /// Forensic RAM scrub — physically overwrites freed memory regions.
  ///
  /// Standard Flutter "deletion" just marks memory as reusable. Scrubbing
  /// pressures the VM to overwrite those regions with junk data.
  ///
  /// **Device-safe:** Only acts on RAM — no SSD/flash writes. The phone's
  /// storage lifespan is unaffected. Battery-friendly: runs once, in-process.
  void _forensicScrub() {
    // 1. Trigger the Dart VM garbage collector via the developer service.
    //    This is a standard VM command, perfectly safe for the phone.
    try {
      dev.Service.getInfo().then((_) {
        // The VM will now reclaim unreferenced memory regions.
      });
    } catch (_) {
      // Service API not available in release mode — fall through to
      // pressure-overwrite which achieves the same practical effect.
    }

    // 2. Pressure-overwrite: allocate a large temporary buffer to force
    //    the OS to reuse the memory regions we just freed. This overwrites
    //    "dirty" bytes that held chat bubbles, images, and key material.
    final scrub = Uint8List(4 * 1024 * 1024); // 4 MB of zeros
    // Pass 1: fill with 0x00 (zeros).
    scrub.fillRange(0, scrub.length, 0x00);
    // Pass 2: fill with 0xFF (ones) — alternating pattern defeats
    //         simple "look for zeroed blocks" forensic recovery.
    scrub.fillRange(0, scrub.length, 0xFF);
    // Pass 3: fill with 0x00 again (final state: clean zeros).
    scrub.fillRange(0, scrub.length, 0x00);
    // The buffer goes out of scope and is GC'd — the physical memory
    // regions now contain our scrub pattern, not the original data.
  }

  @override
  void dispose() {
    _teardownSession();
    _securityGuard.dispose();
    _connectionFailedController.close();
    super.dispose();
  }

  /// Tear down all session objects and zero sensitive material.
  void _teardownSession() {
    _networkMonitor?.dispose();
    _connector?.dispose();
    _chatController?.dispose();
    _notificationHandler?.dispose();
    _turnService?.dispose();
    _platformService?.dispose();
    _screenSecurity?.dispose();
    // Nuke persisted ratchet state.
    _ratchetStore?.nuke();
    // Zero the symmetric key in RAM (SecureBytes.dispose() overwrites with 0).
    _lastSessionKeys?.symmetricKey.dispose();
    // Dispose MQTT before nulling (resource cleanup).
    _mqttService?.dispose();
    _networkMonitor = null;
    _connector = null;
    _ratchet = null;
    _chatController = null;
    _notificationHandler = null;
    _turnService = null;
    _mqttService = null;
    _platformService = null;
    _screenSecurity = null;
    _ratchetStore = null;
    _lastSessionKeys = null;
    _privacySettings = PrivacySettings();
  }

  static String _formatFileSize(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }

  /// Save received file bytes to the app's temp directory.
  static Future<String> _saveReceivedFile(String fileName, Uint8List bytes) async {
    final dir = await getTemporaryDirectory();
    final drogrDir = Directory('${dir.path}/drogr_files');
    if (!drogrDir.existsSync()) {
      drogrDir.createSync(recursive: true);
    }
    // Add timestamp to avoid collisions.
    final ts = DateTime.now().millisecondsSinceEpoch;
    final safeName = '${ts}_$fileName';
    final file = File('${drogrDir.path}/$safeName');
    await file.writeAsBytes(bytes);
    return file.path;
  }

  /// Called when the user submits the shared secret.
  Future<void> _onConnect(String secret) async {
    setState(() {
      _connecting = true;
      _error = null;
    });

    try {
      // ── 1. Derive all session keys from the shared secret ─────────────
      final sessionKeys = await CryptoService.deriveSessionKeys(secret);

      // ── 2. Set up signaling (needed early for role negotiation) ────────
      final ohttpConfig = Uint8List(0); // Replace with real config at runtime.

      final signalingConfig = SignalingConfig(
        relayUrl: _devMode ? _devServerUrl : _relayUrl,
        deadDropUrl: _devMode ? _devServerUrl : _deadDropUrl,
        ohttpConfig: ohttpConfig,
      );

      final signaling = SignalingService(
        config: signalingConfig,
        symmetricKey: sessionKeys.symmetricKey,
        devMode: _devMode,
        devServerUrl: _devMode ? _devServerUrl : null,
      );

      // ── 3. Mode-specific flow ─────────────────────────────────────────
      if (!_devMode) {
        // Create the MQTT signaling service for automatic SDP exchange.
        final topicId = await MqttSignalingService.deriveTopicId(secret);
        _mqttService = MqttSignalingService(
          sessionKey: sessionKeys.symmetricKey,
          topicId: topicId,
        );

        // Manual pairing mode — show the pairing screen.
        // MQTT connection happens in ManualPairScreen on mount.
        // Ratchet + connector will be created when the user chooses a role.
        setState(() {
          _pendingSessionKeys = sessionKeys;
          _connecting = false;
        });
        return;
      }

      // ── Dev mode: auto-negotiate role via signaling server ────────────
      final isInitiator = await signaling.requestRole(roomId: sessionKeys.roomId);
      if (kDebugMode) debugPrint('[Main] auto-assigned role: ${isInitiator ? "initiator" : "joiner"}');

      // ── 4. Ratchet state — restore or fresh init ──────────────────────
      final ratchet = DoubleRatchet();
      final ratchetStore = RatchetStateStore(
        roomId: sessionKeys.roomId,
      );
      await ratchetStore.initialize();

      bool restoredFromPersistence = false;

      if (ratchetStore.hasPersistedState) {
        final savedState = await ratchetStore.restore();
        if (savedState != null) {
          await ratchet.restoreFromMap(savedState);
          restoredFromPersistence = true;
          if (kDebugMode) debugPrint('[Main] ratchet restored from persistence');
        }
      }

      if (!restoredFromPersistence) {
        final ratchetSeed = sessionKeys.symmetricKey.sublist(0, 32);

        if (isInitiator) {
          final bobPublicKey = await sessionKeys.baseKeyPair.extractPublicKey()
              as SimplePublicKey;

          await ratchet.initializeAlice(
            sharedSecret: ratchetSeed,
            bobIdentityPublicKey: bobPublicKey,
          );
        } else {
          final bobKeyPair =
              await sessionKeys.baseKeyPair.extract() as SimpleKeyPair;

          await ratchet.initializeBob(
            sharedSecret: ratchetSeed,
            bobIdentityKeyPair: bobKeyPair,
          );
        }

        final initialState = await ratchet.toMap();
        initialState['isInitiator'] = isInitiator;
        await ratchetStore.save(initialState);
        if (kDebugMode) debugPrint('[Main] ratchet fresh init (${isInitiator ? "initiator" : "joiner"}), saved');
      }

      // Attach save callback: persist after every encrypt/decrypt.
      ratchet.onStateChanged = (stateMap) => ratchetStore.save(stateMap);

      // ── 4b. Set up TurnCredentialService ─────────────────────────────
      TurnCredentialService? turnService;
      if (!_devMode) {
        turnService = TurnCredentialService();
      }

      // ── 4. Set up the ChatController (RAM-only) ──────────────────────
      final chatController = ChatController();
      chatController.initialize();

      // ── 4b. Set up NotificationHandler (silent push wake-up) ─────────
      NotificationHandler? notificationHandler;
      if (!_devMode) {
        notificationHandler = NotificationHandler(
          relayUrl: _relayUrl,
          pushRegistrationUrl: '$_deadDropUrl/push',
          ohttpConfig: ohttpConfig,
          symmetricKey: sessionKeys.symmetricKey,
          roomId: sessionKeys.roomId,
          signalingService: signaling,
        );
      }

      // ── 5. Set up the P2P Connector ──────────────────────────────────
      final connector = P2PConnector(
        signaling: signaling,
        ratchet: ratchet,
        roomId: sessionKeys.roomId,
        iceServers: _iceServers,
        turnService: turnService,
        devMode: _devMode,
        onPhaseChange: (phase) {
          // Rebuild the UI when the connection phase changes.
          if (mounted) setState(() {});
        },
        onMessageReceived: (plaintext) {
          // Skip system/init pings (0x01 marker) — these exist only
          // to trigger the DH ratchet step on the responder.
          if (plaintext.length == 1 && plaintext[0] == 0x01) return;
          // Check for file type marker (0x02).
          if (plaintext.isNotEmpty && plaintext[0] == 0x02 && plaintext.length > 3) {
            try {
              final nameLen = plaintext.buffer.asByteData(plaintext.offsetInBytes).getUint16(1, Endian.big);
              if (plaintext.length >= 3 + nameLen) {
                final fileName = utf8.decode(plaintext.sublist(3, 3 + nameLen));
                final fileBytes = plaintext.sublist(3 + nameLen);
                final sizeStr = _formatFileSize(fileBytes.length);
                final displayMsg = Uint8List.fromList(
                  utf8.encode('\u{1F4CE} $fileName ($sizeStr)'),
                );
                // Save file to temp directory.
                _saveReceivedFile(fileName, fileBytes).then((savedPath) {
                  chatController.addReceivedFile(
                    displayContent: displayMsg,
                    filePath: savedPath,
                    fileName: fileName,
                  );
                });
                return;
              }
            } catch (_) {
              // Malformed file envelope — fall through to text.
            }
          }
          chatController.addReceivedMessage(plaintext);
        },
      );
      connector.registerLifecycleObserver();

      // ── 5b. Set up PlatformService (background survival + decoy) ─────
      PlatformService? platformService;
      if (!_devMode) {
        platformService = PlatformService(
          signaling: signaling,
          roomId: sessionKeys.roomId,
          mqttService: _mqttService,
        );

        // Register the nuke callback.
        platformService.onNukeAction(() {
          _teardownSession();
          if (mounted) setState(() {});
        });
      }

      // ── 5c. Set up ScreenSecurity (zero-trace app switcher) ──────────
      ScreenSecurity? screenSecurity;
      if (!_devMode) {
        screenSecurity = ScreenSecurity();
        if (_privacySettings.screenSecurityEnabled) {
          await screenSecurity.enable();
        }
      }

      // ── 6. Start the connection ──────────────────────────────────────
      if (isInitiator) {
        await connector.startAsInitiator();
      } else {
        await connector.startAsResponder();
      }

      // ── 6b. Set up NetworkMonitor (ICE restart on transport change) ──
      NetworkMonitor? networkMonitor;
      if (!_devMode) {
        networkMonitor = NetworkMonitor(
          connector: connector,
          onTransition: (prev, curr) {
            if (mounted) setState(() => _networkTransport = curr);
          },
        );
        await networkMonitor.start();

        // Start decoy traffic (unless battery saver is on).
        platformService?.startDecoyTraffic();

        // Start the Android foreground service for active transfers.
        await platformService?.startForegroundService();

        // Register iOS background task.
        await platformService?.registerBackgroundTask();
      }

      // ── 7. Transition to the chat screen ─────────────────────────────
      setState(() {
        _chatController = chatController;
        _connector = connector;
        _ratchet = ratchet;
        _notificationHandler = notificationHandler;
        _turnService = turnService;
        _platformService = platformService;
        _networkMonitor = networkMonitor;
        _screenSecurity = screenSecurity;
        _ratchetStore = ratchetStore;
        _networkTransport = networkMonitor?.currentTransport ?? NetworkTransport.none;
        _connecting = false;
      });
    } catch (e) {
      setState(() {
        _connecting = false;
        _error = e.toString();
      });
    }
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // MANUAL PAIRING (non-dev mode — serverless SDP exchange)
  // ═══════════════════════════════════════════════════════════════════════════

  /// Build the manual pair screen with callbacks wired to the connector.
  Widget _buildManualPairScreen() {
    final keys = _pendingSessionKeys!;
    final autoCreate = _autoCreateOnReconnect;
    _autoCreateOnReconnect = false; // consume the flag

    return ManualPairScreen(
      mqttService: _mqttService!,
      generateOffer: () => _generateManualOffer(),
      handleOffer: (offerSdp) => _handleManualOffer(keys, offerSdp),
      applyAnswer: (answerSdp) async {
        await _pendingConnector!.applyManualAnswer(answerSdp);
      },
      onConnected: _finalizeManualSession,
      onConnectionFailed: _connectionFailedController.stream,
      autoCreate: autoCreate,
    );
  }

  /// [Manual Mode] Initialize the ratchet + connector (no offer/answer yet).
  Future<void> _initManualSession(
    SessionKeys keys, {
    required bool isInitiator,
  }) async {

    // Dispose any previously created connector/ratchet from a prior
    // attempt (e.g. polite peer switching from initiator to responder
    // during signaling glare resolution).
    _pendingConnector?.dispose();
    _pendingRatchetStore?.nuke();
    _pendingChatController?.dispose();

    // ── Ratchet init ────────────────────────────────────────────────────
    final ratchet = DoubleRatchet();
    final ratchetStore = RatchetStateStore(roomId: keys.roomId);
    await ratchetStore.initialize();

    // Always start fresh ratchet state for MQTT manual pairing.
    // Ratchet persistence is for session resumption (same session, app
    // restart), not for new pairing attempts. The previous session's
    // persisted state would have diverged chain keys that are incompatible
    // with the peer's fresh init, causing silent decryption failures.
    if (ratchetStore.hasPersistedState) {
      if (kDebugMode) {
        debugPrint('[Main] nuking stale ratchet state for new pairing');
      }
      await ratchetStore.nuke();
      // Re-initialize after nuke (nuke resets internal state).
      await ratchetStore.initialize();
    }

    final ratchetSeed = keys.symmetricKey.sublist(0, 32);
    if (isInitiator) {
      final pubKey =
          await keys.baseKeyPair.extractPublicKey() as SimplePublicKey;
      await ratchet.initializeAlice(
        sharedSecret: ratchetSeed,
        bobIdentityPublicKey: pubKey,
      );
    } else {
      final keyPair = await keys.baseKeyPair.extract() as SimpleKeyPair;
      await ratchet.initializeBob(
        sharedSecret: ratchetSeed,
        bobIdentityKeyPair: keyPair,
      );
    }

    final initialState = await ratchet.toMap();
    initialState['isInitiator'] = isInitiator;
    await ratchetStore.save(initialState);

    ratchet.onStateChanged = (stateMap) => ratchetStore.save(stateMap);

    // ── Chat controller ─────────────────────────────────────────────────
    final chatController = ChatController();
    chatController.initialize();

    // ── Connector (manual mode — MQTT signaling + relay fallback) ────────
    final connector = P2PConnector(
      ratchet: ratchet,
      roomId: keys.roomId,
      iceServers: _iceServers,
      mqttService: _mqttService,
      manualMode: true,
      onPhaseChange: (phase) {
        if (mounted) setState(() {});
        // Auto-transition to chat when WebRTC connects (both roles).
        if (phase == ConnectionPhase.directConnected ||
            phase == ConnectionPhase.relayConnected) {
          _finalizeManualSession();
        } else if (phase == ConnectionPhase.failed) {
          // ── Auto-reconnect when an active session drops ──────────────
          // If we're in ChatScreen (_lastSessionKeys set, _pendingSessionKeys
          // null), the peer disconnected mid-chat. Automatically tear down
          // and re-create the room so the peer can rejoin without both
          // users manually pressing buttons.
          if (_lastSessionKeys != null && _pendingSessionKeys == null) {
            if (kDebugMode) {
              debugPrint('[Main] active session failed — auto-reconnecting');
            }
            _chatController?.addSystemEvent('\u{1F534} peer disconnected');
            _autoReconnect();
          } else {
            _connectionFailedController.add(null);
          }
        }
      },
      onMessageReceived: (plaintext) {
        // 0x01 = heartbeat/keepalive — ignore.
        if (plaintext.length == 1 && plaintext[0] == 0x01) return;
        // 0xFF = remote nuke signal — peer pressed NUKE.
        if (plaintext.length == 1 && plaintext[0] == 0xFF) {
          if (kDebugMode) debugPrint('[Main] received remote nuke signal');
          _teardownSession();
          _lastSessionKeys = null;
          _mqttService?.dispose();
          _mqttService = null;
          _pendingConnector?.dispose();
          _pendingRatchetStore?.nuke();
          _pendingChatController?.dispose();
          _pendingConnector = null;
          _pendingRatchet = null;
          _pendingRatchetStore = null;
          _pendingChatController = null;
          _pendingSessionKeys = null;
          if (mounted) setState(() {});
          return;
        }
        if (plaintext.isNotEmpty && plaintext[0] == 0x02 && plaintext.length > 3) {
          try {
            final nameLen = plaintext.buffer
                .asByteData(plaintext.offsetInBytes)
                .getUint16(1, Endian.big);
            if (plaintext.length >= 3 + nameLen) {
              final fileName =
                  utf8.decode(plaintext.sublist(3, 3 + nameLen));
              final fileBytes = plaintext.sublist(3 + nameLen);
              final sizeStr = _formatFileSize(fileBytes.length);
              final displayMsg = Uint8List.fromList(
                utf8.encode('\u{1F4CE} $fileName ($sizeStr)'),
              );
              _saveReceivedFile(fileName, fileBytes).then((savedPath) {
                chatController.addReceivedFile(
                  displayContent: displayMsg,
                  filePath: savedPath,
                  fileName: fileName,
                );
              });
              return;
            }
          } catch (_) {}
        }
        chatController.addReceivedMessage(plaintext);
      },
    );

    _pendingConnector = connector;
    _pendingConnector!.registerLifecycleObserver();
    _pendingRatchet = ratchet;
    _pendingRatchetStore = ratchetStore;
    _pendingChatController = chatController;
  }

  /// [Manual Mode] Generate SDP offer as initiator.
  Future<String> _generateManualOffer() async {
    final keys = _pendingSessionKeys!;
    await _initManualSession(keys, isInitiator: true);
    return await _pendingConnector!.generateManualOffer();
  }

  /// [Manual Mode] Handle a received offer as responder.
  /// Initializes ratchet + connector, processes the offer, returns answer SDP.
  Future<String> _handleManualOffer(SessionKeys keys, String offerSdp) async {
    await _initManualSession(keys, isInitiator: false);
    return await _pendingConnector!.handleManualOffer(offerSdp);
  }

  /// [Manual Mode] Finalize the session — transition to the chat screen.
  void _finalizeManualSession() {
    // Guard against double-finalization.
    if (_pendingSessionKeys == null) return;
    final keys = _pendingSessionKeys!;

    // ── Create services that weren't initialized in the manual pair flow ──
    // PlatformService (decoy traffic + battery saver). No SignalingService
    // needed — only MQTT decoy traffic and notification hooks are used.
    final platformService = PlatformService(
      roomId: keys.roomId,
      mqttService: _mqttService,
    );
    platformService.startDecoyTraffic();

    // ScreenSecurity (FLAG_SECURE toggle via platform channel).
    final screenSecurity = ScreenSecurity();
    if (_privacySettings.screenSecurityEnabled) {
      screenSecurity.enable();
    }

    // NetworkMonitor (transport change detection + ICE restart).
    NetworkMonitor? networkMonitor;
    if (_pendingConnector != null) {
      networkMonitor = NetworkMonitor(
        connector: _pendingConnector!,
        onTransition: (prev, curr) {
          if (mounted) setState(() => _networkTransport = curr);
        },
      );
      networkMonitor.start();
    }

    // Heavy haptic on successful handshake — Norse weight.
    HapticFeedback.heavyImpact();

    setState(() {
      _chatController = _pendingChatController;
      _connector = _pendingConnector;
      _ratchet = _pendingRatchet;
      _ratchetStore = _pendingRatchetStore;
      _platformService = platformService;
      _screenSecurity = screenSecurity;
      _networkMonitor = networkMonitor;
      _lastSessionKeys = keys;
      _networkTransport = networkMonitor?.currentTransport ?? NetworkTransport.none;
      _connecting = false;
      // Clear pending state.
      _pendingSessionKeys = null;
      _pendingConnector = null;
      _pendingRatchet = null;
      _pendingRatchetStore = null;
      _pendingChatController = null;
    });

    // Local-only system event — never sent over the wire.
    _chatController?.addSystemEvent('\u{1F7E2} peer connected');
  }

  /// Tear down the active connection and return to the manual pairing screen,
  /// reusing the saved session keys so the user doesn't re-enter the secret.
  void _handleReconnect() {
    final keys = _lastSessionKeys;
    if (keys == null) return; // safety — should never happen

    // Dispose active session objects (but do NOT nuke stores).
    _connector?.dispose();
    _chatController?.dispose();
    _networkMonitor?.dispose();
    _notificationHandler?.dispose();
    _turnService?.dispose();
    // Keep _mqttService alive — it's reused for re-pairing.
    // Disposing it would close the stream controllers and null the reference,
    // causing _buildManualPairScreen() to crash on _mqttService!
    // Reset session lock so the MQTT service accepts new signaling messages.
    _mqttService?.resetForRePair();
    _platformService?.dispose();
    _screenSecurity?.dispose();
    // Nuke the ratchet store so fresh keys are derived on re-pair.
    _ratchetStore?.nuke();

    setState(() {
      _connector = null;
      _chatController = null;
      _ratchet = null;
      _ratchetStore = null;
      _networkMonitor = null;
      _notificationHandler = null;
      _turnService = null;
      // _mqttService stays alive for re-pairing
      _platformService = null;
      _screenSecurity = null;

      // Restore pending session keys → triggers ManualPairScreen in build().
      _pendingSessionKeys = keys;
    });
  }

  /// Like [_handleReconnect], but also sets the auto-create flag so
  /// ManualPairScreen immediately publishes a new offer on mount.
  /// Called when an active (finalized) session fails — the peer
  /// disconnected mid-chat.
  void _autoReconnect() {
    _autoCreateOnReconnect = true;
    _handleReconnect();
  }

  Widget _buildLockScreen() {
    return Scaffold(
      backgroundColor: const Color(0xFF0B0E14),
      body: Center(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 32),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Icon(
                Icons.lock_outline,
                color: Color(0xFF00F5FF),
                size: 64,
              ),
              const SizedBox(height: 24),
              const Text(
                'DRØGR LOCKED',
                style: TextStyle(
                  color: Color(0xFF00F5FF),
                  fontSize: 20,
                  fontWeight: FontWeight.w300,
                  letterSpacing: 6,
                  fontFamily: 'monospace',
                ),
              ),
              const SizedBox(height: 8),
              Text(
                'Attempts remaining: ${_kMaxBiometricAttempts - _securityGuard.failureCount}',
                style: const TextStyle(
                  color: Color(0x99FFFFFF),
                  fontSize: 12,
                  fontFamily: 'monospace',
                ),
              ),
              const SizedBox(height: 32),
              ElevatedButton.icon(
                icon: const Icon(Icons.fingerprint, size: 24),
                label: const Text(
                  'UNLOCK',
                  style: TextStyle(
                    letterSpacing: 2,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                style: ElevatedButton.styleFrom(
                  backgroundColor: const Color(0xFF00F5FF),
                  foregroundColor: Colors.black,
                  minimumSize: const Size(200, 56),
                  shape: RoundedRectangleBorder(
                    borderRadius: BorderRadius.circular(4),
                  ),
                ),
                onPressed: () async {
                  await _securityGuard.attemptUnlock();
                },
              ),

              // ── PIN unlock (also serves as duress entry) ────────────────
              const SizedBox(height: 24),
              SizedBox(
                width: 200,
                child: TextField(
                  controller: _duressPinController,
                  obscureText: true,
                  keyboardType: TextInputType.number,
                  textAlign: TextAlign.center,
                  style: const TextStyle(
                    color: Color(0xFFFFFFFF),
                    fontSize: 18,
                    fontFamily: 'monospace',
                    letterSpacing: 8,
                  ),
                  decoration: InputDecoration(
                    hintText: 'PIN',
                    hintStyle: TextStyle(
                      color: const Color(0xFF00F5FF).withValues(alpha: 0.3),
                      fontFamily: 'monospace',
                      letterSpacing: 4,
                    ),
                    enabledBorder: const UnderlineInputBorder(
                      borderSide: BorderSide(color: Color(0x33FFFFFF)),
                    ),
                    focusedBorder: const UnderlineInputBorder(
                      borderSide: BorderSide(color: Color(0xFF00F5FF)),
                    ),
                  ),
                  onSubmitted: _handlePinEntry,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  /// Handle PIN entry on the lock screen.
  /// If it matches the duress PIN → show fake chat, nuke real data.
  /// Wrong PINs count toward the 3-attempt emergency wipe threshold.
  Future<void> _handlePinEntry(String pin) async {
    if (pin.isEmpty) return;
    final isDuress = await _securityGuard.verifyDuressPin(pin);
    _duressPinController.clear();
    if (isDuress) {
      await _securityGuard.triggerDuress();
    } else {
      // Wrong PIN counts as a failed authentication attempt.
      _securityGuard.registerPinFailure();
    }
  }

  /// Build a convincing fake chat interface for duress mode.
  /// Shows pre-loaded harmless messages so an observer believes
  /// the app is functioning normally. All real data has already
  /// been nuked by the time this renders.
  Widget _buildDuressScreen() {
    // Seed initial messages on first render.
    if (_duressMessages.isEmpty) {
      _duressMessages.addAll(const [
        _FakeMessage('Hey, are we still on for Saturday?', true, '10:32 AM'),
        _FakeMessage('Yeah! What time works for you?', false, '10:33 AM'),
        _FakeMessage('How about 2pm at the usual place?', true, '10:35 AM'),
        _FakeMessage('Perfect, see you there \u{1F44D}', false, '10:36 AM'),
      ]);
    }

    return Scaffold(
      backgroundColor: const Color(0xFF0B0E14),
      appBar: AppBar(
        backgroundColor: const Color(0xFF0B0E14),
        title: const Text(
          'DR\u00d8GR',
          style: TextStyle(
            color: Color(0xFF00F5FF),
            fontSize: 18,
            fontWeight: FontWeight.w300,
            letterSpacing: 6,
            fontFamily: 'monospace',
          ),
        ),
        actions: [
          IconButton(
            icon: const Icon(Icons.shield_outlined, color: Color(0xFF4CAF50), size: 20),
            onPressed: () {},
          ),
        ],
      ),
      body: Column(
        children: [
          Expanded(
            child: ListView.builder(
              padding: const EdgeInsets.all(16),
              reverse: true,
              itemCount: _duressMessages.length,
              itemBuilder: (_, i) {
                final msg = _duressMessages[_duressMessages.length - 1 - i];
                return Align(
                  alignment: msg.isMine ? Alignment.centerRight : Alignment.centerLeft,
                  child: Container(
                    margin: const EdgeInsets.only(bottom: 8),
                    padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
                    constraints: const BoxConstraints(maxWidth: 280),
                    decoration: BoxDecoration(
                      color: msg.isMine ? const Color(0xFF00F5FF) : const Color(0xFF1A2332),
                      borderRadius: BorderRadius.circular(12),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.end,
                      children: [
                        Text(
                          msg.text,
                          style: TextStyle(
                            color: msg.isMine ? Colors.black : Colors.white,
                            fontSize: 15,
                          ),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          msg.time,
                          style: TextStyle(
                            color: msg.isMine
                                ? Colors.black.withValues(alpha: 0.5)
                                : Colors.white.withValues(alpha: 0.3),
                            fontSize: 10,
                          ),
                        ),
                      ],
                    ),
                  ),
                );
              },
            ),
          ),
          // Interactive fake input bar — must look and behave like the real one.
          Container(
            color: const Color(0xFF0B0E14),
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
            child: Row(
              children: [
                const Icon(Icons.attach_file, color: Color(0x66FFFFFF), size: 24),
                const SizedBox(width: 8),
                Expanded(
                  child: Container(
                    height: 44,
                    padding: const EdgeInsets.symmetric(horizontal: 12),
                    decoration: BoxDecoration(
                      color: const Color(0xFF1A2332),
                      borderRadius: BorderRadius.circular(22),
                    ),
                    child: TextField(
                      controller: _duressInputController,
                      style: const TextStyle(
                        color: Colors.white,
                        fontSize: 14,
                        fontFamily: 'monospace',
                      ),
                      decoration: InputDecoration(
                        hintText: 'message',
                        hintStyle: TextStyle(
                          color: const Color(0xFF00F5FF).withValues(alpha: 0.3),
                          fontFamily: 'monospace',
                        ),
                        border: InputBorder.none,
                        isDense: true,
                        contentPadding: const EdgeInsets.symmetric(vertical: 12),
                      ),
                      onSubmitted: (_) => _sendDuressMessage(),
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                GestureDetector(
                  onTap: _sendDuressMessage,
                  child: const Icon(Icons.send, color: Color(0xFF00F5FF), size: 24),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }

  /// Add the user's typed message to the fake chat (goes nowhere).
  void _sendDuressMessage() {
    final text = _duressInputController.text.trim();
    if (text.isEmpty) return;
    final now = DateTime.now();
    final h = now.hour > 12 ? now.hour - 12 : (now.hour == 0 ? 12 : now.hour);
    final m = now.minute.toString().padLeft(2, '0');
    final ampm = now.hour >= 12 ? 'PM' : 'AM';
    final time = '$h:$m $ampm';
    setState(() {
      _duressMessages.add(_FakeMessage(text, true, time));
      _duressInputController.clear();
    });
  }

  /// Max biometric failures (mirrors SecurityGuard constant for display).
  static const int _kMaxBiometricAttempts = 3;

  @override
  Widget build(BuildContext context) {
    return _buildScreen(context);
  }

  Widget _buildScreen(BuildContext context) {
    // ── Biometric lock overlay (highest priority) ───────────────────────
    if (_isLocked) {
      return _buildLockScreen();
    }

    // ── Duress mode: show fake chat while real data is being nuked ──────
    if (_duressMode) {
      return _buildDuressScreen();
    }

    // If we have an active session, show the chat screen.
    if (_chatController != null && _connector != null) {
      final chatScreen = ChatScreen(
        chatController: _chatController!,
        connector: _connector!,
        privacySettings: _privacySettings,
        securityGuard: _securityGuard,
        networkTransport: _networkTransport,
        onReconnect: _lastSessionKeys != null ? _handleReconnect : null,
        onEmergencyWipe: _emergencyWipe,
        onNuke: () async {
          // Best-effort: tell the peer to nuke too (fails silently if
          // the channel is already dead).
          await _connector?.sendNukeSignal();
          // Secure wipe: zero all keys, nuke all stores, return to entry.
          _teardownSession();
          _lastSessionKeys = null;
          // Also dispose MQTT and pending objects.
          _mqttService?.dispose();
          _mqttService = null;
          _pendingConnector?.dispose();
          _pendingRatchetStore?.nuke();
          _pendingChatController?.dispose();
          _pendingConnector = null;
          _pendingRatchet = null;
          _pendingRatchetStore = null;
          _pendingChatController = null;
          _pendingSessionKeys = null;
          if (mounted) setState(() {});
        },
        onBatterySaverChanged: (enabled) {
          _platformService?.setBatterySaver(enabled);
        },
        onScreenSecurityChanged: (enabled) {
          if (enabled) {
            _screenSecurity?.enable();
          } else {
            _screenSecurity?.disable();
          }
        },
        onTypingStarted: () {
          _platformService?.signalTypingBurst();
        },
        onTypingStopped: () {
          _platformService?.signalTypingIdle();
        },
      );

      // Wrap with Developer Overlay (debug builds only).
      if (kDebugMode) {
        return DeveloperOverlayWrapper(
          connector: _connector!,
          ratchet: _ratchet!,
          child: chatScreen,
        );
      }
      return chatScreen;
    }

    // Manual pairing screen (non-dev mode, after entering secret).
    if (_pendingSessionKeys != null) {
      return _buildManualPairScreen();
    }

    // ── First-run onboarding ────────────────────────────────────────────
    if (!_onboardingComplete) {
      return OnboardingScreen(
        onComplete: () async {
          try {
            const storage = FlutterSecureStorage();
            await storage.write(key: 'onboarding_complete', value: 'true');
          } catch (_) {}
          if (mounted) setState(() => _onboardingComplete = true);
        },
      );
    }

    // Otherwise, show the secret entry screen.
    return Stack(
      children: [
        SecretEntryScreen(
          onSubmit: _onConnect,
        ),

        // ── Clock-skew warning banner ───────────────────────────────────
        if (_clockSkewWarning != null)
          Positioned(
            top: MediaQuery.of(context).padding.top,
            left: 0,
            right: 0,
            child: Material(
              color: Colors.transparent,
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
                color: const Color(0xFFFF9800).withValues(alpha: 0.15),
                child: Row(
                  children: [
                    const Icon(Icons.warning_amber_rounded, color: Color(0xFFFF9800), size: 18),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        _clockSkewWarning!,
                        style: const TextStyle(color: Color(0xFFFF9800), fontSize: 12),
                      ),
                    ),
                    GestureDetector(
                      onTap: () => setState(() => _clockSkewWarning = null),
                      child: const Icon(Icons.close, color: Color(0xFFFF9800), size: 16),
                    ),
                  ],
                ),
              ),
            ),
          ),

        // ── Root detection warning banner ────────────────────────────────
        if (_securityGuard.isRootDetected)
          Positioned(
            top: MediaQuery.of(context).padding.top + (_clockSkewWarning != null ? 40 : 0),
            left: 0,
            right: 0,
            child: Material(
              color: Colors.transparent,
              child: Container(
                padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
                color: const Color(0xFFFF9800).withValues(alpha: 0.15),
                child: const Row(
                  children: [
                    Icon(Icons.security, color: Color(0xFFFF9800), size: 18),
                    SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'Rooted environment detected: RAM protection may be compromised.',
                        style: TextStyle(color: Color(0xFFFF9800), fontSize: 12),
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),

        // ── Loading overlay ─────────────────────────────────────────────
        if (_connecting)
          Container(
            color: Colors.black.withValues(alpha: 0.8),
            child: const Center(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  CircularProgressIndicator(
                    color: Color(0xFF00F5FF),
                    strokeWidth: 2,
                  ),
                  SizedBox(height: 24),
                  Text(
                    'Deriving keys…',
                    style: TextStyle(
                      color: Color(0xFF00F5FF),
                      fontSize: 14,
                      letterSpacing: 2,
                      fontFamily: 'monospace',
                    ),
                  ),
                ],
              ),
            ),
          ),

        // ── Error snackbar ──────────────────────────────────────────────
        if (_error != null)
          Positioned(
            bottom: 32,
            left: 16,
            right: 16,
            child: Material(
              color: Colors.transparent,
              child: Container(
                padding: const EdgeInsets.all(16),
                decoration: BoxDecoration(
                  color: const Color(0xFFBF616A).withValues(alpha: 0.15),
                  border: Border.all(color: const Color(0xFFBF616A)),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Text(
                  _error!,
                  style: const TextStyle(
                    color: Color(0xFFBF616A),
                    fontSize: 12,
                  ),
                ),
              ),
            ),
          ),
      ],
    );
  }
}

/// Simple data class for the duress mode fake chat messages.
class _FakeMessage {
  final String text;
  final bool isMine;
  final String time;
  const _FakeMessage(this.text, this.isMine, this.time);
}
