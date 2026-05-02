// ─────────────────────────────────────────────────────────────────────────────
// DrogrApp — Ephemeral Chat UI (Phase 6: Final Orchestration)
//
// A minimal, high-performance dark chat screen with:
//   • "DRØGR" aesthetic: monospaced secret entry, Polar Night palette.
//   • Privacy settings panel (notification mode, battery saver, screen lock).
//   • Quick "NUKE" action in the app bar.
//   • Connection status indicator with Dart 3 pattern matching.
//   • Shield icon: Yellow = Relay/TURN, Green = Direct P2P.
//
// All state is driven by ChatController's stream — nothing is persisted.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../services/chat_controller.dart';
import '../services/p2p_connector.dart';
import '../services/privacy_settings.dart';
import '../services/network_monitor.dart';
import '../services/security_guard.dart';
import '../utils/metadata_stripper.dart';

// ═════════════════════════════════════════════════════════════════════════════
// DRØGR COLOUR PALETTE
// ═════════════════════════════════════════════════════════════════════════════

/// DRØGR brand colours — Polar Night palette, cold & stealthy.
abstract final class DrogrColors {
  // ── Backgrounds (Polar Night) ────────────────────────────────────────
  static const Color background = Color(0xFF0B0E14);      // Deep Obsidian
  static const Color surface = Color(0xFF1A2332);          // Deep Arctic Blue
  static const Color surfaceVariant = Color(0xFF212D42);   // Arctic Blue lighter
  static const Color inputBar = Color(0xFF0E1219);         // Slightly above bg

  // ── Accent (Glacial Neon / Electric Cyan) ───────────────────────────
  static const Color accent = Color(0xFF00F5FF);
  static const Color accentDim = Color(0xFF009BA8);
  static const Color accentGlow = Color(0x3300F5FF);       // 20% opacity

  // ── Status: Secure (Muted Sage Green — Norse forest) ────────────────
  static const Color green = Color(0xFFA3BE8C);
  static const Color greenDim = Color(0xFF394E31);

  // ── Status: Warning (Amber Gold — ancient runes) ────────────────────
  static const Color warning = Color(0xFFEBCB8B);

  // ── Text ────────────────────────────────────────────────────────────
  static const Color textPrimary = Color(0xFFD8DEE9);      // Snow White
  static const Color textSecondary = Color(0xFF8892A4);     // Frost Gray
  static const Color textMuted = Color(0xFF5E6A7E);         // Polar Mist

  // ── Danger (Frostbite Red) ──────────────────────────────────────────
  static const Color danger = Color(0xFFBF616A);
  static const Color dangerGlow = Color(0x33BF616A);

  // ── Borders ─────────────────────────────────────────────────────────
  static const Color border = Color(0xFF1E2937);
  static const Color borderFocused = Color(0xFF00F5FF);
}

// ═════════════════════════════════════════════════════════════════════════════
// SECRET ENTRY SCREEN
// ═════════════════════════════════════════════════════════════════════════════

class SecretEntryScreen extends StatefulWidget {
  final void Function(String secret) onSubmit;

  const SecretEntryScreen({
    super.key,
    required this.onSubmit,
  });

  @override
  State<SecretEntryScreen> createState() => _SecretEntryScreenState();
}

class _SecretEntryScreenState extends State<SecretEntryScreen> {
  final _controller = TextEditingController();
  Timer? _clipClearTimer;

  @override
  void dispose() {
    _clipClearTimer?.cancel();
    // Zero the text controller's buffer to prevent leaks.
    _controller.clear();
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: DrogrColors.background,
      body: SafeArea(
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 32),
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: [
              // ── Logo / Title ────────────────────────────────────────────
              const Text(
                'DR\u00d8GR',
                style: TextStyle(
                  color: DrogrColors.accent,
                  fontSize: 36,
                  fontWeight: FontWeight.w300,
                  letterSpacing: 12,
                  fontFamily: 'monospace',
                ),
              ),
              const SizedBox(height: 8),
              const Text(
                'Ghost Mailbox · Ephemeral · E2EE',
                style: TextStyle(
                  color: DrogrColors.textMuted,
                  fontSize: 11,
                  letterSpacing: 3,
                  fontFamily: 'monospace',
                ),
              ),
              const SizedBox(height: 64),

              // ── Shared Secret Input (monospaced) ──────────────────────
              TextField(
                controller: _controller,
                autocorrect: false,
                enableSuggestions: false,
                obscureText: true,
                keyboardType: TextInputType.visiblePassword,
                style: const TextStyle(
                  color: DrogrColors.textPrimary,
                  fontSize: 18,
                  fontFamily: 'monospace',
                  letterSpacing: 2,
                ),
                decoration: InputDecoration(
                  hintText: '8+ mixed chars',
                  hintStyle: TextStyle(
                    color: DrogrColors.accent.withValues(alpha: 0.2),
                    fontFamily: 'monospace',
                    letterSpacing: 1,
                  ),
                  helperText: 'Min 8 chars · upper · lower · number · symbol',
                  helperStyle: TextStyle(
                    color: DrogrColors.textMuted.withValues(alpha: 0.6),
                    fontSize: 11,
                    fontFamily: 'monospace',
                  ),
                  enabledBorder: const UnderlineInputBorder(
                    borderSide: BorderSide(color: DrogrColors.border),
                  ),
                  focusedBorder: const UnderlineInputBorder(
                    borderSide: BorderSide(color: DrogrColors.accent),
                  ),
                  prefixIcon: Icon(
                    Icons.lock_outline,
                    color: DrogrColors.accent.withValues(alpha: 0.5),
                    size: 20,
                  ),
                ),
              ),
              const SizedBox(height: 24),

              // ── Connect Button ──────────────────────────────────────────
              SizedBox(
                width: double.infinity,
                height: 52,
                child: ElevatedButton(
                  style: ElevatedButton.styleFrom(
                    backgroundColor: DrogrColors.accent,
                    foregroundColor: Colors.black,
                    shape: RoundedRectangleBorder(
                      borderRadius: BorderRadius.circular(4),
                    ),
                  ),
                  onPressed: () {
                    final secret = _controller.text.trim();
                    final missing = <String>[];
                    if (secret.length < 8) missing.add('8+ characters');
                    if (!secret.contains(RegExp(r'[a-z]'))) missing.add('lowercase');
                    if (!secret.contains(RegExp(r'[A-Z]'))) missing.add('uppercase');
                    if (!secret.contains(RegExp(r'[0-9]'))) missing.add('number');
                    if (!secret.contains(RegExp(r'[^a-zA-Z0-9]'))) missing.add('special char');

                    if (missing.isEmpty) {
                      widget.onSubmit(secret);
                      // Clear the text field immediately.
                      _controller.clear();
                      // Auto-clear clipboard after 15s in case the user
                      // pasted the secret from another app.
                      _clipClearTimer?.cancel();
                      _clipClearTimer = Timer(const Duration(seconds: 15), () {
                        Clipboard.setData(const ClipboardData(text: ''));
                      });
                    } else {
                      ScaffoldMessenger.of(context).showSnackBar(
                        SnackBar(
                          content: Text('Missing: ${missing.join(', ')}'),
                          backgroundColor: DrogrColors.danger,
                          duration: const Duration(seconds: 3),
                        ),
                      );
                    }
                  },
                  child: const Text(
                    'CONNECT',
                    style: TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.w600,
                      letterSpacing: 4,
                    ),
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// CHAT SCREEN
// ═════════════════════════════════════════════════════════════════════════════

class ChatScreen extends StatefulWidget {
  final ChatController chatController;
  final P2PConnector connector;
  final PrivacySettings privacySettings;
  final SecurityGuard? securityGuard;
  final VoidCallback? onNuke;
  final VoidCallback? onEmergencyWipe;
  final VoidCallback? onReconnect;
  final void Function(bool enabled)? onBatterySaverChanged;
  final void Function(bool enabled)? onScreenSecurityChanged;
  final VoidCallback? onTypingStarted;
  final VoidCallback? onTypingStopped;
  final NetworkTransport? networkTransport;

  const ChatScreen({
    super.key,
    required this.chatController,
    required this.connector,
    required this.privacySettings,
    this.securityGuard,
    this.onNuke,
    this.onEmergencyWipe,
    this.onReconnect,
    this.onBatterySaverChanged,
    this.onScreenSecurityChanged,
    this.onTypingStarted,
    this.onTypingStopped,
    this.networkTransport,
  });

  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen> {
  final _inputController = TextEditingController();
  final _scrollController = ScrollController();
  bool _nukeInProgress = false;

  // Triple-tap emergency wipe tracking (zone next to shield icon).
  int _tripTapCount = 0;
  DateTime? _tripTapLast;

  @override
  void dispose() {
    _inputController.dispose();
    _scrollController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: DrogrColors.background,
      appBar: AppBar(
        backgroundColor: DrogrColors.surface,
        elevation: 0,
        title: _PulsingDrogrLogo(isLive: widget.connector.phase == ConnectionPhase.directConnected),
        actions: [
          // ── Emergency Triple-Tap Zone + Shield Indicator ───────────
          GestureDetector(
            behavior: HitTestBehavior.opaque,
            onTap: () {
              final now = DateTime.now();
              if (_tripTapLast != null &&
                  now.difference(_tripTapLast!).inMilliseconds < 800) {
                _tripTapCount++;
              } else {
                _tripTapCount = 1;
              }
              _tripTapLast = now;
              if (_tripTapCount >= 3) {
                _tripTapCount = 0;
                widget.onEmergencyWipe?.call();
              }
            },
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 12),
              child: _ShieldIndicator(connector: widget.connector),
            ),
          ),

          // ── Connection Status Indicator ──────────────────────────────
          IgnorePointer(child: _ConnectionIndicator(connector: widget.connector)),
          const SizedBox(width: 4),

          // ── Settings (Privacy Panel) ────────────────────────────────
          Builder(
            builder: (scaffoldCtx) => IconButton(
              icon: Icon(
                Icons.tune,
                color: DrogrColors.accent.withValues(alpha: 0.7),
                size: 22,
              ),
              onPressed: () => _showSettingsPanel(scaffoldCtx),
              tooltip: 'Privacy Settings',
            ),
          ),

          // ── NUKE Button ─────────────────────────────────────────────
          IconButton(
            icon: const Icon(
              Icons.delete_forever,
              color: DrogrColors.danger,
              size: 22,
            ),
            onPressed: _nukeInProgress ? null : _confirmNuke,
            tooltip: 'Nuke Session',
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: Column(
        children: [
          // ── Connection Lost Banner ─────────────────────────────────────
          if (widget.connector.phase == ConnectionPhase.failed &&
              widget.onReconnect != null)
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              color: DrogrColors.danger.withValues(alpha: 0.15),
              child: Row(
                children: [
                  const Icon(Icons.link_off, color: DrogrColors.danger, size: 18),
                  const SizedBox(width: 10),
                  const Expanded(
                    child: Text(
                      'Connection lost',
                      style: TextStyle(
                        color: DrogrColors.danger,
                        fontSize: 13,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ),
                  TextButton.icon(
                    onPressed: widget.onReconnect,
                    icon: const Icon(Icons.refresh, size: 16),
                    label: const Text('RE-PAIR'),
                    style: TextButton.styleFrom(
                      foregroundColor: DrogrColors.accent,
                      textStyle: const TextStyle(
                        fontSize: 12,
                        letterSpacing: 1.5,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ),
                ],
              ),
            ),

          // ── Message List ──────────────────────────────────────────────
          Expanded(
            child: StreamBuilder<List<ChatMessage>>(
              stream: widget.chatController.messageStream,
              initialData: const [],
              builder: (context, snapshot) {
                final messages = snapshot.data ?? [];

                // Auto-scroll to bottom when new messages arrive.
                WidgetsBinding.instance.addPostFrameCallback((_) {
                  if (_scrollController.hasClients) {
                    _scrollController.animateTo(
                      _scrollController.position.maxScrollExtent,
                      duration: const Duration(milliseconds: 200),
                      curve: Curves.easeOut,
                    );
                  }
                });

                return ListView.builder(
                  controller: _scrollController,
                  padding: const EdgeInsets.symmetric(
                    horizontal: 16,
                    vertical: 8,
                  ),
                  itemCount: messages.length,
                  itemBuilder: (context, index) =>
                      _MessageBubble(message: messages[index]),
                );
              },
            ),
          ),

          // ── Input Bar ─────────────────────────────────────────────────
          _buildInputBar(),
        ],
      ),

    );
  }

  Widget _buildInputBar() {
    return Container(
      padding: const EdgeInsets.fromLTRB(16, 8, 8, 16),
      decoration: const BoxDecoration(
        color: DrogrColors.inputBar,
        border: Border(
          top: BorderSide(color: DrogrColors.border),
        ),
      ),
      child: SafeArea(
        top: false,
        child: Row(
          children: [
            // ── Attach button ──────────────────────────────────────────
            IconButton(
              icon: const Icon(
                Icons.attach_file,
                color: DrogrColors.textSecondary,
                size: 22,
              ),
              tooltip: 'Send file',
              onPressed: _pickAndSendFile,
            ),
            Expanded(
              child: TextField(
                controller: _inputController,
                autocorrect: false,
                enableSuggestions: false,
                keyboardType: TextInputType.visiblePassword,
                onChanged: (text) {
                  if (text.isNotEmpty) {
                    widget.onTypingStarted?.call();
                  } else {
                    widget.onTypingStopped?.call();
                  }
                },
                style: const TextStyle(
                  color: DrogrColors.textPrimary,
                  fontSize: 16,
                ),
                maxLines: 4,
                minLines: 1,
                decoration: InputDecoration(
                  hintText: 'Message…',
                  hintStyle: TextStyle(
                    color: DrogrColors.accent.withValues(alpha: 0.2),
                  ),
                  border: InputBorder.none,
                ),
              ),
            ),
            const SizedBox(width: 8),
            IconButton(
              icon: const Icon(Icons.send, color: DrogrColors.accent),
              tooltip: 'Send message',
              onPressed: _sendMessage,
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _sendMessage() async {
    final text = _inputController.text.trim();
    if (text.isEmpty) return;

    final bytes = Uint8List.fromList(utf8.encode(text));

    try {
      await widget.connector.sendMessage(bytes);
      widget.chatController.addSentMessage(bytes);
      _inputController.clear();

      // Auto-scroll to bottom.
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (_scrollController.hasClients) {
          _scrollController.animateTo(
            _scrollController.position.maxScrollExtent,
            duration: const Duration(milliseconds: 200),
            curve: Curves.easeOut,
          );
        }
      });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Text('Connection lost — message not sent'),
            backgroundColor: DrogrColors.danger,
            duration: Duration(seconds: 3),
          ),
        );
      }
    }
  }

  /// Pick a file and send it through the P2P channel.
  ///
  /// Files are chunked automatically by P2PConnector → ChunkingService.
  /// Each chunk is individually encrypted through the Double Ratchet.
  ///
  /// Wire format: [1-byte type marker 0x02][filename UTF-8 length (2 bytes)]
  ///              [filename UTF-8][file bytes]
  Future<void> _pickAndSendFile() async {
    try {
      final result = await FilePicker.platform.pickFiles(
        type: FileType.custom,
        allowedExtensions: ['png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'heic'],
        withData: false,
        withReadStream: false,
        allowMultiple: false,
      );

      if (result == null || result.files.isEmpty) return;
      final picked = result.files.first;
      if (picked.path == null) return;

      final file = File(picked.path!);
      if (!file.existsSync()) return;

      var fileBytes = await file.readAsBytes();
      final fileName = picked.name;

      // Strip EXIF/GPS/IPTC metadata from images before sending.
      fileBytes = MetadataStripper.strip(fileBytes);

      final fileNameBytes = Uint8List.fromList(utf8.encode(fileName));

      // Ghost Limit: 1 MB hard cap (stealth footprint).
      // On MQTT relay, tighten to 100 KB to avoid flooding public brokers.
      final isRelay = widget.connector.isMqttRelay;
      final maxBytes = isRelay ? 100 * 1024 : 1024 * 1024;
      final limitLabel = isRelay ? '100 KB (relay mode)' : '1 MB';

      if (fileBytes.length > maxBytes) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Text(
                '\u{1F6AB} Ghost Limit Exceeded — max $limitLabel',
              ),
              backgroundColor: DrogrColors.danger,
              behavior: SnackBarBehavior.floating,
              duration: const Duration(seconds: 4),
            ),
          );
        }
        return;
      }

      // Build the file message envelope.
      // [0x02][2-byte filename length BE][filename][file data]
      final buf = BytesBuilder(copy: false);
      buf.addByte(0x02); // File type marker
      buf.add(Uint8List(2)
        ..buffer.asByteData().setUint16(0, fileNameBytes.length, Endian.big));
      buf.add(fileNameBytes);
      buf.add(fileBytes);
      final envelope = buf.toBytes();

      // Show a "sending" indicator.
      final sizeStr = _formatFileSize(fileBytes.length);
      final displayMsg = Uint8List.fromList(
        utf8.encode('📎 $fileName ($sizeStr)'),
      );

      await widget.connector.sendMessage(envelope);
      widget.chatController.addSentFile(
        displayContent: displayMsg,
        filePath: picked.path!,
        fileName: fileName,
      );

      // Auto-scroll.
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (_scrollController.hasClients) {
          _scrollController.animateTo(
            _scrollController.position.maxScrollExtent,
            duration: const Duration(milliseconds: 200),
            curve: Curves.easeOut,
          );
        }
      });
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          SnackBar(
            content: Text('Failed to send file: $e'),
            backgroundColor: DrogrColors.danger,
          ),
        );
      }
    }
  }

  String _formatFileSize(int bytes) {
    if (bytes < 1024) return '$bytes B';
    if (bytes < 1024 * 1024) return '${(bytes / 1024).toStringAsFixed(1)} KB';
    return '${(bytes / (1024 * 1024)).toStringAsFixed(1)} MB';
  }

  // ═════════════════════════════════════════════════════════════════════════
  // NUKE CONFIRMATION
  // ═════════════════════════════════════════════════════════════════════════

  void _confirmNuke() {
    if (_nukeInProgress) return;
    showDialog(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => AlertDialog(
        backgroundColor: DrogrColors.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(8),
          side: const BorderSide(color: DrogrColors.danger),
        ),
        title: const Text(
          'NUKE SESSION',
          style: TextStyle(
            color: DrogrColors.danger,
            fontSize: 18,
            fontWeight: FontWeight.w600,
            letterSpacing: 4,
            fontFamily: 'monospace',
          ),
        ),
        content: const Text(
          'This will immediately zero all messages, keys, and '
          'session state from RAM. The connection will be terminated.\n\n'
          'This cannot be undone.',
          style: TextStyle(
            color: DrogrColors.textSecondary,
            fontSize: 13,
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text(
              'CANCEL',
              style: TextStyle(color: DrogrColors.textMuted),
            ),
          ),
          ElevatedButton(
            onPressed: () {
              HapticFeedback.heavyImpact();
              setState(() => _nukeInProgress = true);
              Navigator.of(ctx).pop();
              widget.onNuke?.call();
            },
            style: ElevatedButton.styleFrom(
              backgroundColor: DrogrColors.danger,
              foregroundColor: Colors.white,
            ),
            child: const Text('NUKE', style: TextStyle(letterSpacing: 4)),
          ),
        ],
      ),
    );
  }

  // ═════════════════════════════════════════════════════════════════════════
  // SETTINGS PANEL
  // ═════════════════════════════════════════════════════════════════════════

  void _showSettingsPanel(BuildContext context) {
    showModalBottomSheet(
      context: context,
      backgroundColor: DrogrColors.surface,
      isScrollControlled: true,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
      ),
      builder: (ctx) => DraggableScrollableSheet(
        initialChildSize: 0.6,
        minChildSize: 0.3,
        maxChildSize: 0.85,
        expand: false,
        builder: (_, scrollController) => _SettingsPanel(
          settings: widget.privacySettings,
          chatController: widget.chatController,
          securityGuard: widget.securityGuard,
          onBatterySaverChanged: widget.onBatterySaverChanged,
          onScreenSecurityChanged: widget.onScreenSecurityChanged,
          scrollController: scrollController,
        ),
      ),
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// WIDGETS
// ═════════════════════════════════════════════════════════════════════════════

class _MessageBubble extends StatelessWidget {
  final ChatMessage message;

  const _MessageBubble({required this.message});

  @override
  Widget build(BuildContext context) {
    // System messages render as centered, muted text — no bubble.
    if (message.isSystem) {
      return Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Center(
          child: Text(
            message.text,
            style: const TextStyle(
              color: DrogrColors.textMuted,
              fontSize: 11,
              fontFamily: 'monospace',
              letterSpacing: 1,
            ),
          ),
        ),
      );
    }

    return Align(
      alignment: message.isMine ? Alignment.centerRight : Alignment.centerLeft,
      child: Container(
        margin: const EdgeInsets.symmetric(vertical: 4),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
        constraints: BoxConstraints(
          maxWidth: MediaQuery.of(context).size.width * 0.75,
        ),
        decoration: BoxDecoration(
          color: message.isMine
              ? DrogrColors.accentGlow
              : DrogrColors.surfaceVariant,
          borderRadius: BorderRadius.only(
            topLeft: const Radius.circular(12),
            topRight: const Radius.circular(12),
            bottomLeft: Radius.circular(message.isMine ? 12 : 2),
            bottomRight: Radius.circular(message.isMine ? 2 : 12),
          ),
          border: Border.all(
            color: message.isMine
                ? DrogrColors.accentDim.withValues(alpha: 0.3)
                : DrogrColors.border,
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.end,
          children: [
            if (message.isFile)
              _buildFileCard(context)
            else
              Text(
                message.text,
                style: TextStyle(
                  color: message.isMine
                      ? DrogrColors.accent
                      : DrogrColors.textPrimary,
                  fontSize: 15,
                ),
              ),
            const SizedBox(height: 4),
            Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (message.hasBurnTimer) ...[
                  Icon(
                    Icons.timer,
                    color: DrogrColors.textMuted.withValues(alpha: 0.6),
                    size: 10,
                  ),
                  const SizedBox(width: 3),
                  Text(
                    '${message.burnAfter.inSeconds}s',
                    style: TextStyle(
                      color: DrogrColors.textMuted.withValues(alpha: 0.6),
                      fontSize: 9,
                    ),
                  ),
                  const SizedBox(width: 6),
                ],
                Text(
                  _formatTime(message.timestamp),
                  style: const TextStyle(
                    color: DrogrColors.textMuted,
                    fontSize: 10,
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }

  String _formatTime(DateTime t) =>
      '${t.hour.toString().padLeft(2, '0')}:${t.minute.toString().padLeft(2, '0')}';

  Widget _buildFileCard(BuildContext context) {
    final name = message.fileName ?? 'file';
    final isImage = _isImageFile(name);
    final path = message.filePath;

    // For images, show an inline thumbnail + tappable full preview.
    if (isImage && path != null) {
      return GestureDetector(
        onTap: () => _showImagePreview(context, path, name),
        child: ClipRRect(
          borderRadius: BorderRadius.circular(8),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxHeight: 200, maxWidth: 220),
            child: Image.file(
              File(path),
              fit: BoxFit.cover,
              errorBuilder: (_, __, ___) => _buildGenericFileCard(context, name),
            ),
          ),
        ),
      );
    }

    return _buildGenericFileCard(context, name);
  }

  Widget _buildGenericFileCard(BuildContext context, String name) {
    return GestureDetector(
      onTap: () {
        if (message.filePath != null) {
          _showFileInfo(context, message.filePath!, name);
        }
      },
      child: Container(
        padding: const EdgeInsets.all(8),
        decoration: BoxDecoration(
          color: DrogrColors.background.withValues(alpha: 0.5),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(color: DrogrColors.border),
        ),
        child: Row(
          mainAxisSize: MainAxisSize.min,
          children: [
            Icon(
              Icons.attach_file,
              color: message.isMine
                  ? DrogrColors.accent
                  : DrogrColors.textSecondary,
              size: 20,
            ),
            const SizedBox(width: 8),
            Flexible(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    name,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(
                      color: message.isMine
                          ? DrogrColors.accent
                          : DrogrColors.textPrimary,
                      fontSize: 14,
                      fontWeight: FontWeight.w500,
                    ),
                  ),
                  const Text(
                    'Tap to view',
                    style: TextStyle(
                      color: DrogrColors.textMuted,
                      fontSize: 11,
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  static bool _isImageFile(String name) {
    final ext = name.split('.').last.toLowerCase();
    return const {'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'heic'}.contains(ext);
  }

  static void _showImagePreview(BuildContext context, String path, String name) {
    showDialog(
      context: context,
      builder: (_) => Dialog(
        backgroundColor: Colors.transparent,
        insetPadding: const EdgeInsets.all(16),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            // Title bar
            Container(
              width: double.infinity,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
              decoration: const BoxDecoration(
                color: DrogrColors.surface,
                borderRadius: BorderRadius.vertical(top: Radius.circular(12)),
              ),
              child: Row(
                children: [
                  Expanded(
                    child: Text(
                      name,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        color: DrogrColors.textPrimary,
                        fontSize: 15,
                        fontWeight: FontWeight.w500,
                      ),
                    ),
                  ),
                  IconButton(
                    icon: const Icon(Icons.close, color: DrogrColors.textSecondary, size: 20),
                    onPressed: () => Navigator.pop(context),
                    padding: EdgeInsets.zero,
                    constraints: const BoxConstraints(),
                  ),
                ],
              ),
            ),
            // Image
            Container(
              constraints: BoxConstraints(
                maxHeight: MediaQuery.of(context).size.height * 0.65,
              ),
              decoration: const BoxDecoration(
                color: DrogrColors.background,
                borderRadius: BorderRadius.vertical(bottom: Radius.circular(12)),
              ),
              child: InteractiveViewer(
                minScale: 0.5,
                maxScale: 4.0,
                child: Image.file(
                  File(path),
                  fit: BoxFit.contain,
                  errorBuilder: (_, __, ___) => const Padding(
                    padding: EdgeInsets.all(32),
                    child: Icon(Icons.broken_image, color: DrogrColors.textMuted, size: 48),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  static void _showFileInfo(BuildContext context, String path, String name) {
    showDialog(
      context: context,
      builder: (_) => AlertDialog(
        backgroundColor: DrogrColors.surface,
        title: Text(name, style: const TextStyle(color: DrogrColors.textPrimary)),
        content: Text(
          'Received file',
          style: const TextStyle(color: DrogrColors.textSecondary, fontSize: 13),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('OK', style: TextStyle(color: DrogrColors.accent)),
          ),
        ],
      ),
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// SHIELD INDICATOR — Relay (Yellow) vs Direct P2P (Green)
// ═════════════════════════════════════════════════════════════════════════════

/// Visual shield icon that gives users transparency about their connection:
///   • **Yellow/Amber** — Traffic is routed through a TURN relay server.
///                         IP addresses are hidden but latency is higher.
///   • **Green**         — Direct peer-to-peer connection established.
///                         Lowest latency, no intermediary.
///   • **Muted**         — No active connection (idle/signaling/failed).
class _ShieldIndicator extends StatelessWidget {
  final P2PConnector connector;

  const _ShieldIndicator({required this.connector});

  @override
  Widget build(BuildContext context) {
    final (color, tooltip) = switch (connector.phase) {
      // ── Relay / TURN phases → Yellow ─────────────────────────────────
      ConnectionPhase.relayConnecting =>
        (const Color(0xFFFFB74D), 'Connecting via relay…'),
      ConnectionPhase.relayConnected =>
        (const Color(0xFFFFB74D), 'Routed through TURN relay'),
      ConnectionPhase.ratchetHandshake =>
        (const Color(0xFFFFB74D), 'Handshake over relay'),
      ConnectionPhase.upgrading =>
        (const Color(0xFFFFB74D), 'Upgrading to direct…'),

      // ── Direct P2P → Green (or yellow if HTTP relay fallback) ─────────
      ConnectionPhase.directConnected => connector.isRelayFallback
        ? (const Color(0xFFFFB74D), 'Routed through server relay')
        : (DrogrColors.green, 'Direct P2P — no relay'),

      // ── Idle / signaling / failed → Muted ────────────────────────────
      ConnectionPhase.idle ||
      ConnectionPhase.signalingOffer ||
      ConnectionPhase.signalingAnswer =>
        (DrogrColors.textMuted, 'Not connected'),
      ConnectionPhase.failed =>
        (DrogrColors.danger, 'Connection failed'),
    };

    return Tooltip(
      message: tooltip,
      child: Icon(
        Icons.shield,
        color: color,
        size: 20,
        semanticLabel: tooltip,
        shadows: [
          Shadow(
            color: color.withValues(alpha: 0.5),
            blurRadius: 8,
          ),
        ],
      ),
    );
  }
}

/// Live connection-phase indicator in the AppBar.
class _ConnectionIndicator extends StatelessWidget {
  final P2PConnector connector;

  const _ConnectionIndicator({required this.connector});

  @override
  Widget build(BuildContext context) {
    final (label, color) = switch (connector.phase) {
      ConnectionPhase.idle => ('Idle', DrogrColors.textMuted),
      ConnectionPhase.signalingOffer => ('Signaling…', DrogrColors.accentDim),
      ConnectionPhase.signalingAnswer => ('Signaling…', DrogrColors.accentDim),
      ConnectionPhase.relayConnecting => ('Relay…', DrogrColors.accentDim),
      ConnectionPhase.relayConnected => ('Relay ✓', DrogrColors.green),
      ConnectionPhase.ratchetHandshake =>
        ('Handshake…', DrogrColors.accentDim),
      ConnectionPhase.upgrading => ('Upgrading…', DrogrColors.accentDim),
      ConnectionPhase.directConnected => connector.isRelayFallback
        ? ('Server Relay ✓', DrogrColors.accentDim)
        : ('Direct P2P ✓', DrogrColors.accent),
      ConnectionPhase.failed => ('Failed ✗', DrogrColors.danger),
    };

    return Semantics(
      label: 'Connection: $label',
      child: Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 8,
            height: 8,
            decoration: BoxDecoration(
            shape: BoxShape.circle,
            color: color,
            boxShadow: [
              BoxShadow(
                color: color.withValues(alpha: 0.5),
                blurRadius: 6,
                spreadRadius: 1,
              ),
            ],
          ),
        ),
        const SizedBox(width: 6),
        Text(
          label,
          style: TextStyle(
            color: color,
            fontSize: 10,
            letterSpacing: 1,
            fontFamily: 'monospace',
          ),
        ),
      ],
      ),
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// SETTINGS PANEL (Privacy Controls)
// ═════════════════════════════════════════════════════════════════════════════

class _SettingsPanel extends StatefulWidget {
  final PrivacySettings settings;
  final ChatController chatController;
  final SecurityGuard? securityGuard;
  final void Function(bool enabled)? onBatterySaverChanged;
  final void Function(bool enabled)? onScreenSecurityChanged;
  final ScrollController? scrollController;

  const _SettingsPanel({
    required this.settings,
    required this.chatController,
    this.securityGuard,
    this.onBatterySaverChanged,
    this.onScreenSecurityChanged,
    this.scrollController,
  });

  @override
  State<_SettingsPanel> createState() => _SettingsPanelState();
}

class _SettingsPanelState extends State<_SettingsPanel> {
  bool _duressPinSet = false;
  final _duressController = TextEditingController();

  @override
  void initState() {
    super.initState();
    _checkDuressPin();
  }

  @override
  void dispose() {
    _duressController.clear();
    _duressController.dispose();
    super.dispose();
  }

  Future<void> _checkDuressPin() async {
    if (widget.securityGuard == null) return;
    final isSet = await widget.securityGuard!.isDuressPinSet();
    if (mounted) setState(() => _duressPinSet = isSet);
  }
  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      controller: widget.scrollController,
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 20),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // ── Header ────────────────────────────────────────────────────
          const Center(
            child: Text(
              'PRIVACY',
              style: TextStyle(
                color: DrogrColors.accent,
                fontSize: 16,
                fontWeight: FontWeight.w300,
                letterSpacing: 6,
                fontFamily: 'monospace',
              ),
            ),
          ),
          const SizedBox(height: 24),

          // ── Notification Mode ─────────────────────────────────────────
          _settingTile(
            icon: Icons.notifications_off,
            title: 'Privacy Notifications',
            subtitle: 'Show "New Secure Message" only',
            value: widget.settings.notificationMode ==
                NotificationMode.privacyMode,
            onChanged: (v) => setState(() {
              widget.settings.notificationMode =
                  v ? NotificationMode.privacyMode : NotificationMode.silent;
            }),
          ),
          const Divider(color: DrogrColors.border, height: 1),

          // ── Battery Saver ─────────────────────────────────────────────
          _settingTile(
            icon: Icons.battery_saver,
            title: 'Battery Saver',
            subtitle: 'Disable decoy traffic',
            value: widget.settings.batterySaverEnabled,
            onChanged: (v) {
              setState(() => widget.settings.batterySaverEnabled = v);
              widget.onBatterySaverChanged?.call(v);
            },
          ),
          const Divider(color: DrogrColors.border, height: 1),

          // ── Screen Security ───────────────────────────────────────────
          _settingTile(
            icon: Icons.visibility_off,
            title: 'Screen Security',
            subtitle: 'Blur app in task switcher',
            value: widget.settings.screenSecurityEnabled,
            onChanged: (v) {
              setState(() => widget.settings.screenSecurityEnabled = v);
              widget.onScreenSecurityChanged?.call(v);
            },
          ),
          const Divider(color: DrogrColors.border, height: 1),

          // ── Disappearing Messages (Burn Timer) ────────────────────────
          Padding(
            padding: const EdgeInsets.symmetric(vertical: 8),
            child: Row(
              children: [
                const Icon(Icons.timer, color: DrogrColors.accent, size: 20),
                const SizedBox(width: 16),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(
                        'Disappearing Messages',
                        style: TextStyle(
                          color: DrogrColors.textPrimary,
                          fontSize: 14,
                        ),
                      ),
                      Text(
                        widget.chatController.burnDuration == BurnDuration.off
                            ? 'Messages persist in RAM'
                            : 'Burn after ${widget.chatController.burnDuration.label}',
                        style: const TextStyle(
                          color: DrogrColors.textMuted,
                          fontSize: 11,
                        ),
                      ),
                    ],
                  ),
                ),
                DropdownButton<BurnDuration>(
                  value: widget.chatController.burnDuration,
                  dropdownColor: DrogrColors.surface,
                  underline: const SizedBox.shrink(),
                  iconEnabledColor: DrogrColors.accent,
                  style: const TextStyle(
                    color: DrogrColors.accent,
                    fontSize: 13,
                  ),
                  items: BurnDuration.values.map((d) {
                    return DropdownMenuItem(
                      value: d,
                      child: Text(d.label),
                    );
                  }).toList(),
                  onChanged: (v) {
                    if (v != null) {
                      setState(() {
                        widget.chatController.burnDuration = v;
                      });
                    }
                  },
                ),
              ],
            ),
          ),
          const SizedBox(height: 16),

          // ── Duress PIN (Anti-Coercion) ────────────────────────────────
          if (widget.securityGuard != null) ...[
            const Divider(color: DrogrColors.border, height: 1),
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 8),
              child: Row(
                children: [
                  const Icon(Icons.warning_amber, color: DrogrColors.danger, size: 20),
                  const SizedBox(width: 16),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        const Text(
                          'Duress PIN',
                          style: TextStyle(
                            color: DrogrColors.textPrimary,
                            fontSize: 14,
                          ),
                        ),
                        Text(
                          _duressPinSet ? 'Active — shows fake chat + nuke' : 'Not set',
                          style: const TextStyle(
                            color: DrogrColors.textMuted,
                            fontSize: 11,
                          ),
                        ),
                      ],
                    ),
                  ),
                  if (_duressPinSet)
                    TextButton(
                      onPressed: () async {
                        await widget.securityGuard!.setDuressPin(null);
                        if (mounted) setState(() => _duressPinSet = false);
                      },
                      child: const Text(
                        'REMOVE',
                        style: TextStyle(color: DrogrColors.danger, fontSize: 12, letterSpacing: 1),
                      ),
                    )
                  else
                    SizedBox(
                      width: 100,
                      child: TextField(
                        controller: _duressController,
                        obscureText: true,
                        keyboardType: TextInputType.number,
                        style: const TextStyle(
                          color: DrogrColors.textPrimary,
                          fontSize: 14,
                          fontFamily: 'monospace',
                        ),
                        decoration: InputDecoration(
                          hintText: 'PIN',
                          hintStyle: TextStyle(
                            color: DrogrColors.accent.withValues(alpha: 0.3),
                            fontSize: 12,
                          ),
                          isDense: true,
                          contentPadding: const EdgeInsets.symmetric(vertical: 8),
                          enabledBorder: const UnderlineInputBorder(
                            borderSide: BorderSide(color: DrogrColors.border),
                          ),
                          focusedBorder: const UnderlineInputBorder(
                            borderSide: BorderSide(color: DrogrColors.accent),
                          ),
                        ),
                        onSubmitted: (pin) async {
                          if (pin.length < 4) return;
                          await widget.securityGuard!.setDuressPin(pin);
                          _duressController.clear();
                          if (mounted) setState(() => _duressPinSet = true);
                        },
                      ),
                    ),
                ],
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _settingTile({
    required IconData icon,
    required String title,
    required String subtitle,
    required bool value,
    required ValueChanged<bool> onChanged,
  }) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 8),
      child: Row(
        children: [
          Icon(icon, color: DrogrColors.accent, size: 20),
          const SizedBox(width: 16),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  title,
                  style: const TextStyle(
                    color: DrogrColors.textPrimary,
                    fontSize: 14,
                  ),
                ),
                Text(
                  subtitle,
                  style: const TextStyle(
                    color: DrogrColors.textMuted,
                    fontSize: 11,
                  ),
                ),
              ],
            ),
          ),
          Switch(
            value: value,
            onChanged: onChanged,
            activeThumbColor: DrogrColors.accent,
            inactiveTrackColor: DrogrColors.border,
          ),
        ],
      ),
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// PULSING Ø LOGO
// ═════════════════════════════════════════════════════════════════════════════

/// The "DRØGR" title with a slow glacial-cyan pulse on the Ø when live.
class _PulsingDrogrLogo extends StatefulWidget {
  final bool isLive;

  const _PulsingDrogrLogo({required this.isLive});

  @override
  State<_PulsingDrogrLogo> createState() => _PulsingDrogrLogoState();
}

class _PulsingDrogrLogoState extends State<_PulsingDrogrLogo>
    with SingleTickerProviderStateMixin {
  late final AnimationController _ctrl;
  late final Animation<double> _glow;

  @override
  void initState() {
    super.initState();
    _ctrl = AnimationController(
      vsync: this,
      duration: const Duration(milliseconds: 2400),
    );
    _glow = Tween<double>(begin: 0.4, end: 1.0).animate(
      CurvedAnimation(parent: _ctrl, curve: Curves.easeInOut),
    );
    if (widget.isLive) _ctrl.repeat(reverse: true);
  }

  @override
  void didUpdateWidget(covariant _PulsingDrogrLogo old) {
    super.didUpdateWidget(old);
    if (widget.isLive && !old.isLive) {
      _ctrl.repeat(reverse: true);
    } else if (!widget.isLive && old.isLive) {
      _ctrl.stop();
      _ctrl.value = 0.4;
    }
  }

  @override
  void dispose() {
    _ctrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    const style = TextStyle(
      color: DrogrColors.accent,
      fontSize: 18,
      fontWeight: FontWeight.w300,
      letterSpacing: 6,
      fontFamily: 'monospace',
    );

    return AnimatedBuilder(
      animation: _glow,
      builder: (_, __) => Row(
        mainAxisSize: MainAxisSize.min,
        children: [
          const Text('DR', style: style),
          Text(
            '\u00d8',
            style: style.copyWith(
              shadows: widget.isLive
                  ? [
                      Shadow(
                        color: DrogrColors.accent.withValues(alpha: _glow.value),
                        blurRadius: 12 * _glow.value,
                      ),
                    ]
                  : null,
            ),
          ),
          const Text('GR', style: style),
        ],
      ),
    );
  }
}
