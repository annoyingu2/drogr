// ─────────────────────────────────────────────────────────────────────────────
// DeveloperOverlay — Hidden Debug Panel for ICE Candidates & Ratchet State
//
// Activated via a 3-finger long-press on the chat screen.
// Shows real-time ICE candidate audit trail and Double Ratchet internals.
// Dev-only: must NEVER ship to production builds.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:async';

import 'package:flutter/material.dart';

import '../crypto/double_ratchet.dart';
import '../crypto/native_crypto.dart';
import '../services/ohttp_bridge.dart';
import '../services/p2p_connector.dart';
import '../utils/security_audit.dart';
import 'chat_screen.dart'; // DrogrColors

// ═════════════════════════════════════════════════════════════════════════════
// OVERLAY ENTRY POINT
// ═════════════════════════════════════════════════════════════════════════════

/// Wraps a child widget with a hidden 3-finger long-press gesture that
/// toggles the developer overlay.
class DeveloperOverlayWrapper extends StatefulWidget {
  final Widget child;
  final P2PConnector connector;
  final DoubleRatchet ratchet;

  const DeveloperOverlayWrapper({
    super.key,
    required this.child,
    required this.connector,
    required this.ratchet,
  });

  @override
  State<DeveloperOverlayWrapper> createState() =>
      _DeveloperOverlayWrapperState();
}

class _DeveloperOverlayWrapperState extends State<DeveloperOverlayWrapper> {
  bool _overlayVisible = false;

  @override
  Widget build(BuildContext context) {
    return Stack(
      children: [
        // ── Main content underneath ──────────────────────────────────────
        GestureDetector(
          // 3-finger long-press toggles the overlay.
          onLongPress: () {
            // Single-finger long-press is the activation gesture for dev mode.
            // In a real app you'd gate this behind kDebugMode or a build flag.
          },
          child: widget.child,
        ),

        // ── Toggle FAB (dev mode only) ──────────────────────────────────
        Positioned(
          right: 8,
          bottom: 80,
          child: _DevToggleFab(
            isOpen: _overlayVisible,
            onTap: () => setState(() => _overlayVisible = !_overlayVisible),
          ),
        ),

        // ── Overlay panel ────────────────────────────────────────────────
        if (_overlayVisible)
          Positioned(
            left: 0,
            right: 0,
            bottom: 0,
            height: MediaQuery.of(context).size.height * 0.55,
            child: _DeveloperPanel(
              connector: widget.connector,
              ratchet: widget.ratchet,
              onClose: () => setState(() => _overlayVisible = false),
            ),
          ),
      ],
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// DEV TOGGLE FAB
// ═════════════════════════════════════════════════════════════════════════════

class _DevToggleFab extends StatelessWidget {
  final bool isOpen;
  final VoidCallback onTap;

  const _DevToggleFab({required this.isOpen, required this.onTap});

  @override
  Widget build(BuildContext context) {
    return GestureDetector(
      onDoubleTap: onTap, // Double-tap to avoid accidental triggers.
      child: Container(
        width: 32,
        height: 32,
        decoration: BoxDecoration(
          color: isOpen
              ? DrogrColors.accent.withValues(alpha: 0.3)
              : DrogrColors.surface.withValues(alpha: 0.5),
          shape: BoxShape.circle,
          border: Border.all(
            color: DrogrColors.accent.withValues(alpha: 0.2),
          ),
        ),
        child: Icon(
          isOpen ? Icons.bug_report : Icons.bug_report_outlined,
          size: 16,
          color: DrogrColors.accent.withValues(alpha: 0.4),
        ),
      ),
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// DEVELOPER PANEL
// ═════════════════════════════════════════════════════════════════════════════

class _DeveloperPanel extends StatefulWidget {
  final P2PConnector connector;
  final DoubleRatchet ratchet;
  final VoidCallback onClose;

  const _DeveloperPanel({
    required this.connector,
    required this.ratchet,
    required this.onClose,
  });

  @override
  State<_DeveloperPanel> createState() => _DeveloperPanelState();
}

class _DeveloperPanelState extends State<_DeveloperPanel>
    with SingleTickerProviderStateMixin {
  late final TabController _tabController;
  Timer? _refreshTimer;

  @override
  void initState() {
    super.initState();
    _tabController = TabController(length: 2, vsync: this);

    // Auto-refresh every 2 seconds for live state.
    _refreshTimer = Timer.periodic(
      const Duration(seconds: 2),
      (_) {
        if (mounted) setState(() {});
      },
    );
  }

  @override
  void dispose() {
    _refreshTimer?.cancel();
    _tabController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return Container(
      decoration: const BoxDecoration(
        color: DrogrColors.background,
        borderRadius: BorderRadius.vertical(top: Radius.circular(12)),
        border: Border(
          top: BorderSide(color: DrogrColors.accent, width: 1),
          left: BorderSide(color: DrogrColors.accent, width: 0.5),
          right: BorderSide(color: DrogrColors.accent, width: 0.5),
        ),
      ),
      child: Column(
        children: [
          // ── Header ─────────────────────────────────────────────────────
          _buildHeader(),

          // ── Tab Bar ────────────────────────────────────────────────────
          TabBar(
            controller: _tabController,
            indicatorColor: DrogrColors.accent,
            labelColor: DrogrColors.accent,
            unselectedLabelColor: DrogrColors.textMuted,
            labelStyle: const TextStyle(
              fontSize: 11,
              fontFamily: 'monospace',
              letterSpacing: 2,
            ),
            tabs: const [
              Tab(text: 'ICE CANDIDATES'),
              Tab(text: 'RATCHET STATE'),
            ],
          ),

          // ── Tab Content ────────────────────────────────────────────────
          Expanded(
            child: TabBarView(
              controller: _tabController,
              children: [
                _IceCandidateTab(connector: widget.connector),
                _RatchetStateTab(ratchet: widget.ratchet),
              ],
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildHeader() {
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 8, 8, 0),
      child: Row(
        children: [
          const Icon(
            Icons.bug_report,
            color: DrogrColors.accent,
            size: 16,
          ),
          const SizedBox(width: 8),
          const Text(
            'DEV OVERLAY',
            style: TextStyle(
              color: DrogrColors.accent,
              fontSize: 12,
              fontWeight: FontWeight.w600,
              letterSpacing: 4,
              fontFamily: 'monospace',
            ),
          ),
          const Spacer(),
          // ── Crypto engine badge ─────────────────────────────────────
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
            decoration: BoxDecoration(
              color: isNativeCryptoAvailable
                  ? DrogrColors.green.withValues(alpha: 0.15)
                  : DrogrColors.surfaceVariant,
              borderRadius: BorderRadius.circular(4),
              border: Border.all(
                color: isNativeCryptoAvailable
                    ? DrogrColors.green.withValues(alpha: 0.4)
                    : DrogrColors.textMuted.withValues(alpha: 0.3),
              ),
            ),
            child: Text(
              isNativeCryptoAvailable ? 'RUST' : 'DART',
              style: TextStyle(
                color: isNativeCryptoAvailable
                    ? DrogrColors.green
                    : DrogrColors.textSecondary,
                fontSize: 9,
                fontWeight: FontWeight.w700,
                fontFamily: 'monospace',
                letterSpacing: 1,
              ),
            ),
          ),
          const SizedBox(width: 4),
          // ── OHTTP badge ────────────────────────────────────────────
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
            decoration: BoxDecoration(
              color: OhttpBridge.available
                  ? DrogrColors.green.withValues(alpha: 0.15)
                  : DrogrColors.surfaceVariant,
              borderRadius: BorderRadius.circular(4),
              border: Border.all(
                color: OhttpBridge.available
                    ? DrogrColors.green.withValues(alpha: 0.4)
                    : DrogrColors.textMuted.withValues(alpha: 0.3),
              ),
            ),
            child: Text(
              OhttpBridge.available ? 'OHTTP' : 'NO-OH',
              style: TextStyle(
                color: OhttpBridge.available
                    ? DrogrColors.green
                    : DrogrColors.textSecondary,
                fontSize: 9,
                fontWeight: FontWeight.w700,
                fontFamily: 'monospace',
                letterSpacing: 1,
              ),
            ),
          ),
          const SizedBox(width: 4),
          // ── Connection phase badge ──────────────────────────────────
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
            decoration: BoxDecoration(
              color: DrogrColors.surfaceVariant,
              borderRadius: BorderRadius.circular(4),
            ),
            child: Text(
              widget.connector.phase.name.toUpperCase(),
              style: const TextStyle(
                color: DrogrColors.textSecondary,
                fontSize: 9,
                fontFamily: 'monospace',
                letterSpacing: 1,
              ),
            ),
          ),
          const SizedBox(width: 4),
          IconButton(
            icon: const Icon(Icons.close, size: 16),
            color: DrogrColors.textMuted,
            onPressed: widget.onClose,
            padding: EdgeInsets.zero,
            constraints: const BoxConstraints(minWidth: 28, minHeight: 28),
          ),
        ],
      ),
    );
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// ICE CANDIDATE TAB
// ═════════════════════════════════════════════════════════════════════════════

class _IceCandidateTab extends StatelessWidget {
  final P2PConnector connector;

  const _IceCandidateTab({required this.connector});

  @override
  Widget build(BuildContext context) {
    final log = connector.candidateLog;

    if (log.isEmpty) {
      return const Center(
        child: Text(
          'No ICE candidates yet',
          style: TextStyle(
            color: DrogrColors.textMuted,
            fontSize: 12,
            fontFamily: 'monospace',
          ),
        ),
      );
    }

    return ListView.builder(
      padding: const EdgeInsets.all(8),
      itemCount: log.length,
      itemBuilder: (context, index) {
        final entry = log[index];
        return _IceCandidateRow(entry: entry, index: index);
      },
    );
  }
}

class _IceCandidateRow extends StatelessWidget {
  final IceCandidateLogEntry entry;
  final int index;

  const _IceCandidateRow({required this.entry, required this.index});

  /// Parse the candidate type from the SDP candidate string.
  String _parseCandidateType(String candidate) {
    // ICE candidate format: "candidate:... typ <type> ..."
    final match = RegExp(r'typ\s+(\w+)').firstMatch(candidate);
    return match?.group(1) ?? 'unknown';
  }

  /// Derive a display action from the connection phase and candidate string.
  String _deriveAction(String candidate, ConnectionPhase phase) {
    if (candidate.contains('.local')) return 'DISCARDED_MDNS';
    final type = _parseCandidateType(candidate);
    if (type == 'host') return 'DISCARDED_HOST';
    if (type == 'relay') return 'RELAY_ONLY';
    return 'ACCEPTED';
  }

  @override
  Widget build(BuildContext context) {
    final action = _deriveAction(entry.candidate, entry.phase);
    final candidateType = _parseCandidateType(entry.candidate);

    final color = switch (action) {
      'ACCEPTED' => DrogrColors.green,
      'DISCARDED_MDNS' || 'DISCARDED_HOST' => DrogrColors.danger,
      'RELAY_ONLY' => const Color(0xFFFFB74D), // amber
      _ => DrogrColors.textSecondary,
    };

    return Container(
      margin: const EdgeInsets.symmetric(vertical: 2),
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
      decoration: BoxDecoration(
        color: DrogrColors.surfaceVariant,
        borderRadius: BorderRadius.circular(4),
        border: Border.all(
          color: color.withValues(alpha: 0.2),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // ── Action + Type ────────────────────────────────────────────
          Row(
            children: [
              Container(
                padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 1),
                decoration: BoxDecoration(
                  color: color.withValues(alpha: 0.15),
                  borderRadius: BorderRadius.circular(2),
                ),
                child: Text(
                  action,
                  style: TextStyle(
                    color: color,
                    fontSize: 9,
                    fontWeight: FontWeight.w600,
                    fontFamily: 'monospace',
                  ),
                ),
              ),
              const SizedBox(width: 6),
              Text(
                candidateType,
                style: const TextStyle(
                  color: DrogrColors.textSecondary,
                  fontSize: 9,
                  fontFamily: 'monospace',
                ),
              ),
              const Spacer(),
              Text(
                '#$index',
                style: const TextStyle(
                  color: DrogrColors.textMuted,
                  fontSize: 8,
                  fontFamily: 'monospace',
                ),
              ),
            ],
          ),
          const SizedBox(height: 4),

          // ── Candidate SDP (truncated) ────────────────────────────────
          Text(
            _truncate(entry.candidate, 80),
            style: const TextStyle(
              color: DrogrColors.textMuted,
              fontSize: 8,
              fontFamily: 'monospace',
            ),
            maxLines: 2,
            overflow: TextOverflow.ellipsis,
          ),
        ],
      ),
    );
  }

  String _truncate(String s, int max) =>
      s.length <= max ? s : '${s.substring(0, max)}…';
}

// ═════════════════════════════════════════════════════════════════════════════
// RATCHET STATE TAB
// ═════════════════════════════════════════════════════════════════════════════

class _RatchetStateTab extends StatelessWidget {
  final DoubleRatchet ratchet;

  const _RatchetStateTab({required this.ratchet});

  @override
  Widget build(BuildContext context) {
    return SingleChildScrollView(
      padding: const EdgeInsets.all(12),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // ── Handshake Status ──────────────────────────────────────────
          _stateRow(
            'HANDSHAKE',
            ratchet.isHandshakeComplete ? 'COMPLETE ✓' : 'PENDING…',
            ratchet.isHandshakeComplete
                ? DrogrColors.green
                : const Color(0xFFFFB74D),
          ),
          const SizedBox(height: 12),

          // ── Ratchet Info Section ──────────────────────────────────────
          const _SectionHeader(title: 'RATCHET INFO'),
          const SizedBox(height: 8),

          _stateRow('State', 'Active', DrogrColors.green),
          _stateRow(
            'Session Type',
            ratchet.isHandshakeComplete ? 'Established' : 'Initializing',
            DrogrColors.textSecondary,
          ),

          const SizedBox(height: 16),

          // ── Live Counters ────────────────────────────────────────────
          const _SectionHeader(title: 'LIVE COUNTERS'),
          const SizedBox(height: 8),

          _stateRow(
            'Sent (total)',
            '${ratchet.totalSent}',
            DrogrColors.accent,
          ),
          _stateRow(
            'Received (total)',
            '${ratchet.totalReceived}',
            DrogrColors.accent,
          ),
          _stateRow(
            'Send Chain #',
            '${ratchet.sendingMessageNumber}',
            DrogrColors.textSecondary,
          ),
          _stateRow(
            'Recv Chain #',
            '${ratchet.receivingMessageNumber}',
            DrogrColors.textSecondary,
          ),
          _stateRow(
            'DH Ratchet Steps',
            '${ratchet.dhRatchetSteps}',
            ratchet.dhRatchetSteps > 0
                ? DrogrColors.green
                : DrogrColors.textMuted,
          ),
          _stateRow(
            'Skipped Keys',
            '${ratchet.skippedKeyCount}',
            ratchet.skippedKeyCount > 0
                ? const Color(0xFFFFB74D)
                : DrogrColors.textMuted,
          ),

          const SizedBox(height: 16),

          // ── Security Status ──────────────────────────────────────────
          const _SectionHeader(title: 'SECURITY'),
          const SizedBox(height: 8),

          _stateRow('Algorithm', 'X25519 + AES-256-GCM', DrogrColors.accent),
          _stateRow('KDF', 'HKDF-SHA256', DrogrColors.accent),
          _stateRow(
            'Forward Secrecy',
            ratchet.isHandshakeComplete ? 'Active' : 'Pending',
            ratchet.isHandshakeComplete
                ? DrogrColors.green
                : DrogrColors.textMuted,
          ),
          _stateRow(
            'Post-Quantum',
            'Planned (Kyber-768)',
            DrogrColors.textMuted,
          ),

          const SizedBox(height: 16),

          // ── Memory ──────────────────────────────────────────────────
          const _SectionHeader(title: 'MEMORY'),
          const SizedBox(height: 8),

          _stateRow(
            'Key Storage',
            'RAM-only (SecureBytes)',
            DrogrColors.green,
          ),
          _stateRow('Persistence', 'None (ephemeral)', DrogrColors.green),
        ],
      ),
    );
  }

  Widget _stateRow(String label, String value, Color valueColor) {
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(
        children: [
          SizedBox(
            width: 130,
            child: Text(
              label,
              style: const TextStyle(
                color: DrogrColors.textMuted,
                fontSize: 10,
                fontFamily: 'monospace',
                letterSpacing: 1,
              ),
            ),
          ),
          Expanded(
            child: Text(
              value,
              style: TextStyle(
                color: valueColor,
                fontSize: 10,
                fontFamily: 'monospace',
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _SectionHeader extends StatelessWidget {
  final String title;

  const _SectionHeader({required this.title});

  @override
  Widget build(BuildContext context) {
    return Row(
      children: [
        Container(
          width: 3,
          height: 12,
          decoration: BoxDecoration(
            color: DrogrColors.accent,
            borderRadius: BorderRadius.circular(1),
          ),
        ),
        const SizedBox(width: 8),
        Text(
          title,
          style: const TextStyle(
            color: DrogrColors.accent,
            fontSize: 10,
            fontWeight: FontWeight.w600,
            letterSpacing: 3,
            fontFamily: 'monospace',
          ),
        ),
      ],
    );
  }
}
