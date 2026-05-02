// ─────────────────────────────────────────────────────────────────────────────
// OnboardingScreen — First-Run Guide
//
// Shows once on first launch. Three pages explain:
//   1. What DRØGR is (ghost-protocol encrypted chat)
//   2. How to connect (shared secret between two peers)
//   3. Security features (ephemeral messages, panic gestures)
//
// Completion flag stored in flutter_secure_storage so it never shows again.
// ─────────────────────────────────────────────────────────────────────────────

import 'package:flutter/material.dart';

class OnboardingScreen extends StatefulWidget {
  final VoidCallback onComplete;

  const OnboardingScreen({super.key, required this.onComplete});

  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  final PageController _pageController = PageController();
  int _currentPage = 0;

  static const _kBackground = Color(0xFF0B0E14);
  static const _kAccent = Color(0xFF00F5FF);
  static const _kText = Color(0xFFD8DEE9);
  static const _kMuted = Color(0xFF8892A4);

  static const _pages = [
    _OnboardingPage(
      icon: Icons.lock_outline,
      title: 'GHOST PROTOCOL',
      body:
          'DRØGR is a peer-to-peer encrypted messenger.\n\n'
          'No servers store your messages. No accounts.\n'
          'Everything stays between you and your peer.',
    ),
    _OnboardingPage(
      icon: Icons.vpn_key_outlined,
      title: 'SHARED SECRET',
      body:
          'Both you and your peer enter the same secret phrase.\n\n'
          'This derives encryption keys, a room ID, and\n'
          'identity keys — all from one passphrase.\n\n'
          'Minimum: 8 chars, mixed case, number, symbol.',
    ),
    _OnboardingPage(
      icon: Icons.shield_outlined,
      title: 'ZERO TRACE',
      body:
          'Messages live in RAM only — never written to disk.\n\n'
          'Flip phone face-down to lock instantly.\n'
          'Shake violently 3× to nuke all data.\n\n'
          'After 10 minutes in the background, everything\n'
          'is wiped automatically.',
    ),
  ];

  @override
  void dispose() {
    _pageController.dispose();
    super.dispose();
  }

  void _next() {
    if (_currentPage < _pages.length - 1) {
      _pageController.nextPage(
        duration: const Duration(milliseconds: 300),
        curve: Curves.easeInOut,
      );
    } else {
      widget.onComplete();
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: _kBackground,
      body: SafeArea(
        child: Column(
          children: [
            // ── Title ──────────────────────────────────────────────
            const Padding(
              padding: EdgeInsets.only(top: 48),
              child: Text(
                'DR\u00d8GR',
                style: TextStyle(
                  color: _kAccent,
                  fontSize: 28,
                  fontWeight: FontWeight.w300,
                  letterSpacing: 10,
                  fontFamily: 'monospace',
                ),
              ),
            ),
            const SizedBox(height: 8),
            const Text(
              'Ghost Mailbox · Ephemeral · E2EE',
              style: TextStyle(
                color: _kMuted,
                fontSize: 11,
                letterSpacing: 2,
                fontFamily: 'monospace',
              ),
            ),

            // ── Pages ──────────────────────────────────────────────
            Expanded(
              child: PageView.builder(
                controller: _pageController,
                itemCount: _pages.length,
                onPageChanged: (i) => setState(() => _currentPage = i),
                itemBuilder: (_, i) => _buildPage(_pages[i]),
              ),
            ),

            // ── Dots + Button ──────────────────────────────────────
            Padding(
              padding: const EdgeInsets.only(bottom: 48),
              child: Column(
                children: [
                  // Page indicators
                  Semantics(
                    label: 'Page ${_currentPage + 1} of ${_pages.length}',
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: List.generate(
                        _pages.length,
                        (i) => ExcludeSemantics(
                          child: Container(
                            width: _currentPage == i ? 24 : 8,
                            height: 8,
                            margin: const EdgeInsets.symmetric(horizontal: 4),
                            decoration: BoxDecoration(
                              color: _currentPage == i
                                  ? _kAccent
                                  : _kMuted.withValues(alpha: 0.3),
                              borderRadius: BorderRadius.circular(4),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(height: 32),

                  // Action button
                  SizedBox(
                    width: 220,
                    height: 48,
                    child: ElevatedButton(
                      onPressed: _next,
                      style: ElevatedButton.styleFrom(
                        backgroundColor: _kAccent,
                        foregroundColor: Colors.white,
                        shape: RoundedRectangleBorder(
                          borderRadius: BorderRadius.circular(8),
                        ),
                      ),
                      child: Text(
                        _currentPage == _pages.length - 1 ? 'ENTER' : 'NEXT',
                        style: const TextStyle(
                          fontSize: 16,
                          letterSpacing: 4,
                          fontFamily: 'monospace',
                          fontWeight: FontWeight.w500,
                        ),
                      ),
                    ),
                  ),

                  // Skip link (only on non-last pages)
                  if (_currentPage < _pages.length - 1) ...[
                    const SizedBox(height: 16),
                    Semantics(
                      button: true,
                      label: 'Skip onboarding',
                      child: GestureDetector(
                        onTap: widget.onComplete,
                        child: const Text(
                          'SKIP',
                          style: TextStyle(
                            color: _kMuted,
                            fontSize: 12,
                            letterSpacing: 3,
                            fontFamily: 'monospace',
                          ),
                        ),
                      ),
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildPage(_OnboardingPage page) {
    return SingleChildScrollView(
      padding: const EdgeInsets.symmetric(horizontal: 40),
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          const SizedBox(height: 24),
          Icon(page.icon, size: 64, color: _kAccent.withValues(alpha: 0.7), semanticLabel: page.title),
          const SizedBox(height: 32),
          Text(
            page.title,
            style: const TextStyle(
              color: _kText,
              fontSize: 20,
              fontWeight: FontWeight.w500,
              letterSpacing: 4,
              fontFamily: 'monospace',
            ),
          ),
          const SizedBox(height: 20),
          Text(
            page.body,
            textAlign: TextAlign.center,
            style: const TextStyle(
              color: _kMuted,
              fontSize: 13,
              height: 1.6,
              fontFamily: 'monospace',
            ),
          ),
        ],
      ),
    );
  }
}

class _OnboardingPage {
  final IconData icon;
  final String title;
  final String body;
  const _OnboardingPage({
    required this.icon,
    required this.title,
    required this.body,
  });
}
