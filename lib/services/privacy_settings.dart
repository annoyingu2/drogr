// ─────────────────────────────────────────────────────────────────────────────
// PrivacySettings — Ghost Notification & Session Privacy Controls
//
// Manages user-configurable privacy toggles:
//   • Privacy Mode:    Notifications say "New Secure Message" only.
//   • Battery Saver:   Disables decoy traffic to extend phone life.
//   • Screen Security: Blurs app in the task switcher.
//   • Auto-Wipe Timer: Configurable background wipe timeout.
//
// All settings are RAM-only — they reset to secure defaults on every launch.
// Nothing is persisted to disk. This is intentional: a fresh boot always
// starts in the most private configuration.
// ─────────────────────────────────────────────────────────────────────────────

/// Privacy notification mode.
enum NotificationMode {
  /// Show "New Secure Message" (no sender name or content).
  privacyMode,

  /// Show nothing at all (silent, no notification bubble).
  silent,
}

/// All session privacy settings. RAM-only, never persisted.
class PrivacySettings {
  // ── Notification Privacy ──────────────────────────────────────────────
  /// How incoming message notifications are displayed.
  NotificationMode notificationMode;

  /// Generic notification title used in privacy mode.
  static const String privacyNotificationTitle = 'DR\u00d8GR';

  /// Generic notification body used in privacy mode.
  static const String privacyNotificationBody = 'New Secure Message';

  // ── Battery Saver ─────────────────────────────────────────────────────
  /// When true, decoy traffic is disabled to extend battery life.
  bool batterySaverEnabled;

  // ── Screen Security ───────────────────────────────────────────────────
  /// When true, the app is blurred/hidden in the app switcher.
  bool screenSecurityEnabled;

  // ── Auto-Wipe ─────────────────────────────────────────────────────────
  /// How long the app can sit in the background before auto-wipe.
  Duration autoWipeTimeout;

  // ── Message Persistence ──────────────────────────────────────────────
  /// When true, messages are encrypted and stored locally.
  /// Disabled by default — user must opt in. Messages survive app restart
  /// but can be nuked at any time.
  bool messagePersistenceEnabled;

  /// Secure defaults: maximum privacy on every fresh launch.
  PrivacySettings({
    this.notificationMode = NotificationMode.privacyMode,
    this.batterySaverEnabled = false,
    this.screenSecurityEnabled = true,
    this.autoWipeTimeout = const Duration(seconds: 300),
    this.messagePersistenceEnabled = false,
  });

  /// Create a copy with overrides.
  PrivacySettings copyWith({
    NotificationMode? notificationMode,
    bool? batterySaverEnabled,
    bool? screenSecurityEnabled,
    Duration? autoWipeTimeout,
    bool? messagePersistenceEnabled,
  }) {
    return PrivacySettings(
      notificationMode: notificationMode ?? this.notificationMode,
      batterySaverEnabled: batterySaverEnabled ?? this.batterySaverEnabled,
      screenSecurityEnabled:
          screenSecurityEnabled ?? this.screenSecurityEnabled,
      autoWipeTimeout: autoWipeTimeout ?? this.autoWipeTimeout,
      messagePersistenceEnabled:
          messagePersistenceEnabled ?? this.messagePersistenceEnabled,
    );
  }
}

/// Format a notification based on the current privacy settings.
///
/// In [NotificationMode.privacyMode], always returns a generic message
/// regardless of the actual sender name or content.
///
/// In [NotificationMode.silent], returns null (do not show notification).
({String? title, String? body})? formatNotification({
  required PrivacySettings settings,
  required String senderName,
  required String messagePreview,
}) {
  return switch (settings.notificationMode) {
    NotificationMode.privacyMode => (
        title: PrivacySettings.privacyNotificationTitle,
        body: PrivacySettings.privacyNotificationBody,
      ),
    NotificationMode.silent => null,
  };
}
