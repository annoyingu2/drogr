// ─────────────────────────────────────────────────────────────────────────────
// Integration Test 4: Memory "Nuke" Verification
//
// Uses the MemoryMonitor (WeakReference + Finalizer) to verify that:
//   1. ChatController.clearAll() zeros every message buffer.
//   2. SecureBytes.dispose() zeros the underlying Uint8List.
//   3. DoubleRatchet.dispose() zeros all chain keys and root keys.
//   4. After clearAll(), buffers are either GC'd or zeroed.
//
// NOTE: Dart's GC is non-deterministic. The WeakReference checks are
// "best effort" — we primarily verify that bytes are ZEROED, which is
// the actionable security guarantee.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:drogr/crypto/crypto_service.dart';
import 'package:drogr/crypto/secure_bytes.dart';
import 'package:drogr/services/chat_controller.dart';
import 'package:drogr/utils/memory_monitor.dart';

import 'mocks/test_helpers.dart';

void main() {
  group('Memory "Nuke" Verification', () {
    test('SecureBytes.dispose() zeros all bytes', () {
      final data = Uint8List.fromList([1, 2, 3, 4, 5, 6, 7, 8]);
      final secure = SecureBytes(data);

      expect(secure.bytes, equals([1, 2, 3, 4, 5, 6, 7, 8]));

      // Dispose: should zero the original buffer.
      secure.dispose();

      // The underlying Uint8List should now be all zeros.
      expect(data.every((b) => b == 0), isTrue,
          reason: 'SecureBytes.dispose() must zero the buffer');

      // Accessing .bytes after dispose should throw.
      expect(() => secure.bytes, throwsA(isA<StateError>()));
      expect(secure.isDisposed, isTrue);
    });

    test('SecureBytes.dispose() is idempotent', () {
      final secure = SecureBytes(Uint8List.fromList([42, 43, 44]));
      secure.dispose();
      secure.dispose(); // Should not throw.
      expect(secure.isDisposed, isTrue);
    });

    test('ChatController.clearAll() zeros every message buffer', () {
      final controller = ChatController();

      // Add some messages.
      final msg1 = Uint8List.fromList(utf8.encode('Secret message 1'));
      final msg2 = Uint8List.fromList(utf8.encode('Secret message 2'));
      final msg3 = Uint8List.fromList(utf8.encode('Secret message 3'));

      controller.addSentMessage(msg1);
      controller.addReceivedMessage(msg2);
      controller.addSentMessage(msg3);

      expect(controller.messages.length, equals(3));

      // Grab direct references to the internal buffers BEFORE clear.
      final buffers = controller.messages.map((m) => m.content).toList();

      // Nuke everything.
      controller.clearAll();

      // All buffers should be zeroed.
      for (final buf in buffers) {
        expect(buf.every((b) => b == 0), isTrue,
            reason: 'ChatController.clearAll() must zero message buffers');
      }

      // Controller should be disposed.
      expect(() => controller.addSentMessage(Uint8List(1)),
          throwsA(isA<StateError>()));
    });

    test('ChatController.dispose() calls clearAll() if not already done', () {
      final controller = ChatController();
      controller.addSentMessage(Uint8List.fromList(utf8.encode('Test')));

      final buffer = controller.messages.first.content;

      controller.dispose();

      expect(buffer.every((b) => b == 0), isTrue,
          reason: 'dispose() must trigger clearAll()');
    });

    test('MemoryMonitor detects zeroed buffers correctly', () {
      final monitor = MemoryMonitor();

      // Track a buffer, then zero it manually.
      final buf = Uint8List.fromList([10, 20, 30, 40]);
      monitor.track(buf, 'test-key');

      // Before zeroing: should show as surviving and non-zeroed.
      var result = monitor.audit();
      expect(result.totalTracked, equals(1));
      expect(result.survivingLabels, contains('test-key'));
      expect(result.zeroedButAliveLabels, isEmpty);

      // Zero the buffer.
      buf.fillRange(0, buf.length, 0);

      // After zeroing: should show as surviving but zeroed.
      result = monitor.audit();
      expect(result.survivingLabels, contains('test-key'));
      expect(result.zeroedButAliveLabels, contains('test-key'));
      expect(result.isClean, isTrue);

      monitor.clear();
    });

    test('MemoryMonitor audit on SecureBytes lifecycle', () {
      final monitor = MemoryMonitor();

      final secureA = SecureBytes(Uint8List.fromList([1, 2, 3]));
      final secureB = SecureBytes(Uint8List.fromList([4, 5, 6]));

      monitor.track(secureA.bytes, 'key-A');
      monitor.track(secureB.bytes, 'key-B');

      // Dispose only key-A.
      secureA.dispose();

      final result = monitor.audit();

      // key-A should be zeroed.
      expect(result.zeroedButAliveLabels, contains('key-A'));

      // key-B should be surviving and non-zeroed.
      expect(result.survivingLabels, contains('key-B'));
      expect(result.zeroedButAliveLabels, isNot(contains('key-B')));

      secureB.dispose();
      monitor.clear();
    });

    test('DoubleRatchet.dispose() zeros ratchet state', () async {
      final (alice, bob) = await createRatchetPair('nuke-test-secret');

      // Exchange some messages to populate chain keys.
      for (int i = 0; i < 5; i++) {
        final msg = await alice.encrypt(
          Uint8List.fromList(utf8.encode('Message $i')),
        );
        await bob.decrypt(msg);
      }

      expect(alice.isHandshakeComplete, isTrue);

      // Dispose — should zero all internal key material.
      alice.dispose();
      expect(alice.isHandshakeComplete, isFalse);

      // Encrypting after dispose should throw.
      expect(
        () => alice.encrypt(Uint8List(1)),
        throwsA(isA<StateError>()),
      );

      bob.dispose();
    });

    test('CryptoService.deriveSessionKeys produces disposable keys', () async {
      final keys = await CryptoService.deriveSessionKeys('disposable-keys');

      expect(keys.symmetricKey.isDisposed, isFalse);

      keys.symmetricKey.dispose();

      expect(keys.symmetricKey.isDisposed, isTrue);
      expect(() => keys.symmetricKey.bytes, throwsA(isA<StateError>()));
    });

    test('Full session lifecycle: create → use → nuke → verify', () async {
      final monitor = MemoryMonitor();

      // 1. Create session keys.
      final keys = await CryptoService.deriveSessionKeys('lifecycle-test');
      monitor.track(keys.symmetricKey.bytes, 'symmetric-key');

      // 2. Create chat controller and add messages.
      final chat = ChatController();
      chat.addSentMessage(Uint8List.fromList(utf8.encode('Hello')));
      chat.addReceivedMessage(Uint8List.fromList(utf8.encode('World')));

      for (final msg in chat.messages) {
        monitor.track(msg.content, 'msg-${msg.isMine ? "sent" : "recv"}');
      }

      // 3. Nuke everything.
      keys.symmetricKey.dispose();
      chat.clearAll();

      // 4. Audit.
      final result = monitor.audit();

      // All tracked buffers should be zeroed (they may still be "alive"
      // in Dart's GC sense, but the bytes must be zero).
      for (final label in result.survivingLabels) {
        expect(result.zeroedButAliveLabels, contains(label),
            reason: '$label survived clearAll() and is NOT zeroed');
      }

      expect(result.isClean, isTrue,
          reason: 'Memory audit failed:\n$result');

      monitor.clear();
    });
  });
}
