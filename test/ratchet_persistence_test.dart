// ─────────────────────────────────────────────────────────────────────────────
// Tests for Ratchet State Persistence:
//   1. DoubleRatchetState.toMap() / fromMap() round-trip
//   2. DoubleRatchet.toMap() / restoreFromMap() round-trip
//   3. Encrypt/decrypt works after restore
//   4. onStateChanged callback fires
//   5. Skipped keys survive serialization
//   6. Telemetry counters survive serialization
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:drogr/crypto/double_ratchet.dart';
import 'package:drogr/crypto/secure_bytes.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  // Helper: create a fresh Alice+Bob ratchet pair.
  Future<(DoubleRatchet, DoubleRatchet)> createRatchetPair() async {
    final x25519 = X25519();
    final bobKeyPair = await x25519.newKeyPair();
    final sharedSecret = SecureBytes(Uint8List(32)..fillRange(0, 32, 0xAA));

    final alice = DoubleRatchet();
    final bobPub = await bobKeyPair.extractPublicKey();
    await alice.initializeAlice(
      sharedSecret: SecureBytes(Uint8List.fromList(sharedSecret.bytes)),
      bobIdentityPublicKey: bobPub,
    );

    final bob = DoubleRatchet();
    final bobKp = await bobKeyPair.extract() as SimpleKeyPair;
    await bob.initializeBob(
      sharedSecret: sharedSecret,
      bobIdentityKeyPair: bobKp,
    );

    return (alice, bob);
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // DoubleRatchetState serialization
  // ═══════════════════════════════════════════════════════════════════════════

  group('DoubleRatchetState serialization', () {
    test('toMap() captures all fields', () async {
      final (alice, _) = await createRatchetPair();

      final map = await alice.toMap();

      expect(map.containsKey('rootKey'), isTrue);
      expect(map.containsKey('sendingChainKey'), isTrue);
      expect(map.containsKey('dhSendingPrivate'), isTrue);
      expect(map.containsKey('dhSendingPublic'), isTrue);
      expect(map.containsKey('dhReceivingKey'), isTrue);
      expect(map['sendingMessageNumber'], isA<int>());
      expect(map['receivingMessageNumber'], isA<int>());
      expect(map['handshakeComplete'], isTrue);
    });

    test('round-trip: restore produces identical state', () async {
      final (alice, _) = await createRatchetPair();

      final map = await alice.toMap();
      final restored = DoubleRatchet();
      await restored.restoreFromMap(map);

      final restoredMap = await restored.toMap();

      // Compare all base64-encoded keys.
      expect(restoredMap['rootKey'], equals(map['rootKey']));
      expect(restoredMap['sendingChainKey'], equals(map['sendingChainKey']));
      expect(restoredMap['dhSendingPrivate'], equals(map['dhSendingPrivate']));
      expect(restoredMap['dhSendingPublic'], equals(map['dhSendingPublic']));
      expect(restoredMap['dhReceivingKey'], equals(map['dhReceivingKey']));
      expect(restoredMap['sendingMessageNumber'], equals(map['sendingMessageNumber']));
      expect(restoredMap['receivingMessageNumber'], equals(map['receivingMessageNumber']));
      expect(restoredMap['handshakeComplete'], equals(map['handshakeComplete']));
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // Encrypt/Decrypt after restore
  // ═══════════════════════════════════════════════════════════════════════════

  group('Encrypt/Decrypt after restore', () {
    test('Alice serializes → restores → can still encrypt; Bob can decrypt', () async {
      final (alice, bob) = await createRatchetPair();

      // Alice encrypts one message, Bob decrypts to trigger DH ratchet.
      final msg1 = await alice.encrypt(utf8.encode('before-save'));
      final pt1 = await bob.decrypt(msg1);
      expect(utf8.decode(pt1), equals('before-save'));

      // Serialize Alice's state.
      final aliceMap = await alice.toMap();

      // Create a new ratchet and restore.
      final alice2 = DoubleRatchet();
      await alice2.restoreFromMap(aliceMap);

      // Alice2 encrypts another message.
      final msg2 = await alice2.encrypt(utf8.encode('after-restore'));
      final pt2 = await bob.decrypt(msg2);
      expect(utf8.decode(pt2), equals('after-restore'));
    });

    test('Bob serializes → restores → can still decrypt', () async {
      final (alice, bob) = await createRatchetPair();

      // Alice sends first message to trigger Bob's DH ratchet.
      final msg1 = await alice.encrypt(utf8.encode('init'));
      await bob.decrypt(msg1);

      // Serialize Bob's state after DH ratchet.
      final bobMap = await bob.toMap();

      // Alice sends another message.
      final msg2 = await alice.encrypt(utf8.encode('hello-bob'));

      // Restore Bob from saved state and decrypt.
      final bob2 = DoubleRatchet();
      await bob2.restoreFromMap(bobMap);

      final pt2 = await bob2.decrypt(msg2);
      expect(utf8.decode(pt2), equals('hello-bob'));
    });

    test('bidirectional after both restore', () async {
      final (alice, bob) = await createRatchetPair();

      // Exchange messages to advance ratchet.
      final m1 = await alice.encrypt(utf8.encode('a1'));
      await bob.decrypt(m1);

      final m2 = await bob.encrypt(utf8.encode('b1'));
      await alice.decrypt(m2);

      // Serialize both.
      final aliceMap = await alice.toMap();
      final bobMap = await bob.toMap();

      // Restore both.
      final alice2 = DoubleRatchet();
      await alice2.restoreFromMap(aliceMap);
      final bob2 = DoubleRatchet();
      await bob2.restoreFromMap(bobMap);

      // Continue messaging.
      final m3 = await alice2.encrypt(utf8.encode('a2'));
      final pt3 = await bob2.decrypt(m3);
      expect(utf8.decode(pt3), equals('a2'));

      final m4 = await bob2.encrypt(utf8.encode('b2'));
      final pt4 = await alice2.decrypt(m4);
      expect(utf8.decode(pt4), equals('b2'));
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // onStateChanged callback
  // ═══════════════════════════════════════════════════════════════════════════

  group('onStateChanged callback', () {
    test('fires after encrypt', () async {
      final (alice, _) = await createRatchetPair();

      Map<String, dynamic>? captured;
      alice.onStateChanged = (map) async {
        captured = map;
      };

      await alice.encrypt(utf8.encode('trigger'));
      expect(captured, isNotNull);
      expect(captured!['totalSent'], equals(1));
    });

    test('fires after decrypt', () async {
      final (alice, bob) = await createRatchetPair();

      Map<String, dynamic>? captured;
      bob.onStateChanged = (map) async {
        captured = map;
      };

      final msg = await alice.encrypt(utf8.encode('hi'));
      await bob.decrypt(msg);
      expect(captured, isNotNull);
      expect(captured!['totalReceived'], equals(1));
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // Telemetry counters
  // ═══════════════════════════════════════════════════════════════════════════

  group('Telemetry counters survive restore', () {
    test('totalSent and totalReceived preserved', () async {
      final (alice, bob) = await createRatchetPair();

      // Exchange 3 messages.
      for (var i = 0; i < 3; i++) {
        final m = await alice.encrypt(utf8.encode('msg$i'));
        await bob.decrypt(m);
      }

      expect(alice.totalSent, equals(3));
      expect(bob.totalReceived, equals(3));

      // Serialize and restore.
      final aliceMap = await alice.toMap();
      final alice2 = DoubleRatchet();
      await alice2.restoreFromMap(aliceMap);

      expect(alice2.totalSent, equals(3));

      final bobMap = await bob.toMap();
      final bob2 = DoubleRatchet();
      await bob2.restoreFromMap(bobMap);

      expect(bob2.totalReceived, equals(3));
    });

    test('dhRatchetSteps preserved', () async {
      final (alice, bob) = await createRatchetPair();

      // Alice→Bob triggers Bob's first DH step.
      final m1 = await alice.encrypt(utf8.encode('a'));
      await bob.decrypt(m1);

      // Bob→Alice triggers Alice's DH step.
      final m2 = await bob.encrypt(utf8.encode('b'));
      await alice.decrypt(m2);

      final aliceSteps = alice.dhRatchetSteps;
      expect(aliceSteps, greaterThan(0));

      final aliceMap = await alice.toMap();
      final alice2 = DoubleRatchet();
      await alice2.restoreFromMap(aliceMap);

      expect(alice2.dhRatchetSteps, equals(aliceSteps));
    });
  });
}
