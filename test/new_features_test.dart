// ─────────────────────────────────────────────────────────────────────────────
// Tests for New Features:
//   1. ChatController.wipeMessages() — wipes buffers, keeps stream alive
//   2. File envelope encoding/decoding (0x02 marker)
//   3. System init ping (0x01 marker) filtering
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';

import 'package:drogr/services/chat_controller.dart';

void main() {
  // ═══════════════════════════════════════════════════════════════════════════
  // ChatController.wipeMessages() Tests
  // ═══════════════════════════════════════════════════════════════════════════

  group('ChatController.wipeMessages()', () {
    test('zeros all message buffers', () {
      final controller = ChatController();

      final msg1 = Uint8List.fromList(utf8.encode('Alpha'));
      final msg2 = Uint8List.fromList(utf8.encode('Bravo'));

      controller.addSentMessage(msg1);
      controller.addReceivedMessage(msg2);

      // Grab references before wipe.
      final buffers = controller.messages.map((m) => m.content).toList();
      expect(buffers.length, equals(2));

      controller.wipeMessages();

      // All buffers should be zeroed.
      for (final buf in buffers) {
        expect(buf.every((b) => b == 0), isTrue,
            reason: 'wipeMessages() must zero all buffers');
      }

      // Message list should be empty.
      expect(controller.messages, isEmpty);
    });

    test('keeps stream open — can receive new messages after wipe', () {
      final controller = ChatController();

      controller.addSentMessage(Uint8List.fromList(utf8.encode('Before')));
      expect(controller.messages.length, equals(1));

      controller.wipeMessages();
      expect(controller.messages, isEmpty);

      // Should NOT throw — stream is still alive.
      controller.addReceivedMessage(Uint8List.fromList(utf8.encode('After')));
      expect(controller.messages.length, equals(1));
      expect(utf8.decode(controller.messages.first.content), equals('After'));
    });

    test('can send messages after wipe', () {
      final controller = ChatController();

      controller.addSentMessage(Uint8List.fromList(utf8.encode('Old')));
      controller.wipeMessages();

      controller.addSentMessage(Uint8List.fromList(utf8.encode('New')));
      expect(controller.messages.length, equals(1));
      expect(controller.messages.first.isMine, isTrue);
    });

    test('emits empty list to stream listeners on wipe', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      final controller = ChatController();
      controller.initialize();

      controller.addSentMessage(Uint8List.fromList(utf8.encode('Msg')));

      // Listen for the next stream emission.
      final future = controller.messageStream.first;

      controller.wipeMessages();

      final emitted = await future;
      expect(emitted, isEmpty, reason: 'Stream should emit empty list on wipe');

      controller.dispose();
    });

    test('clearAll() still disposes — cannot add after clearAll', () {
      final controller = ChatController();

      controller.addSentMessage(Uint8List.fromList(utf8.encode('Test')));
      controller.clearAll();

      expect(() => controller.addSentMessage(Uint8List(1)),
          throwsA(isA<StateError>()));
    });

    test('multiple wipes are safe', () {
      final controller = ChatController();

      controller.addSentMessage(Uint8List.fromList(utf8.encode('A')));
      controller.wipeMessages();
      controller.wipeMessages(); // Double wipe should not throw.

      controller.addReceivedMessage(Uint8List.fromList(utf8.encode('B')));
      controller.wipeMessages();

      expect(controller.messages, isEmpty);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // File Envelope Tests (0x02 marker)
  // ═══════════════════════════════════════════════════════════════════════════

  group('File envelope encoding/decoding', () {
    /// Build a file envelope: [0x02][2-byte BE name length][filename][file data]
    Uint8List buildFileEnvelope(String fileName, Uint8List fileData) {
      final nameBytes = utf8.encode(fileName);
      final buf = BytesBuilder();
      buf.addByte(0x02);
      buf.addByte((nameBytes.length >> 8) & 0xFF);
      buf.addByte(nameBytes.length & 0xFF);
      buf.add(nameBytes);
      buf.add(fileData);
      return buf.toBytes();
    }

    test('envelope starts with 0x02 marker', () {
      final envelope = buildFileEnvelope('test.txt', Uint8List.fromList([1, 2, 3]));
      expect(envelope[0], equals(0x02));
    });

    test('filename length is big-endian uint16', () {
      final envelope = buildFileEnvelope('hello.png', Uint8List(10));
      final nameLen = ByteData.sublistView(envelope, 1, 3).getUint16(0, Endian.big);
      expect(nameLen, equals('hello.png'.length));
    });

    test('round-trip: decode filename and file size from envelope', () {
      const fileName = 'screenshot.png';
      final fileData = Uint8List.fromList(List.generate(100, (i) => i % 256));
      final envelope = buildFileEnvelope(fileName, fileData);

      // Decode.
      expect(envelope[0], equals(0x02));
      expect(envelope.length > 3, isTrue);

      final nameLen = envelope.buffer
          .asByteData(envelope.offsetInBytes)
          .getUint16(1, Endian.big);
      expect(nameLen, equals(fileName.length));

      final decodedName = utf8.decode(envelope.sublist(3, 3 + nameLen));
      expect(decodedName, equals(fileName));

      final decodedFileSize = envelope.length - 3 - nameLen;
      expect(decodedFileSize, equals(100));
    });

    test('empty filename is valid', () {
      final envelope = buildFileEnvelope('', Uint8List.fromList([42]));
      expect(envelope[0], equals(0x02));

      final nameLen = envelope.buffer
          .asByteData(envelope.offsetInBytes)
          .getUint16(1, Endian.big);
      expect(nameLen, equals(0));
    });

    test('long filename (multi-byte UTF-8)', () {
      const fileName = '日本語ファイル.pdf'; // Japanese characters
      final fileData = Uint8List(50);
      final envelope = buildFileEnvelope(fileName, fileData);

      final nameLen = envelope.buffer
          .asByteData(envelope.offsetInBytes)
          .getUint16(1, Endian.big);
      final decodedName = utf8.decode(envelope.sublist(3, 3 + nameLen));
      expect(decodedName, equals(fileName));
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // System Init Ping (0x01 marker) Tests
  // ═══════════════════════════════════════════════════════════════════════════

  group('System init ping (0x01)', () {
    test('init ping is a single 0x01 byte', () {
      final ping = Uint8List.fromList([0x01]);
      expect(ping.length, equals(1));
      expect(ping[0], equals(0x01));
    });

    test('text messages do not start with 0x01', () {
      final textMsg = Uint8List.fromList(utf8.encode('Hello'));
      // 'H' = 0x48, definitely not 0x01.
      expect(textMsg[0], isNot(equals(0x01)));
    });

    test('file envelope does not trigger init ping filter', () {
      // File envelope starts with 0x02, length > 1.
      final fileMsg = Uint8List.fromList([0x02, 0x00, 0x04, ...utf8.encode('test'), 1, 2, 3]);
      final isInitPing = fileMsg.length == 1 && fileMsg[0] == 0x01;
      expect(isInitPing, isFalse);
    });

    test('filter logic: only exact 1-byte 0x01 is filtered', () {
      bool isSystemPing(Uint8List data) => data.length == 1 && data[0] == 0x01;

      expect(isSystemPing(Uint8List.fromList([0x01])), isTrue);
      expect(isSystemPing(Uint8List.fromList([0x01, 0x02])), isFalse); // Too long
      expect(isSystemPing(Uint8List.fromList([0x02])), isFalse); // Wrong marker
      expect(isSystemPing(Uint8List.fromList([])), isFalse); // Empty
      expect(isSystemPing(Uint8List.fromList(utf8.encode('a'))), isFalse); // 'a' = 0x61
    });
  });
}
