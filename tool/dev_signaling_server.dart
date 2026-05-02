// ─────────────────────────────────────────────────────────────────────────────
// Dev Signaling Server — Local Dead-Drop Relay for DRØGR Testing
//
// A lightweight HTTP server that acts as an in-memory signaling relay so
// you can test DRØGR P2P chat between two browser tabs on localhost.
//
// Usage:
//   dart run tool/dev_signaling_server.dart
//
// Then open two Chrome tabs with the DRØGR app:
//   Tab 1: Enter a secret, select "Initiate", click CONNECT
//   Tab 2: Enter the SAME secret, select "Join", click CONNECT
//
// The tabs exchange WebRTC signaling through this server, establish a
// direct P2P data channel, and begin Double Ratchet encrypted chat.
// ─────────────────────────────────────────────────────────────────────────────

import 'dart:collection';
import 'dart:convert';
import 'dart:io';

void main() async {
  final port = int.fromEnvironment('PORT', defaultValue: 8080);
  final server = await HttpServer.bind(InternetAddress.anyIPv4, port);

  print('');
  print('  ╔═══════════════════════════════════════════════════╗');
  print('  ║   DRØGR Dev Signaling Server                      ║');
  print('  ║   http://localhost:$port                          ║');
  print('  ╚═══════════════════════════════════════════════════╝');
  print('');
  print('  Waiting for connections...');
  print('');

  // Storage: roomId → FIFO queue of (senderId, type, base64 payload)
  final rooms = <String, Queue<_Blob>>{};

  // Relay message storage: roomId → FIFO queue of (senderId, base64 data)
  final relayRooms = <String, Queue<_RelayMsg>>{};

  // Role assignment: roomId → set of senderIds already assigned
  final roleAssignments = <String, Set<String>>{};

  await for (final request in server) {
    _corsHeaders(request.response);

    // Preflight
    if (request.method == 'OPTIONS') {
      request.response.statusCode = 204;
      await request.response.close();
      continue;
    }

    try {
      switch (request.uri.path) {
        case '/signal':
          await _handleSignal(request, rooms);
        case '/poll':
          await _handlePoll(request, rooms);
        case '/relay/send':
          await _handleRelaySend(request, relayRooms);
        case '/relay/recv':
          await _handleRelayRecv(request, relayRooms);
        case '/role':
          await _handleRole(request, roleAssignments);
        case '/health':
          request.response
            ..statusCode = 200
            ..write('ok');
          await request.response.close();
        default:
          request.response.statusCode = 404;
          await request.response.close();
      }
    } catch (e) {
      print('  ✗ Error: $e');
      try {
        request.response.statusCode = 500;
        await request.response.close();
      } catch (_) {}
    }
  }
}

// ═════════════════════════════════════════════════════════════════════════════
// HANDLERS
// ═════════════════════════════════════════════════════════════════════════════

Future<void> _handleSignal(
  HttpRequest request,
  Map<String, Queue<_Blob>> rooms,
) async {
  final body = await _readJson(request);
  final room = body['room'] as String;
  final type = body['type'] as int;
  final sender = body['sender'] as String;
  final payload = body['payload'] as String;

  rooms.putIfAbsent(room, () => Queue());
  rooms[room]!.add(_Blob(sender: sender, type: type, payload: payload));

  final typeName = const ['offer', 'answer', 'ice', 'decoy'][type.clamp(0, 3)];
  print('  → POST /signal  room=${_short(room)}  type=$typeName  from=${_short(sender)}');

  request.response.statusCode = 202;
  await request.response.close();
}

Future<void> _handlePoll(
  HttpRequest request,
  Map<String, Queue<_Blob>> rooms,
) async {
  final body = await _readJson(request);
  final room = body['room'] as String;
  final sender = body['sender'] as String;

  final queue = rooms[room];
  _Blob? result;

  if (queue != null && queue.isNotEmpty) {
    // Find the first blob NOT from this sender (avoid self-consumption).
    final skipped = <_Blob>[];
    while (queue.isNotEmpty) {
      final blob = queue.removeFirst();
      if (blob.sender != sender) {
        result = blob;
        break;
      }
      skipped.add(blob);
    }
    // Put skipped (own) blobs back at the front.
    for (final b in skipped.reversed) {
      queue.addFirst(b);
    }
  }

  if (result == null) {
    request.response.statusCode = 204;
    await request.response.close();
    return;
  }

  final typeName = const ['offer', 'answer', 'ice', 'decoy'][result.type.clamp(0, 3)];
  print('  ← POLL /poll     room=${_short(room)}  type=$typeName  to=${_short(sender)}');

  request.response
    ..statusCode = 200
    ..headers.contentType = ContentType.json
    ..write(jsonEncode({'type': result.type, 'payload': result.payload}));
  await request.response.close();
}

// ═════════════════════════════════════════════════════════════════════════════
// HELPERS
// ═════════════════════════════════════════════════════════════════════════════

class _Blob {
  final String sender;
  final int type;
  final String payload;
  const _Blob({required this.sender, required this.type, required this.payload});
}

class _RelayMsg {
  final String sender;
  final String message;
  const _RelayMsg({required this.sender, required this.message});
}

void _corsHeaders(HttpResponse response) {
  response.headers
    ..set('Access-Control-Allow-Origin', '*')
    ..set('Access-Control-Allow-Methods', 'POST, OPTIONS')
    ..set('Access-Control-Allow-Headers', 'Content-Type');
}

Future<Map<String, dynamic>> _readJson(HttpRequest request) async {
  final raw = await utf8.decoder.bind(request).join();
  return jsonDecode(raw) as Map<String, dynamic>;
}

String _short(String s) => s.length > 8 ? '${s.substring(0, 8)}…' : s;

// ═════════════════════════════════════════════════════════════════════════════
// ROLE ASSIGNMENT (auto-negotiate initiator vs joiner)
// ═════════════════════════════════════════════════════════════════════════════

Future<void> _handleRole(
  HttpRequest request,
  Map<String, Set<String>> roleAssignments,
) async {
  final body = await _readJson(request);
  final room = body['room'] as String;
  final sender = body['sender'] as String;

  roleAssignments.putIfAbsent(room, () => {});
  final peers = roleAssignments[room]!;

  // Clear stale room if >= 2 peers already assigned (both reconnecting).
  if (peers.length >= 2 && !peers.contains(sender)) {
    peers.clear();
  }

  peers.add(sender);
  final isInitiator = peers.first == sender;

  final role = isInitiator ? 'initiator' : 'joiner';
  print('  ⚡ ROLE /role     room=${_short(room)}  sender=${_short(sender)}  → $role');

  request.response
    ..statusCode = 200
    ..headers.contentType = ContentType.json
    ..write(jsonEncode({'role': role}));
  await request.response.close();
}

// ═════════════════════════════════════════════════════════════════════════════
// RELAY HANDLERS (dev-mode data relay when WebRTC can't connect)
// ═════════════════════════════════════════════════════════════════════════════

Future<void> _handleRelaySend(
  HttpRequest request,
  Map<String, Queue<_RelayMsg>> relayRooms,
) async {
  final body = await _readJson(request);
  final room = body['room'] as String;
  final sender = body['sender'] as String;
  final message = body['message'] as String;

  relayRooms.putIfAbsent(room, () => Queue());
  relayRooms[room]!.add(_RelayMsg(sender: sender, message: message));

  print('  → POST /relay/send  room=${_short(room)}  from=${_short(sender)}  len=${message.length}');

  request.response.statusCode = 202;
  await request.response.close();
}

Future<void> _handleRelayRecv(
  HttpRequest request,
  Map<String, Queue<_RelayMsg>> relayRooms,
) async {
  final body = await _readJson(request);
  final room = body['room'] as String;
  final sender = body['sender'] as String;

  final queue = relayRooms[room];
  _RelayMsg? result;

  if (queue != null && queue.isNotEmpty) {
    final skipped = <_RelayMsg>[];
    while (queue.isNotEmpty) {
      final msg = queue.removeFirst();
      if (msg.sender != sender) {
        result = msg;
        break;
      }
      skipped.add(msg);
    }
    for (final m in skipped.reversed) {
      queue.addFirst(m);
    }
  }

  if (result == null) {
    request.response.statusCode = 204;
    await request.response.close();
    return;
  }

  print('  ← POLL /relay/recv  room=${_short(room)}  to=${_short(sender)}');

  request.response
    ..statusCode = 200
    ..headers.contentType = ContentType.json
    ..write(jsonEncode({'message': result.message}));
  await request.response.close();
}
