// Lightweight local TURN server for emulator testing.
// Emulators on the same machine can't P2P (isolated virtual networks),
// so they need TURN relay to bridge traffic.
//
// Usage: node tool/turn_server.js
// Both emulators reach this at 10.0.2.2:3478 (Android's host loopback).
//
// node-turn's externalIps only rewrites the XOR-RELAYED-ADDRESS but
// does NOT reverse-map IPs for permission checks or Send relay.
// We monkey-patch the Allocation class and Send method to fix this.

const Turn = require('node-turn');
const Allocation = require('node-turn/lib/allocation');
const Address = require('node-turn/lib/address');

// Reverse mapping: external → internal
const reverseIps = { '10.0.2.2': '127.0.0.1' };

// ── Patch 1: Permission check ──────────────────────────────────────────
// Incoming relay packets arrive from 127.0.0.1 (SLIRP NAT), but
// permissions are stored for 10.0.2.2 (the external IP the peer used
// in CreatePermission). Fall back to checking the reverse-mapped IP.
const origPermitCheck = Allocation.prototype.permit;
Allocation.prototype.permit = function(address) {
  origPermitCheck.call(this, address);
  // Also permit the internal address so relay packets match.
  const internal = reverseIps[address];
  if (internal && !this.permissions[internal]) {
    origPermitCheck.call(this, internal);
  }
};

// ── Patch 2: Relay socket incoming data ─────────────────────────────────
// The allocation constructor wires socket.on('message', …) which checks
// permissions[rinfo.address]. We need to also check the external mapping.
// We achieve this by patching the constructor to add both forward and 
// reverse IP permissions whenever a packet arrives from a mapped address.
// (Already handled by Patch 1 — permissions are stored for both IPs.)

const server = new Turn({
  authMech: 'long-term',
  credentials: {
    drogr: 'drogr123',
  },
  listeningPort: 3478,
  debugLevel: 'INFO',
  // Map local 127.0.0.1 to the IP that Android emulators use to reach the host.
  // Without this, relay candidates advertise 127.0.0.1 which is unreachable
  // from the other emulator's isolated virtual network.
  externalIps: {
    '127.0.0.1': '10.0.2.2',
    'default': '10.0.2.2',
  },
});

// ── Patch 3: Send method ────────────────────────────────────────────────
// send.js uses XOR-PEER-ADDRESS as the destination, which is 10.0.2.2.
// The host can't reach 10.0.2.2, so we reverse-map to 127.0.0.1.
const origSendSend = server.send.send.bind(server.send);
server.send.send = function(msg) {
  var dst = msg.getAttribute('xor-peer-address');
  if (dst && reverseIps[dst.address]) {
    // Replace destination with internal IP that the host can reach.
    dst.address = reverseIps[dst.address];
    msg.setAttribute && msg.setAttribute('xor-peer-address', dst);
    // Also directly set it — node-turn caches parsed attributes.
    // The send implementation reads dst directly after getAttribute.
  }
  origSendSend(msg);
};

server.start();

console.log('TURN server listening on 0.0.0.0:3478');
console.log('Credentials: username=drogr, password=drogr123');
console.log('From emulators, use: turn:10.0.2.2:3478');
console.log('Reverse IP mapping: 10.0.2.2 → 127.0.0.1');
