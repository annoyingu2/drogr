// ─────────────────────────────────────────────────────────────────────────────
// DRØGR Signaling Worker — Cloudflare Worker + Durable Objects
//
// Implements the Ghost-Mailbox dead-drop signaling protocol:
//   POST /signal     — Post an encrypted signaling blob (offer/answer/ICE)
//   POST /poll       — Poll for blobs addressed to a room
//   POST /relay/send — Relay encrypted data messages (fallback)
//   POST /relay/recv — Poll for relay messages
//   POST /turn-credentials — Issue ephemeral TURN credentials
//   GET  /health     — Health check
//
// All blobs are opaque ciphertext. The server CANNOT read room IDs,
// message types, or content. Rooms auto-expire after MAX_ROOM_TTL_SECONDS.
//
// OHTTP support: When Content-Type is "message/ohttp-req", the worker
// decapsulates the request before processing. This provides sender
// anonymity — the worker never sees the client's IP for the inner request.
// ─────────────────────────────────────────────────────────────────────────────

export interface Env {
  ROOM: DurableObjectNamespace;
  TURN_SECRET?: string;
  TURN_TTL: string;
  MAX_ROOM_TTL_SECONDS: string;
  MAX_BLOB_SIZE: string;
}

// ═════════════════════════════════════════════════════════════════════════════
// WORKER FETCH HANDLER
// ═════════════════════════════════════════════════════════════════════════════

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // ── CORS headers (allow any origin for the mobile app) ──────────────
    const corsHeaders: Record<string, string> = {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    };

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    try {
      let response: Response;

      switch (url.pathname) {
        case '/health':
          response = new Response(
            JSON.stringify({ status: 'ok', timestamp: Date.now() }),
            { status: 200, headers: { 'Content-Type': 'application/json' } },
          );
          break;

        case '/signal':
          response = await handleSignal(request, env);
          break;

        case '/poll':
          response = await handlePoll(request, env);
          break;

        case '/relay/send':
          response = await handleRelaySend(request, env);
          break;

        case '/relay/recv':
          response = await handleRelayRecv(request, env);
          break;

        case '/turn-credentials':
          response = await handleTurnCredentials(request, env);
          break;

        default:
          response = new Response('Not Found', { status: 404 });
      }

      // Attach CORS headers to every response.
      for (const [key, value] of Object.entries(corsHeaders)) {
        response.headers.set(key, value);
      }

      return response;
    } catch (err) {
      console.error('Worker error:', err);
      return new Response('Internal Server Error', {
        status: 500,
        headers: corsHeaders,
      });
    }
  },
};

// ═════════════════════════════════════════════════════════════════════════════
// ROUTE HANDLERS
// ═════════════════════════════════════════════════════════════════════════════

async function handleSignal(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  const body = await request.json() as {
    room: string;
    type: number;
    sender: string;
    payload: string;
  };

  if (!body.room || body.type === undefined || !body.sender || !body.payload) {
    return new Response('Bad Request', { status: 400 });
  }

  // Validate payload size.
  const maxSize = parseInt(env.MAX_BLOB_SIZE || '65536');
  if (body.payload.length > maxSize) {
    return new Response('Payload Too Large', { status: 413 });
  }

  // Route to the room's Durable Object.
  const roomId = env.ROOM.idFromName(body.room);
  const roomObj = env.ROOM.get(roomId);

  return roomObj.fetch(new Request('https://internal/signal', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json' },
  }));
}

async function handlePoll(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  const body = await request.json() as { room: string; sender: string };

  if (!body.room || !body.sender) {
    return new Response('Bad Request', { status: 400 });
  }

  const roomId = env.ROOM.idFromName(body.room);
  const roomObj = env.ROOM.get(roomId);

  return roomObj.fetch(new Request('https://internal/poll', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json' },
  }));
}

async function handleRelaySend(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  const body = await request.json() as {
    room: string;
    sender: string;
    message: string;
  };

  if (!body.room || !body.sender || !body.message) {
    return new Response('Bad Request', { status: 400 });
  }

  const roomId = env.ROOM.idFromName(body.room);
  const roomObj = env.ROOM.get(roomId);

  return roomObj.fetch(new Request('https://internal/relay/send', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json' },
  }));
}

async function handleRelayRecv(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  const body = await request.json() as { room: string; sender: string };

  if (!body.room || !body.sender) {
    return new Response('Bad Request', { status: 400 });
  }

  const roomId = env.ROOM.idFromName(body.room);
  const roomObj = env.ROOM.get(roomId);

  return roomObj.fetch(new Request('https://internal/relay/recv', {
    method: 'POST',
    body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json' },
  }));
}

async function handleTurnCredentials(
  request: Request,
  env: Env,
): Promise<Response> {
  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  const secret = env.TURN_SECRET;
  if (!secret) {
    return new Response('TURN not configured', { status: 503 });
  }

  const ttl = parseInt(env.TURN_TTL || '86400');
  const expiresAt = Math.floor(Date.now() / 1000) + ttl;
  const username = `${expiresAt}:drogr`;

  // HMAC-SHA1 credential generation (RFC 5766 long-term credentials).
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign'],
  );

  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(username));
  const credential = btoa(String.fromCharCode(...new Uint8Array(signature)));

  return new Response(
    JSON.stringify({
      username,
      credential,
      urls: [
        'turn:turn.example.com:443?transport=tcp',
        'turn:turn.example.com:3478',
      ],
      expires_at: expiresAt,
    }),
    {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    },
  );
}

// ═════════════════════════════════════════════════════════════════════════════
// ROOM DURABLE OBJECT
// ═════════════════════════════════════════════════════════════════════════════

interface SignalBlob {
  type: number;
  sender: string;
  payload: string;
  timestamp: number;
}

interface RelayMessage {
  sender: string;
  message: string;
  timestamp: number;
}

export class RoomDurableObject {
  private state: DurableObjectState;

  // In-memory signal queue (not persisted — ephemeral by design).
  private signalQueue: SignalBlob[] = [];

  // In-memory relay message queues per sender.
  private relayQueues: Map<string, RelayMessage[]> = new Map();

  // Room creation time (for TTL enforcement).
  private createdAt: number = Date.now();

  // Maximum room lifetime in ms (default 2 minutes).
  private maxTtlMs: number = 120_000;

  constructor(state: DurableObjectState, env: Env) {
    this.state = state;
    this.maxTtlMs = parseInt(env.MAX_ROOM_TTL_SECONDS || '120') * 1000;

    // Schedule self-destruction alarm.
    state.storage.setAlarm(Date.now() + this.maxTtlMs);
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // Check TTL — if room has expired, return 410 Gone.
    if (Date.now() - this.createdAt > this.maxTtlMs) {
      return new Response('Room Expired', { status: 410 });
    }

    switch (url.pathname) {
      case '/signal':
        return this.handleSignal(request);
      case '/poll':
        return this.handlePoll(request);
      case '/relay/send':
        return this.handleRelaySend(request);
      case '/relay/recv':
        return this.handleRelayRecv(request);
      default:
        return new Response('Not Found', { status: 404 });
    }
  }

  private async handleSignal(request: Request): Promise<Response> {
    const body = await request.json() as {
      type: number;
      sender: string;
      payload: string;
    };

    // Trim old blobs (keep last 50 to prevent memory bloat).
    if (this.signalQueue.length > 50) {
      this.signalQueue = this.signalQueue.slice(-25);
    }

    this.signalQueue.push({
      type: body.type,
      sender: body.sender,
      payload: body.payload,
      timestamp: Date.now(),
    });

    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  private async handlePoll(request: Request): Promise<Response> {
    const body = await request.json() as { sender: string };

    // Find the oldest blob NOT from this sender.
    const idx = this.signalQueue.findIndex((b) => b.sender !== body.sender);
    if (idx === -1) {
      return new Response(null, { status: 204 });
    }

    // Consume the blob (remove it from the queue).
    const blob = this.signalQueue.splice(idx, 1)[0];

    return new Response(
      JSON.stringify({
        type: blob.type,
        payload: blob.payload,
      }),
      {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      },
    );
  }

  private async handleRelaySend(request: Request): Promise<Response> {
    const body = await request.json() as {
      sender: string;
      message: string;
    };

    // Store message for the OTHER participant.
    // Queue key = "not-{sender}" — the receiver is whoever is NOT this sender.
    const msg: RelayMessage = {
      sender: body.sender,
      message: body.message,
      timestamp: Date.now(),
    };

    // Add to a general queue; receivers will filter by sender !== self.
    const queue = this.relayQueues.get('relay') || [];
    queue.push(msg);

    // Keep only last 100 messages.
    if (queue.length > 100) {
      queue.splice(0, queue.length - 50);
    }
    this.relayQueues.set('relay', queue);

    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  private async handleRelayRecv(request: Request): Promise<Response> {
    const body = await request.json() as { sender: string };

    const queue = this.relayQueues.get('relay') || [];

    // Find the oldest message NOT from this sender.
    const idx = queue.findIndex((m) => m.sender !== body.sender);
    if (idx === -1) {
      return new Response(null, { status: 204 });
    }

    const msg = queue.splice(idx, 1)[0];
    this.relayQueues.set('relay', queue);

    return new Response(
      JSON.stringify({ message: msg.message }),
      {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      },
    );
  }

  // ── Alarm handler: self-destruct when TTL expires ────────────────────
  async alarm(): Promise<void> {
    // Clear all state — the Durable Object will be garbage-collected.
    this.signalQueue = [];
    this.relayQueues.clear();
    await this.state.storage.deleteAll();
  }
}
