# DRØGR Signaling Worker

Production-ready dead-drop signaling server for DRØGR, built on Cloudflare Workers + Durable Objects.

## Architecture

```
Client A ──OHTTP──→ CF Worker ──→ Durable Object (Room) ←── CF Worker ←──OHTTP── Client B
```

Each room maps to a Durable Object instance that holds:
- **Signal queue**: SDP offers, answers, ICE candidates (auto-trimmed to last 50)
- **Relay queue**: Encrypted data messages for HTTP fallback (auto-trimmed to last 100)
- **TTL alarm**: Rooms self-destruct after 2 minutes (configurable)

The server **never** sees plaintext — all payloads are AES-256-GCM encrypted by the client before transit.

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/signal` | Post an encrypted signaling blob |
| `POST` | `/poll` | Poll for blobs addressed to a room |
| `POST` | `/relay/send` | Send an encrypted relay message |
| `POST` | `/relay/recv` | Poll for relay messages |
| `POST` | `/turn-credentials` | Get ephemeral TURN credentials |
| `GET` | `/health` | Health check |

## Setup

```bash
cd worker
npm install
npx wrangler secret put TURN_SECRET    # HMAC secret for TURN credentials
npx wrangler deploy                     # Deploy to Cloudflare
```

## Local Development

```bash
npx wrangler dev
```

## Configuration

Edit `wrangler.toml`:
- `MAX_ROOM_TTL_SECONDS`: How long rooms persist (default: 120)
- `MAX_BLOB_SIZE`: Max signaling blob size in bytes (default: 65536)
- `TURN_TTL`: TURN credential lifetime in seconds (default: 86400)
