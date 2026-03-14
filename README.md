# LockWa

**Ephemeral secret sharing with zero-knowledge encryption.**

You're shipping fast. Deploys are flying, environments are spinning up, and a teammate on the other side of the world needs that API key *now*. Security policies are getting tighter (as they should), credential scanners flag every paste, Slack DMs are audited, and email is a compliance nightmare. But the work doesn't stop. Sometimes there is simply no option but to share a secret.

LockWa exists for exactly that moment. Drop in a password, a connection string, a token — it encrypts everything in your browser before the server ever sees a byte, generates a one-time link, and burns the data the instant it's read. No logs, no database, no trace. The encryption key never leaves the URL fragment, which means it never hits the wire. Share the link, the recipient opens it once, and it's gone forever.

Fast enough for the pace you actually work at. Secure enough for the policies you actually have to follow.

## Security model

| Layer | Detail |
|-------|--------|
| Encryption | AES-256-GCM via Web Crypto API — all encryption/decryption happens in the browser |
| Key management | Random 256-bit key encoded in URL fragment (`#key`) — fragments are **never** sent to the server |
| Storage | In-memory only (`Map`) — no database, no disk, no persistence across restarts |
| Access control | One-time read — secret is deleted immediately upon retrieval |
| Auto-expiry | Configurable TTL (5 min–24 hours), enforced server-side with periodic cleanup |
| Transport | Helmet CSP, CORS, referrer-policy, multi-layer rate limiting (per-IP, per-fingerprint, global — Redis-backed) |

The server **never sees plaintext**. It only stores encrypted ciphertext and deletes it after the first read.

## How it works

1. Sender types a secret in the browser
2. Browser generates a random AES-256-GCM key and encrypts the secret client-side
3. Encrypted ciphertext is sent to the server, which stores it with a UUID and TTL
4. A share URL is generated: `/view/{id}#base64url(key)` — the key stays in the URL fragment
5. Recipient opens the URL, clicks "Reveal", browser fetches ciphertext (server deletes it), and decrypts locally
6. Secret is displayed once. No trace remains anywhere.

## Quick start

```bash
# Start Redis (requires Docker)
docker compose up -d

# Install dependencies and start the server
npm install
npm start
```

Open `http://localhost:3000` in your browser.

> **No Docker?** The server falls back to in-memory rate limiting automatically if Redis is unavailable. You can skip the `docker compose` step for local development.

## Share with others via localtunnel

To quickly share the app over the internet without deploying, use [localtunnel](https://github.com/localtunnel/localtunnel):

1. Start the server (if not already running):

   ```bash
   npm start
   ```

2. In a separate terminal, start the tunnel:

   ```bash
   npx localtunnel --port 3000
   ```

3. localtunnel prints a public URL (for example `https://bright-cows-hammer.loca.lt`). Share that URL with anyone who needs to create or view secrets.

> **Note:** First-time visitors see a localtunnel confirmation page — they must click **Click to Continue** to reach the app. The tunnel stays active as long as the `npx localtunnel` process is running; press `Ctrl+C` to stop it.

## Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `3000` | Server port |
| `REDIS_URL` | `redis://localhost:6379` | Redis connection URL for rate-limit storage |
| `TRUST_PROXY` | *(unset)* | Set to `1` (or hops count / `loopback`) behind a reverse proxy for correct IP extraction |
| `GLOBAL_RATE_LIMIT_MAX` | `500` | Max secret creations across all IPs per 15-min window |
| `FINGERPRINT_RATE_LIMIT_MAX` | `20` | Max creations per IP+fingerprint combo per 15-min window |

## Project structure

```
lockwa/
├── server.js              # Express server — API + static files
├── docker-compose.yml     # Local Redis container
├── public/
│   ├── index.html         # Create secret page
│   ├── view.html          # View secret page
│   ├── css/style.css      # Styles
│   └── js/
│       ├── crypto.js      # Client-side AES-256-GCM encryption
│       ├── create.js      # Create page logic
│       └── view.js        # View page logic
├── package.json
└── .gitignore
```

## API

### `POST /api/secrets`

Create an encrypted secret.

**Body:**

```json
{
  "ciphertext": "<base64>",
  "iv": "<base64>",
  "salt": "<base64>",
  "ttl": 900000
}
```

**Response:** `201 Created`

```json
{
  "id": "uuid",
  "expiresIn": 900000
}
```

### `GET /api/secrets/:id`

Retrieve and permanently delete a secret. Returns the encrypted payload for client-side decryption.

### `HEAD /api/secrets/:id`

Check if a secret exists without consuming it.
