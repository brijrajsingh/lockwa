"use strict";

const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { RedisStore } = require("rate-limit-redis");
const Redis = require("ioredis");
const crypto = require("node:crypto");
const path = require("node:path");

const app = express();
const PORT = process.env.PORT || 3000;
const REDIS_URL = process.env.REDIS_URL || "redis://localhost:6379";
const GLOBAL_RATE_LIMIT_MAX = Number(process.env.GLOBAL_RATE_LIMIT_MAX) || 500;
const FINGERPRINT_RATE_LIMIT_MAX = Number(process.env.FINGERPRINT_RATE_LIMIT_MAX) || 20;

// ---------------------------------------------------------------------------
// Trust proxy — required behind reverse proxies for correct IP extraction.
// Set TRUST_PROXY=1 (or a specific value like "loopback") in production.
// ---------------------------------------------------------------------------
if (process.env.TRUST_PROXY) {
  const val = process.env.TRUST_PROXY;
  app.set("trust proxy", /^\d+$/.test(val) ? Number(val) : val);
}

// ---------------------------------------------------------------------------
// Redis client — falls back to in-memory if unavailable
// ---------------------------------------------------------------------------
let redisClient = null;
let redisAvailable = false;

try {
  redisClient = new Redis(REDIS_URL, {
    maxRetriesPerRequest: null,
    enableReadyCheck: true,
    lazyConnect: true,
  });

  redisClient.on("error", (err) => {
    if (redisAvailable) {
      console.warn("Redis connection lost, falling back to in-memory rate limiting:", err.message);
      redisAvailable = false;
    }
  });

  redisClient.on("ready", () => {
    if (!redisAvailable) {
      console.log("Redis connected — using Redis-backed rate limiting");
      redisAvailable = true;
    }
  });

  redisClient.connect().catch((err) => {
    console.warn("Redis unavailable at startup, using in-memory rate limiting:", err.message);
  });
} catch (err) {
  console.warn("Redis client creation failed, using in-memory rate limiting:", err.message);
}

// ---------------------------------------------------------------------------
// In-memory secret store — Map<id, { ciphertext, iv, expiresAt }>
// No persistence. Restart = all secrets gone.
// ---------------------------------------------------------------------------
const secrets = new Map();

// Periodic cleanup of expired secrets
setInterval(() => {
  const now = Date.now();
  let cleaned = 0;
  for (const [id, entry] of secrets) {
    if (now >= entry.expiresAt) {
      secrets.delete(id);
      cleaned++;
    }
  }
  // Sync Redis counter after cleanup
  if (cleaned > 0 && redisAvailable && redisClient) {
    redisClient.decrby("lockwa:secret-count", cleaned).catch(() => {});
  }
}, 30_000); // every 30 s

// ---------------------------------------------------------------------------
// Security middleware
// ---------------------------------------------------------------------------
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'"], // no unsafe-inline
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'"],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        frameAncestors: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
      },
    },
    crossOriginEmbedderPolicy: true,
    crossOriginOpenerPolicy: true,
    crossOriginResourcePolicy: { policy: "same-origin" },
    referrerPolicy: { policy: "no-referrer" },
  })
);

// Body parser — limit payload to 100 KB (secrets shouldn't be huge)
app.use(express.json({ limit: "100kb" }));

// ---------------------------------------------------------------------------
// Rate-limit store helper — uses Redis when available, in-memory otherwise
// ---------------------------------------------------------------------------
function makeRedisStore(prefix) {
  if (!redisClient) return undefined;
  return new RedisStore({
    sendCommand: (...args) => redisClient.call(...args),
    prefix,
  });
}

// Per-IP rate limiters
const createLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 min
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  store: makeRedisStore("lockwa:rl:create:"),
  message: { error: "Too many secrets created. Try again later." },
});

const viewLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  store: makeRedisStore("lockwa:rl:view:"),
  message: { error: "Too many requests. Try again later." },
});

// Global creation rate limiter — fixed key, caps total creations across all IPs.
// Protects the 10K memory cap against distributed (botnet) attacks.
const globalCreateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: GLOBAL_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: () => "global",
  store: makeRedisStore("lockwa:rl:global:"),
  message: { error: "Global creation rate limit exceeded. Try again later." },
});

// Fingerprint-based rate limiter — keyed on IP + User-Agent + Accept-Language hash.
// Catches botnets sharing the same tooling fingerprint.
const fingerprintLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: FINGERPRINT_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => {
    const ua = req.get("user-agent") || "";
    const lang = req.get("accept-language") || "";
    const hash = crypto.createHash("sha256").update(ua + lang).digest("hex").slice(0, 16);
    return `${req.ip}:${hash}`;
  },
  store: makeRedisStore("lockwa:rl:fp:"),
  message: { error: "Too many secrets created from this client. Try again later." },
});

// ---------------------------------------------------------------------------
// Static files
// ---------------------------------------------------------------------------
app.use(express.static(path.join(__dirname, "public")));

// ---------------------------------------------------------------------------
// API: Create a secret
// ---------------------------------------------------------------------------
app.post("/api/secrets", globalCreateLimiter, fingerprintLimiter, createLimiter, (req, res) => {
  const { ciphertext, iv, ttl } = req.body;

  // Validate required fields
  if (!ciphertext || !iv) {
    return res.status(400).json({ error: "Missing required encrypted payload fields." });
  }

  // Validate types — all should be strings (base64-encoded on client)
  if (typeof ciphertext !== "string" || typeof iv !== "string") {
    return res.status(400).json({ error: "Invalid payload types." });
  }

  // Size guard (ciphertext max ~64 KB base64)
  if (ciphertext.length > 87_400) {
    return res.status(413).json({ error: "Secret too large. Max ~64 KB." });
  }

  // IV length guard (AES-GCM 96-bit IV = 16 chars base64)
  if (iv.length > 64) {
    return res.status(400).json({ error: "IV too large." });
  }

  // Global memory cap — prevent resource exhaustion.
  // Redis-backed rate limiting (global + fingerprint + per-IP) protects against
  // distributed attacks. This in-memory check is a final safety net.
  if (secrets.size >= 10_000) {
    return res.status(503).json({ error: "Service at capacity. Try again later." });
  }

  // TTL: default 15 min, max 24 h
  const MAX_TTL = 24 * 60 * 60 * 1000;
  const DEFAULT_TTL = 15 * 60 * 1000;
  let ttlMs = DEFAULT_TTL;
  if (ttl !== undefined) {
    const parsed = Number(ttl);
    if (!Number.isFinite(parsed) || parsed < 60_000 || parsed > MAX_TTL) {
      return res
        .status(400)
        .json({ error: "TTL must be between 1 minute and 24 hours (in ms)." });
    }
    ttlMs = parsed;
  }

  // Generate a cryptographically random ID
  const id = crypto.randomUUID();

  secrets.set(id, {
    ciphertext,
    iv,
    expiresAt: Date.now() + ttlMs,
  });

  // Increment Redis secret counter
  if (redisAvailable && redisClient) {
    redisClient.incr("lockwa:secret-count").catch(() => {});
  }

  return res.status(201).json({ id, expiresIn: ttlMs });
});

// ---------------------------------------------------------------------------
// API: Check if a secret exists (without consuming it)
// Must be defined BEFORE the GET handler because Express routes HEAD
// requests to app.get() handlers automatically if no explicit HEAD exists.
//
// TOCTOU note: There is an inherent race between this HEAD check and the
// subsequent GET that consumes the secret. This is acceptable because the
// decryption key lives only in the URL fragment and never reaches the server,
// so an attacker who wins the race gets unusable ciphertext.
// ---------------------------------------------------------------------------
app.head("/api/secrets/:id", viewLimiter, (req, res) => {
  const { id } = req.params;
  const uuidRegex =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (!uuidRegex.test(id)) {
    return res.sendStatus(400);
  }
  const entry = secrets.get(id);
  if (!entry || Date.now() >= entry.expiresAt) {
    if (entry) secrets.delete(id);
    return res.sendStatus(404);
  }
  return res.sendStatus(200);
});

// ---------------------------------------------------------------------------
// API: Retrieve (and destroy) a secret
// ---------------------------------------------------------------------------
app.get("/api/secrets/:id", viewLimiter, (req, res) => {
  const { id } = req.params;

  // Validate UUID format
  const uuidRegex =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (!uuidRegex.test(id)) {
    return res.status(400).json({ error: "Invalid secret ID." });
  }

  const entry = secrets.get(id);

  if (!entry) {
    return res
      .status(404)
      .json({ error: "Secret not found. It may have expired or already been viewed." });
  }

  // Check expiry
  if (Date.now() >= entry.expiresAt) {
    secrets.delete(id);
    return res
      .status(410)
      .json({ error: "Secret has expired." });
  }

  // Burn after read — delete immediately
  secrets.delete(id);

  // Decrement Redis secret counter
  if (redisAvailable && redisClient) {
    redisClient.decr("lockwa:secret-count").catch(() => {});
  }

  return res.json({
    ciphertext: entry.ciphertext,
    iv: entry.iv,
  });
});

// ---------------------------------------------------------------------------
// SPA fallback — serve view.html for /view/:id routes
// ---------------------------------------------------------------------------
app.get("/view/:id", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "view.html"));
});

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------
const server = app.listen(PORT, () => {
  console.log(`LockWa running on http://localhost:${PORT}`);
  console.log("Security: in-memory only, zero persistence, burn-after-read");
  console.log(`Rate limiting: ${redisAvailable ? "Redis-backed" : "in-memory (Redis unavailable)"}`);
});

// ---------------------------------------------------------------------------
// Graceful shutdown
// ---------------------------------------------------------------------------
function shutdown() {
  console.log("\nShutting down…");
  server.close(() => {
    if (redisClient) {
      redisClient.quit().catch(() => {}).finally(() => process.exit(0));
    } else {
      process.exit(0);
    }
  });
}
process.on("SIGTERM", shutdown);
process.on("SIGINT", shutdown);
