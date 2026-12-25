const express = require('express');
const http = require('http');
const { WebSocketServer } = require('ws');
const cors = require('cors');
const helmet = require('helmet');
const crypto = require('crypto');
require('dotenv').config();

const PORT = parseInt(process.env.PORT || '10000', 10);
const REDIS_URL = process.env.REDIS_URL || '';
const SUPABASE_URL = process.env.SUPABASE_URL || '';
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '*').split(',');
const TURN_USER = process.env.TURN_USER || '';
const TURN_PASSWORD = process.env.TURN_PASSWORD || '';


// ========== Redis (optionnel) ==========
let redis = null;
if (REDIS_URL) {
  try {
    const Redis = require('ioredis');
    redis = new Redis(REDIS_URL, {
      maxRetriesPerRequest: 3,
      enableReadyCheck: true,
      lazyConnect: true,
      retryStrategy: (times) => Math.min(times * 200, 3000),
    });
    redis.on('error', (e) => console.warn('[Redis]', e.message));
  } catch (e) {
    console.warn('[Redis] module non disponible');
  }
}

// ========== Supabase (optionnel) ==========
let supabase = null;
if (SUPABASE_URL && SUPABASE_KEY) {
  try {
    const { createClient } = require('@supabase/supabase-js');
    supabase = createClient(SUPABASE_URL, SUPABASE_KEY, {
      auth: { persistSession: false },
    });
  } catch (e) {
    console.warn('[Supabase] module non disponible');
  }
}

// ========== State ==========
const clients = new Map(); // sessionId -> { ws, sessionId, role, passwordHash, connectedAt, remoteSessionId }

function send(ws, data) {
  if (ws.readyState === 1) { // OPEN
    ws.send(JSON.stringify(data));
  }
}

async function setSessionInRedis(sessionId, data, ttlSeconds = 7200) {
  if (!redis) return;
  try {
    await redis.setex(`lixe:session:${sessionId}`, ttlSeconds, JSON.stringify(data));
  } catch (_) {}
}

async function deleteSessionFromRedis(sessionId) {
  if (!redis) return;
  try {
    await redis.del(`lixe:session:${sessionId}`);
  } catch (_) {}
}

async function logConnection(sessionId, remoteId, action) {
  if (!supabase) return;
  try {
    await supabase.from('connection_logs').insert({
      session_id: sessionId,
      remote_id: remoteId,
      action,
      created_at: new Date().toISOString(),
    });
  } catch (_) {}
}

// ========== Express ==========
const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED_ORIGINS.includes('*') || ALLOWED_ORIGINS.includes(origin)) {
      cb(null, true);
    } else {
      cb(new Error('CORS'));
    }
  },
}));
app.use(express.json());

app.get('/', (_req, res) => {
  res.json({
    service: 'Lixe Signaling Server',
    version: '1.1.0',
    status: 'ok',
    features: {
      redis: !!redis,
      supabase: !!supabase,
      turn: !!(TURN_USER && TURN_PASSWORD) ? 'server-config (/ice-config)' : 'not configured',
    },
    time: new Date().toISOString(),
  });
});

app.get('/ice-config', (req, res) => {
  const iceServers = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun2.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' },
  ];
  if (TURN_USER && TURN_PASSWORD) {
    for (const host of ['a.relay.metered.ca', 'standard.relay.metered.ca']) {
      iceServers.push({
        urls: [
          `turn:${host}:80`,
          `turn:${host}:80?transport=tcp`,
          `turn:${host}:443`,
          `turn:${host}:443?transport=tcp`,
          `turns:${host}:443`,
          `turns:${host}:443?transport=tcp`,
        ],
        username: TURN_USER,
        credential: TURN_PASSWORD,
      });
    }
  }
  res.set('Cache-Control', 'no-store');
  res.json({ iceServers });
});

app.get('/health', async (_req, res) => {
  let redisOk = true;
  if (redis) {
    try {
      await redis.ping();
    } catch {
      redisOk = false;
    }
  }
  res.status(redisOk ? 200 : 503).json({
    status: redisOk ? 'healthy' : 'degraded',
    redis: redis ? (redisOk ? 'ok' : 'error') : 'disabled',
    supabase: supabase ? 'configured' : 'disabled',
  });
});

// ========== WebSocket ==========
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: '/ws' });

// Ferme les connexions mortes (réseau mobile coupé sans fermeture propre)
setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) { ws.terminate(); continue; }
    ws.isAlive = false;
    ws.ping();
  }
}, 30000);

wss.on('connection', (ws, req) => {
  ws.isAlive = true;
  ws.on('pong', () => { ws.isAlive = true; });
  const clientIp = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
  console.log(`[WS] connect ${clientIp}`);

  let currentSessionId = null;

  ws.on('message', async (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return send(ws, { type: 'error', message: 'JSON invalide' });
    }

    const { type } = msg;

    try {
      switch (type) {
        case 'register': {
          const { sessionId, role, passwordHash, capabilities } = msg;
          if (!sessionId || role !== 'host' || !passwordHash) {
            return send(ws, { type: 'error', message: 'Paramètres register invalides' });
          }

          // Reconnexion : seul le même hôte (même mot de passe) peut remplacer
          const old = clients.get(sessionId);
          if (old && old.ws !== ws) {
            if (old.role !== 'host' || old.passwordHash !== passwordHash) {
              return send(ws, { type: 'error', message: 'ID déjà utilisé' });
            }
            old.ws.close();
          }

          currentSessionId = sessionId;
          clients.set(sessionId, {
            ws,
            sessionId,
            role: 'host',
            passwordHash,
            connectedAt: Date.now(),
          });

          await setSessionInRedis(sessionId, {
            role: 'host',
            passwordHash,
            capabilities: capabilities || {},
            status: 'online',
            connectedAt: Date.now(),
          });

          send(ws, { type: 'registered', sessionId });
          console.log(`[HOST] ${sessionId} online`);
          break;
        }

        case 'connect': {
          const { sessionId: targetId, passwordHash, from, device } = msg;
          if (!targetId || !passwordHash || !from) {
            return send(ws, { type: 'error', message: 'Paramètres connect invalides' });
          }

          const host = clients.get(targetId);
          if (!host || host.role !== 'host') {
            return send(ws, { type: 'error', message: 'Hôte introuvable ou hors ligne' });
          }

          if (host.passwordHash !== passwordHash) {
            await logConnection(targetId, from, 'reject');
            return send(ws, { type: 'error', message: 'Mot de passe incorrect' });
          }

          const existing = clients.get(from);
          if (existing && existing.ws !== ws) {
            // Reconnexion automatique : l'ancienne liaison (souvent déjà morte) est remplacée
            try { existing.ws.terminate(); } catch (_) {}
            clients.delete(from);
          }

          currentSessionId = from;
          clients.set(from, {
            ws,
            sessionId: from,
            role: 'client',
            connectedAt: Date.now(),
            remoteSessionId: targetId,
            passwordHash,
          });

          // Le host affichera le dialogue de consentement
          send(host.ws, {
            type: 'offer_request',
            from,
            sessionId: targetId,
            passwordHash,
            device: typeof device === 'string' ? device.slice(0, 64) : undefined,
          });

          send(ws, { type: 'connecting', to: targetId });
          break;
        }

        case 'offer':
        case 'answer':
        case 'ice': {
          const targetId = msg.to;
          if (!targetId) return;
          // Relais uniquement entre un hôte et un client authentifié par 'connect'
          const peers = pairedPeers(ws, currentSessionId, targetId);
          if (!peers) return send(ws, { type: 'error', message: 'Non autorisé' });
          const { sender, target } = peers;
          const relay = { ...msg, from: currentSessionId };
          delete relay.passwordHash;
          if (sender.role === 'client') relay.passwordHash = sender.passwordHash;
          send(target.ws, relay);
          break;
        }

        case 'accept': {
          // L'hôte a accepté : le client peut envoyer son offre
          const peers = pairedPeers(ws, currentSessionId, msg.to);
          if (peers && peers.sender.role === 'host') {
            send(peers.target.ws, { type: 'accepted', from: currentSessionId });
          }
          break;
        }

        case 'reject': {
          const targetId = msg.to;
          const peers = pairedPeers(ws, currentSessionId, targetId);
          if (peers) {
            send(peers.target.ws, {
              type: 'reject',
              reason: msg.reason || 'Refusé',
              from: currentSessionId,
            });
            await logConnection(msg.sessionId || currentSessionId || '', targetId, 'reject');
          }
          break;
        }

        case 'disconnect': {
          if (currentSessionId) await cleanupClient(currentSessionId, ws);
          break;
        }

        case 'ping': {
          send(ws, { type: 'pong', sessionId: currentSessionId });
          break;
        }

        default:
          send(ws, { type: 'error', message: `Type inconnu: ${type}` });
      }
    } catch (err) {
      console.error('Handler error:', err.message || err);
      send(ws, { type: 'error', message: 'Erreur serveur' });
    }
  });

  ws.on('close', async () => {
    if (currentSessionId) await cleanupClient(currentSessionId, ws);
    console.log(`[WS] close ${currentSessionId || 'unknown'}`);
  });

  ws.on('error', (err) => console.error('[WS] error', err.message));
});

function pairedPeers(ws, fromId, toId) {
  const sender = clients.get(fromId);
  const target = clients.get(toId);
  if (!sender || !target || sender.ws !== ws) return null;
  const paired =
    (sender.role === 'client' && target.role === 'host' && sender.remoteSessionId === toId) ||
    (sender.role === 'host' && target.role === 'client' && target.remoteSessionId === fromId);
  return paired ? { sender, target } : null;
}

async function cleanupClient(sessionId, ws) {
  const client = clients.get(sessionId);
  // Une ancienne connexion qui se ferme ne doit pas effacer la nouvelle
  if (!client || client.ws !== ws) return;

  clients.delete(sessionId);
  await deleteSessionFromRedis(sessionId);

  if (client.role === 'client' && client.remoteSessionId) {
    const host = clients.get(client.remoteSessionId);
    if (host) send(host.ws, { type: 'peer_disconnected', from: sessionId });
    await logConnection(client.remoteSessionId, sessionId, 'disconnect');
  } else if (client.role === 'host') {
    await logConnection(sessionId, 'system', 'disconnect');
  }
}

// ========== Démarrage ==========
async function start() {
  if (redis) {
    try {
      await redis.connect();
      console.log('✓ Redis connecté');
    } catch (e) {
      console.warn('⚠ Redis indisponible – mode mémoire seule:', e.message);
      redis.disconnect(); // arrête les tentatives de reconnexion
      redis = null;
    }
  } else {
    console.log('ℹ Redis non configuré – mode mémoire seule');
  }

  if (supabase) {
    console.log('✓ Supabase configuré');
  } else {
    console.log('ℹ Supabase non configuré – logs désactivés');
  }

  server.listen(PORT, () => {
    console.log(`✓ Lixe Signaling Server :${PORT}`);
    console.log(`  WS   → ws://0.0.0.0:${PORT}/ws`);
    console.log(`  HTTP → http://0.0.0.0:${PORT}/health`);
  });
}

start();

process.on('SIGTERM', async () => {
  console.log('Arrêt...');
  wss.close();
  if (redis) {
    try { await redis.quit(); } catch (_) {}
  }
  process.exit(0);
});
