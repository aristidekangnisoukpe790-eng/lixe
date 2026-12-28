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
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || '';   // facultatif (clé publique) ; sinon la clé service sert aux appels Auth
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
app.set('trust proxy', 1);
app.use(express.json({ limit: '50kb' }));

// ======================= COMPTES / APPAREILS / SESSIONS =======================
// ============================================================
// Lixe - Comptes, appareils et sessions de contrôle
//   user_id    : propriétaire du compte (Supabase Auth)
//   device_id  : un appareil enregistré du compte
//   session_id : une session de contrôle à distance (control_sessions)
// Les clients ne connaissent jamais la clé Supabase : tout passe par ces routes.
// ============================================================
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const PLATFORMS = ['android', 'windows', 'ios', 'linux', 'macos'];

function createAccounts(opts) {
  const { app, supabase, supabaseUrl, anonKey, serviceKey, clients, send } = opts;
  const R = () => opts.redis;   // Redis peut être désactivé après le démarrage
  const authRequired = !!supabase && process.env.REQUIRE_AUTH !== 'false';

  // ---------- petits caches mémoire (jeton -> utilisateur, appareil) ----------
  const tokenCache = new Map();   // jwt -> { user, exp }
  const deviceCache = new Map();  // deviceId -> { dev, exp }
  const presence = new Map();     // deviceId -> timestamp (secours si pas de Redis)
  const TTL = 60 * 1000;

  function cacheGet(map, key) {
    const e = map.get(key);
    if (e && e.exp > Date.now()) return e.v;
    map.delete(key);
    return null;
  }
  function cacheSet(map, key, v) {
    if (map.size > 5000) map.clear();
    map.set(key, { v, exp: Date.now() + TTL });
  }

  // Client Supabase jetable pour Auth : ne partage jamais de session avec le client "service role"
  function authClient() {
    const { createClient } = require('@supabase/supabase-js');
    return createClient(supabaseUrl, anonKey || serviceKey, {
      auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    });
  }

  async function verifyToken(jwt) {
    if (!supabase || typeof jwt !== 'string' || jwt.length < 20 || jwt.length > 4096) return null;
    const hit = cacheGet(tokenCache, jwt);
    if (hit) return hit;
    try {
      const { data, error } = await supabase.auth.getUser(jwt);
      if (error || !data || !data.user) return null;
      const user = { id: data.user.id, email: data.user.email };
      cacheSet(tokenCache, jwt, user);
      return user;
    } catch (_) {
      return null;
    }
  }

  async function getDevice(deviceId) {
    if (!supabase || typeof deviceId !== 'string' || !/^[0-9a-f-]{36}$/i.test(deviceId)) return null;
    const hit = cacheGet(deviceCache, deviceId);
    if (hit) return hit;
    const { data } = await supabase.from('devices').select('id,user_id,name,platform,revoked_at').eq('id', deviceId).maybeSingle();
    if (data) cacheSet(deviceCache, deviceId, data);
    return data || null;
  }

  // Vérifie jeton + appareil (appartient bien à ce compte et n'est pas révoqué).
  // Retourne { userId, deviceId, deviceName } ou { error: code }.
  async function authenticate(accessToken, deviceId) {
    if (!authRequired) return { userId: null, deviceId: deviceId || null, deviceName: null };
    const user = await verifyToken(accessToken);
    if (!user) return { error: 'auth_required' };
    const dev = await getDevice(deviceId);
    if (!dev || dev.user_id !== user.id) return { error: 'device_unknown' };
    if (dev.revoked_at) return { error: 'device_revoked' };
    return { userId: user.id, deviceId: dev.id, deviceName: dev.name };
  }

  // ---------- journaux ----------
  function ipOf(req) {
    return String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim().slice(0, 64);
  }
  async function history(userId, event, req, deviceId) {
    if (!supabase) return;
    try {
      await supabase.from('login_history').insert({
        user_id: userId || null,
        device_id: deviceId || null,
        event,
        ip: req ? ipOf(req) : null,
        user_agent: req ? String(req.headers['user-agent'] || '').slice(0, 200) : null,
      });
    } catch (_) {}
  }

  // ---------- présence (Redis, sinon mémoire) ----------
  async function setPresence(deviceId, userId) {
    if (!deviceId) return;
    presence.set(deviceId, Date.now());
    if (R()) {
      try { await R().setex(`lixe:presence:${deviceId}`, 90, String(userId || '1')); } catch (_) {}
    }
    if (supabase) {
      // last_seen : au plus une écriture par minute et par appareil
      const k = `seen:${deviceId}`;
      const last = presence.get(k) || 0;
      if (Date.now() - last > 60000) {
        presence.set(k, Date.now());
        try { await supabase.from('devices').update({ last_seen: new Date().toISOString() }).eq('id', deviceId); } catch (_) {}
      }
    }
  }
  async function clearPresence(deviceId) {
    if (!deviceId) return;
    presence.delete(deviceId);
    if (R()) { try { await R().del(`lixe:presence:${deviceId}`); } catch (_) {} }
  }
  async function isOnline(deviceId) {
    for (const c of clients.values()) if (c.deviceId === deviceId && c.ws.readyState === 1) return true;
    if (R()) {
      try { return (await R().exists(`lixe:presence:${deviceId}`)) === 1; } catch (_) {}
    }
    return false;
  }

  // ---------- sessions de contrôle ----------
  async function startControlSession(host, client) {
    const row = {
      host_device_id: host.deviceId || null,
      controller_device_id: client.deviceId || null,
      host_user_id: host.userId || null,
      controller_user_id: client.userId || null,
      status: 'active',
    };
    let id = null;
    if (supabase && host.deviceId && client.deviceId) {
      try {
        const { data } = await supabase.from('control_sessions').insert(row).select('id').single();
        id = data && data.id;
      } catch (_) {}
    }
    if (!id) id = require('crypto').randomUUID();
    host.controlSessionId = id;
    client.controlSessionId = id;
    if (R()) {
      try { await R().setex(`lixe:control:${id}`, 7200, JSON.stringify({ host: host.deviceId, controller: client.deviceId })); } catch (_) {}
    }
    return id;
  }
  async function endControlSession(id, reason, status = 'ended') {
    if (!id) return;
    if (R()) { try { await R().del(`lixe:control:${id}`); } catch (_) {} }
    if (!supabase) return;
    try {
      await supabase.from('control_sessions')
        .update({ status, ended_at: new Date().toISOString(), end_reason: reason })
        .eq('id', id).eq('status', 'active');
    } catch (_) {}
  }
  async function logRejected(host, client, reason) {
    if (!supabase || !host.deviceId || !client.deviceId) return;
    try {
      await supabase.from('control_sessions').insert({
        host_device_id: host.deviceId, controller_device_id: client.deviceId,
        host_user_id: host.userId, controller_user_id: client.userId,
        status: 'rejected', ended_at: new Date().toISOString(), end_reason: reason || 'rejected',
      });
    } catch (_) {}
  }

  // ---------- limitation de débit sur /auth ----------
  const hits = new Map();
  function limit(max, windowMs) {
    return (req, res, next) => {
      const key = `${req.path}|${ipOf(req)}`;
      const now = Date.now();
      const h = (hits.get(key) || []).filter((t) => now - t < windowMs);
      if (h.length >= max) return res.status(429).json({ error: 'Trop de tentatives, réessayez dans une minute.' });
      h.push(now);
      hits.set(key, h);
      if (hits.size > 10000) hits.clear();
      next();
    };
  }
  setInterval(() => hits.clear(), 10 * 60 * 1000).unref();

  const needSupabase = (_req, res, next) =>
    supabase ? next() : res.status(503).json({ error: 'Service momentanément indisponible, réessayez plus tard.' });

  async function requireUser(req, res, next) {
    const h = String(req.headers.authorization || '');
    const user = await verifyToken(h.startsWith('Bearer ') ? h.slice(7) : '');
    if (!user) return res.status(401).json({ error: 'Session expirée, reconnectez-vous.', code: 'auth_required' });
    req.user = user;
    next();
  }

  function sessionPayload(s, user) {
    return {
      access_token: s.access_token,
      refresh_token: s.refresh_token,
      expires_at: s.expires_at,
      user: { id: user.id, email: user.email, name: (user.user_metadata && user.user_metadata.display_name) || null },
    };
  }

  function authMessage(error) {
    const m = String((error && error.message) || '').toLowerCase();
    if (m.includes('invalid login')) return 'E-mail ou mot de passe incorrect.';
    if (m.includes('email not confirmed')) return "Adresse e-mail non confirmée : ouvrez le lien reçu par e-mail.";
    if (m.includes('already registered') || m.includes('already been registered')) return 'Un compte existe déjà avec cet e-mail.';
    if (m.includes('rate limit')) return "Trop de demandes d'e-mail, réessayez plus tard.";
    if (m.includes('password')) return 'Mot de passe refusé (8 caractères minimum).';
    return 'Opération impossible pour le moment.';
  }

  // ======================= ROUTES : COMPTE =======================
  app.post('/auth/signup', limit(5, 60000), needSupabase, async (req, res) => {
    const email = String((req.body || {}).email || '').trim().toLowerCase();
    const password = String((req.body || {}).password || '');
    const name = String((req.body || {}).name || '').trim().slice(0, 60);
    if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Adresse e-mail invalide.' });
    if (password.length < 8 || password.length > 128) return res.status(400).json({ error: 'Le mot de passe doit contenir au moins 8 caractères.' });
    // Compte créé directement comme confirmé : aucun lien à ouvrir, aucun e-mail envoyé
    const { data: created, error } = await supabase.auth.admin.createUser({
      email, password, email_confirm: true, user_metadata: { display_name: name || email.split('@')[0] },
    });
    if (error) return res.status(400).json({ error: authMessage(error) });
    await history(created.user.id, 'signup', req);
    const { data, error: loginErr } = await authClient().auth.signInWithPassword({ email, password });
    if (loginErr || !data.session) return res.status(500).json({ error: 'Compte créé, connectez-vous.' });
    res.json(sessionPayload(data.session, data.user));
  });

  app.post('/auth/login', limit(10, 60000), needSupabase, async (req, res) => {
    const email = String((req.body || {}).email || '').trim().toLowerCase();
    const password = String((req.body || {}).password || '');
    if (!EMAIL_RE.test(email) || !password) return res.status(400).json({ error: 'E-mail et mot de passe requis.' });
    let { data, error } = await authClient().auth.signInWithPassword({ email, password });
    if (error && String(error.message || '').toLowerCase().includes('not confirmed')) {
      // Compte créé avant la suppression de la confirmation par e-mail : on le valide automatiquement
      try {
        for (let page = 1; page <= 5; page++) {
          const { data: list } = await supabase.auth.admin.listUsers({ page, perPage: 1000 });
          const u = ((list && list.users) || []).find((x) => String(x.email || '').toLowerCase() === email);
          if (u) { await supabase.auth.admin.updateUserById(u.id, { email_confirm: true }); break; }
          if (!list || !list.users || list.users.length < 1000) break;
        }
        ({ data, error } = await authClient().auth.signInWithPassword({ email, password }));
      } catch (_) {}
    }
    if (error || !data.session) {
      await history(null, 'login_failed', req);
      return res.status(401).json({ error: authMessage(error), code: String((error && error.message) || '').toLowerCase().includes('confirmed') ? 'email_not_confirmed' : 'invalid' });
    }
    await history(data.user.id, 'login', req);
    res.json(sessionPayload(data.session, data.user));
  });

  app.post('/auth/refresh', limit(60, 60000), needSupabase, async (req, res) => {
    const rt = String((req.body || {}).refresh_token || '');
    if (rt.length < 8) return res.status(400).json({ error: 'Jeton manquant.' });
    const { data, error } = await authClient().auth.refreshSession({ refresh_token: rt });
    if (error || !data.session) return res.status(401).json({ error: 'Session expirée, reconnectez-vous.', code: 'auth_required' });
    res.json(sessionPayload(data.session, data.user));
  });

  app.post('/auth/reset', limit(3, 60000), needSupabase, async (req, res) => {
    const email = String((req.body || {}).email || '').trim().toLowerCase();
    if (EMAIL_RE.test(email)) {
      try { await authClient().auth.resetPasswordForEmail(email); } catch (_) {}
    }
    // Même réponse que le compte existe ou non (pas de fuite d'information)
    res.json({ ok: true });
  });

  // Déconnexion du COMPTE : l'appareil reste enregistré, les sessions de contrôle en cours sont fermées
  app.post('/auth/logout', needSupabase, requireUser, async (req, res) => {
    const deviceId = String((req.body || {}).device_id || '');
    await history(req.user.id, 'logout', req, deviceId || null);
    for (const [sid, c] of [...clients.entries()]) {
      if (c.userId === req.user.id && (!deviceId || c.deviceId === deviceId)) {
        send(c.ws, { type: 'error', code: 'auth_required', message: 'Compte déconnecté.' });
        try { c.ws.close(); } catch (_) {}
      }
    }
    for (const [t, e] of [...tokenCache.entries()]) if (e.v && e.v.id === req.user.id) tokenCache.delete(t);
    res.json({ ok: true });
  });

  app.get('/me', needSupabase, requireUser, async (req, res) => {
    const [{ data: profile }, { data: sub }] = await Promise.all([
      supabase.from('profiles').select('id,email,display_name,created_at').eq('id', req.user.id).maybeSingle(),
      supabase.from('subscriptions').select('plan,status,max_devices,current_period_end').eq('user_id', req.user.id).maybeSingle(),
    ]);
    res.json({ profile, subscription: sub });
  });

  // Suppression du COMPTE et de toutes ses données (confirmation par mot de passe)
  app.delete('/me', limit(3, 60000), needSupabase, requireUser, async (req, res) => {
    const password = String((req.body || {}).password || '');
    const { error } = await authClient().auth.signInWithPassword({ email: req.user.email, password });
    if (error) return res.status(403).json({ error: 'Mot de passe incorrect.' });
    for (const c of [...clients.values()]) {
      if (c.userId === req.user.id) { send(c.ws, { type: 'error', code: 'auth_required', message: 'Compte supprimé.' }); try { c.ws.close(); } catch (_) {} }
    }
    const { error: delErr } = await supabase.auth.admin.deleteUser(req.user.id);   // cascade : profil, appareils, historique
    if (delErr) return res.status(500).json({ error: 'Suppression impossible pour le moment.' });
    tokenCache.clear(); deviceCache.clear();
    res.json({ ok: true });
  });

  // ======================= ROUTES : APPAREILS =======================
  // Enregistre (ou retrouve) l'appareil courant dans le compte.
  app.post('/devices', limit(30, 60000), needSupabase, requireUser, async (req, res) => {
    const b = req.body || {};
    const name = String(b.name || '').trim().slice(0, 60) || 'Appareil';
    const platform = PLATFORMS.includes(b.platform) ? b.platform : null;
    const appVersion = String(b.app_version || '').slice(0, 20) || null;
    const wanted = String(b.device_id || '');

    if (wanted) {
      const dev = await getDevice(wanted);
      if (dev && dev.user_id === req.user.id) {
        if (dev.revoked_at) return res.status(403).json({ error: 'Cet appareil a été retiré de votre compte.', code: 'device_revoked' });
        await supabase.from('devices').update({ name, platform, app_version: appVersion, last_seen: new Date().toISOString() }).eq('id', wanted);
        deviceCache.delete(wanted);
        return res.json({ device_id: wanted, name });
      }
      // identifiant inconnu ou d'un autre compte : on en crée un nouveau (jamais de reprise d'un appareil tiers)
    }

    const { data: sub } = await supabase.from('subscriptions').select('max_devices').eq('user_id', req.user.id).maybeSingle();
    const max = (sub && sub.max_devices) || 5;
    const { data: mine } = await supabase.from('devices').select('id').eq('user_id', req.user.id).is('revoked_at', null);
    if ((mine || []).length >= max) {
      return res.status(403).json({ error: `Limite de ${max} appareils atteinte : retirez un appareil pour en ajouter un autre.`, code: 'device_limit' });
    }
    // Filet de sécurité : le profil et l'abonnement doivent exister (créés normalement par le déclencheur SQL)
    await supabase.from('profiles').upsert({ id: req.user.id, email: req.user.email }, { onConflict: 'id', ignoreDuplicates: true });
    await supabase.from('subscriptions').upsert({ user_id: req.user.id }, { onConflict: 'user_id', ignoreDuplicates: true });
    const { data, error } = await supabase.from('devices')
      .insert({ user_id: req.user.id, name, platform, app_version: appVersion }).select('id').single();
    if (error || !data) {
      console.error('[devices] insert impossible :', error && (error.message || error.code || JSON.stringify(error)));
      return res.status(500).json({ error: "Enregistrement de l'appareil impossible." });
    }
    await history(req.user.id, 'device_added', req, data.id);
    res.json({ device_id: data.id, name });
  });

  app.get('/devices', needSupabase, requireUser, async (req, res) => {
    const { data } = await supabase.from('devices')
      .select('id,name,platform,created_at,last_seen').eq('user_id', req.user.id).is('revoked_at', null).order('created_at', { ascending: true });
    const list = [];
    for (const d of data || []) list.push({ ...d, online: await isOnline(d.id) });
    res.json({ devices: list });
  });

  app.patch('/devices/:id', needSupabase, requireUser, async (req, res) => {
    const name = String((req.body || {}).name || '').trim().slice(0, 60);
    if (!name) return res.status(400).json({ error: 'Nom requis.' });
    const { data } = await supabase.from('devices').update({ name }).eq('id', req.params.id).eq('user_id', req.user.id).is('revoked_at', null).select('id');
    deviceCache.delete(req.params.id);
    res.json({ ok: !!(data && data.length) });
  });

  // Retire UN appareil (téléphone perdu...) sans toucher au compte ni aux autres appareils
  app.delete('/devices/:id', needSupabase, requireUser, async (req, res) => {
    const id = req.params.id;
    const dev = await getDevice(id);
    if (!dev || dev.user_id !== req.user.id) return res.status(404).json({ error: 'Appareil introuvable.' });
    await supabase.from('devices').update({ revoked_at: new Date().toISOString() }).eq('id', id).eq('user_id', req.user.id);
    deviceCache.delete(id);
    await history(req.user.id, 'device_revoked', req, id);
    // Coupe immédiatement ses liaisons en cours
    for (const c of [...clients.values()]) {
      if (c.deviceId === id) {
        send(c.ws, { type: 'error', code: 'device_revoked', message: 'Cet appareil a été retiré du compte.' });
        try { c.ws.close(); } catch (_) {}
      }
    }
    await clearPresence(id);
    res.json({ ok: true });
  });

  // ======================= ROUTES : SESSIONS =======================
  app.get('/sessions', needSupabase, requireUser, async (req, res) => {
    const uid = req.user.id;
    const { data } = await supabase.from('control_sessions')
      .select('id,host_device_id,controller_device_id,status,started_at,ended_at,end_reason,host_user_id,controller_user_id')
      .or(`host_user_id.eq.${uid},controller_user_id.eq.${uid}`).order('started_at', { ascending: false }).limit(50);
    res.json({ sessions: data || [] });
  });

  return {
    authRequired, authenticate, verifyToken, setPresence, clearPresence,
    startControlSession, endControlSession, logRejected, history,
  };
}

const accounts = createAccounts({
  app, supabase, supabaseUrl: SUPABASE_URL, anonKey: SUPABASE_ANON_KEY, serviceKey: SUPABASE_KEY,
  get redis() { return redis; }, clients, send,
});

app.get('/', (_req, res) => {
  res.json({
    service: 'Lixe Signaling Server',
    version: '1.1.0',
    status: 'ok',
    features: {
      redis: !!redis,
      supabase: !!supabase,
      accounts: accounts.authRequired,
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
          const who = await accounts.authenticate(msg.accessToken, msg.deviceId);
          if (who.error) return denyAuth(ws, who.error);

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
            userId: who.userId,
            deviceId: who.deviceId,
            deviceName: who.deviceName,
          });
          accounts.setPresence(who.deviceId, who.userId);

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

          const who = await accounts.authenticate(msg.accessToken, msg.deviceId);
          if (who.error) return denyAuth(ws, who.error);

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
            userId: who.userId,
            deviceId: who.deviceId,
            deviceName: who.deviceName,
          });
          accounts.setPresence(who.deviceId, who.userId);

          // Le host affichera le dialogue de consentement
          send(host.ws, {
            type: 'offer_request',
            from,
            sessionId: targetId,
            passwordHash,
            device: typeof device === 'string' ? device.slice(0, 64) : undefined,
            fromDeviceName: who.deviceName || undefined,   // nom de l'appareil contrôleur, vérifié par le serveur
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
            const csid = await accounts.startControlSession(peers.sender, peers.target);
            send(peers.target.ws, { type: 'accepted', from: currentSessionId, controlSessionId: csid });
            send(ws, { type: 'session_started', controlSessionId: csid });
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
            await accounts.logRejected(peers.sender, peers.target, msg.reason);
          }
          break;
        }

        case 'disconnect': {
          if (currentSessionId) await cleanupClient(currentSessionId, ws);
          break;
        }

        case 'ping': {
          const me = clients.get(currentSessionId);
          if (me && me.deviceId) accounts.setPresence(me.deviceId, me.userId);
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

function denyAuth(ws, code) {
  const messages = {
    auth_required: 'Connexion au compte requise.',
    device_unknown: "Cet appareil n'est pas enregistré dans votre compte.",
    device_revoked: 'Cet appareil a été retiré de votre compte.',
  };
  send(ws, { type: 'error', code, message: messages[code] || 'Accès refusé.' });
}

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
  if (client.deviceId && ![...clients.values()].some((c) => c.deviceId === client.deviceId)) {
    await accounts.clearPresence(client.deviceId);
  }
  // La session de contrôle se termine ; les appareils restent enregistrés dans le compte
  if (client.controlSessionId) {
    await accounts.endControlSession(client.controlSessionId, client.role === 'host' ? 'host_left' : 'controller_left');
  }

  if (client.role === 'client' && client.remoteSessionId) {
    const host = clients.get(client.remoteSessionId);
    if (host && host.controlSessionId === client.controlSessionId) host.controlSessionId = null;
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
