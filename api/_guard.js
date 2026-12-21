// api/_guard.js - Batas percobaan login per alamat IP.
// Vercel bisa menjalankan beberapa salinan fungsi sekaligus, jadi hitungan disimpan di
// atribut SERVER_SCOPE perangkat ThingsBoard (tidak terlihat oleh alat maupun pengunjung web).
// Kalau ThingsBoard tidak bisa dihubungi, hitungan di memori tetap dipakai sebagai cadangan.
import crypto from 'crypto';

export const MAX_FAILS = 5;
export const WINDOW_MS = 15 * 60 * 1000;
const GUARD_KEY = 'login_guard';
const MAX_ENTRIES = 300;

const memory = new Map();

export function clientIp(req) {
  const real = req.headers['x-real-ip'];
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return String(real || forwarded || req.socket?.remoteAddress || 'unknown');
}

// IP disimpan sebagai hash, bukan alamat aslinya
export function ipKey(ip) {
  const salt = process.env.ADMIN_SESSION_TOKEN || 'lorafarm';
  return crypto.createHmac('sha256', salt).update(ip).digest('hex').slice(0, 16);
}

function tbConfig() {
  const host = (process.env.TB_HOST || 'https://thingsboard.cloud').trim().replace(/\/+$/, '');
  const deviceId = (process.env.TB_DEVICE_ID || '').trim();
  const username = process.env.TB_USERNAME;
  const password = process.env.TB_PASSWORD;
  return username && password && deviceId ? { host, deviceId, username, password } : null;
}

let tbToken = null;
let tbTokenExpiry = 0;

async function tbFetch(cfg, path, options = {}) {
  for (let attempt = 0; attempt < 2; attempt++) {
    if (!tbToken || Date.now() > tbTokenExpiry || attempt === 1) {
      const login = await fetch(`${cfg.host}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: cfg.username, password: cfg.password }),
      });
      if (!login.ok) throw new Error(`login ${login.status}`);
      tbToken = (await login.json()).token;
      tbTokenExpiry = Date.now() + 45 * 60 * 1000;
    }
    const res = await fetch(`${cfg.host}${path}`, {
      ...options,
      headers: { 'Content-Type': 'application/json', 'X-Authorization': `Bearer ${tbToken}` },
    });
    if (res.status !== 401) return res;
  }
  throw new Error('ThingsBoard menolak token');
}

const attrPath = (cfg) => `/api/plugins/telemetry/DEVICE/${cfg.deviceId}`;

// Bentuk catatan: { [ipKey]: { n: jumlah gagal, first: waktu gagal pertama, until: terkunci sampai } }
function prune(table, now) {
  const kept = Object.entries(table || {})
    .filter(([, v]) => v && typeof v === 'object' && Math.max(v.until || 0, (v.first || 0) + WINDOW_MS) > now)
    .sort((a, b) => (b[1].first || 0) - (a[1].first || 0))
    .slice(0, MAX_ENTRIES);
  return Object.fromEntries(kept);
}

export async function loadGuard() {
  const cfg = tbConfig();
  if (!cfg) return null;
  try {
    const res = await tbFetch(cfg, `${attrPath(cfg)}/values/attributes/SERVER_SCOPE?keys=${GUARD_KEY}`);
    if (!res.ok) return null;
    const raw = (await res.json()).find((a) => a.key === GUARD_KEY)?.value;
    const table = typeof raw === 'string' ? JSON.parse(raw) : raw;
    return table && typeof table === 'object' ? table : {};
  } catch (_) {
    return null;
  }
}

async function saveGuard(table) {
  const cfg = tbConfig();
  if (!cfg) return;
  try {
    await tbFetch(cfg, `${attrPath(cfg)}/SERVER_SCOPE`, {
      method: 'POST',
      body: JSON.stringify({ [GUARD_KEY]: JSON.stringify(table) }),
    });
  } catch (_) {}
}

// Ambil catatan yang lebih ketat dari dua sumber (ThingsBoard dan memori)
function entryFor(table, key, now) {
  const candidates = [table?.[key], memory.get(key)].filter(
    (v) => v && Math.max(v.until || 0, (v.first || 0) + WINDOW_MS) > now
  );
  if (!candidates.length) return null;
  return candidates.reduce((a, b) => ((b.until || 0) > (a.until || 0) || b.n > a.n ? b : a));
}

// Sisa waktu terkunci dalam milidetik (0 = boleh mencoba)
export function lockedFor(table, key, now = Date.now()) {
  const e = entryFor(table, key, now);
  return e && e.until > now ? e.until - now : 0;
}

export async function recordFailure(table, key, now = Date.now()) {
  const prev = entryFor(table, key, now);
  const fresh = !prev || prev.first + WINDOW_MS <= now;
  const entry = fresh ? { n: 1, first: now, until: 0 } : { ...prev, n: prev.n + 1 };
  if (entry.n >= MAX_FAILS) entry.until = now + WINDOW_MS;
  memory.set(key, entry);
  if (table) await saveGuard({ ...prune(table, now), [key]: entry });
  return entry;
}

export async function clearFailures(table, key, now = Date.now()) {
  memory.delete(key);
  if (table && table[key]) {
    const next = prune(table, now);
    delete next[key];
    await saveGuard(next);
  }
}

// Untuk pengujian
export function _resetMemory() {
  memory.clear();
  tbToken = null;
  tbTokenExpiry = 0;
}
