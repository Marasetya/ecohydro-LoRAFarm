// api/_auth.js - Sesi operator bertanda tangan dan berbatas waktu.
// Awalan garis bawah membuat Vercel tidak menjadikan file ini endpoint publik.
import crypto from 'crypto';

const SESSION_MS = 8 * 60 * 60 * 1000;

// Sengaja tanpa nilai bawaan: login ditutup sampai ketiganya diisi di Vercel
function getConfig() {
  const username = process.env.ADMIN_USERNAME;
  const password = process.env.ADMIN_PASSWORD;
  const secret = process.env.ADMIN_SESSION_TOKEN;
  return username && password && secret ? { username, password, secret } : null;
}

const hmac = (key, text) => crypto.createHmac('sha256', key).update(text).digest();

// Perbandingan berwaktu tetap; hash menyamakan panjang kedua nilai
function safeEqual(a, b) {
  const key = crypto.randomBytes(32);
  return crypto.timingSafeEqual(hmac(key, String(a)), hmac(key, String(b)));
}

// Username dan password ikut menjadi kunci, jadi menggantinya langsung mematikan semua sesi lama
function sign(config, expiresAt) {
  const key = hmac(config.secret, JSON.stringify([config.username, config.password]));
  return hmac(key, String(expiresAt)).toString('hex');
}

export function isLoginConfigured() {
  return getConfig() !== null;
}

export function checkCredentials(username, password) {
  const config = getConfig();
  if (!config) return false;
  const userOk = safeEqual(username, config.username);
  const passOk = safeEqual(password, config.password);
  return userOk && passOk;
}

export function createSession(now = Date.now()) {
  const expiresAt = now + SESSION_MS;
  return { token: `${expiresAt}.${sign(getConfig(), expiresAt)}`, expiresAt };
}

export function isValidSession(authHeader) {
  const config = getConfig();
  const match = /^Bearer (\d{1,15})\.([0-9a-f]{64})$/.exec(authHeader || '');
  if (!config || !match) return false;
  const [, expiresAt, signature] = match;
  return safeEqual(signature, sign(config, expiresAt)) && Date.now() < Number(expiresAt);
}
