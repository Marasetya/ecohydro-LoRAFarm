import { checkCredentials, createSession, isLoginConfigured } from './_auth.js';
import { MAX_FAILS, clientIp, ipKey, loadGuard, lockedFor, recordFailure, clearFailures } from './_guard.js';

const minutes = (ms) => Math.max(1, Math.ceil(ms / 60000));

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  if (!isLoginConfigured()) {
    return res.status(503).json({
      ok: false,
      error: 'Login belum diaktifkan. Isi ADMIN_USERNAME, ADMIN_PASSWORD, dan ADMIN_SESSION_TOKEN di Vercel, lalu deploy ulang.',
    });
  }

  const key = ipKey(clientIp(req));
  const table = await loadGuard();

  // Saat terkunci, kata sandi yang benar pun ditolak; kalau tidak, penebak tahu kapan tebakannya benar
  const wait = lockedFor(table, key);
  if (wait) {
    res.setHeader('Retry-After', String(Math.ceil(wait / 1000)));
    return res.status(429).json({
      ok: false,
      error: `Terlalu banyak percobaan gagal. Coba lagi dalam ${minutes(wait)} menit.`,
    });
  }

  const { username, password } = req.body || {};
  if (!checkCredentials(username, password)) {
    const entry = await recordFailure(table, key);
    if (entry.until) {
      res.setHeader('Retry-After', String(Math.ceil((entry.until - Date.now()) / 1000)));
      return res.status(429).json({
        ok: false,
        error: `Username atau password salah ${MAX_FAILS} kali. Login dikunci ${minutes(entry.until - Date.now())} menit.`,
      });
    }
    const left = MAX_FAILS - entry.n;
    return res.status(401).json({
      ok: false,
      error: `Username atau password salah. Sisa ${left} percobaan sebelum dikunci 15 menit.`,
    });
  }

  await clearFailures(table, key);
  return res.status(200).json({ ok: true, role: 'admin', ...createSession() });
}
