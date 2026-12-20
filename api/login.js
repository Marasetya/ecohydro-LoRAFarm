import { checkCredentials, createSession, isLoginConfigured } from './_auth.js';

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

  const { username, password } = req.body || {};
  if (!checkCredentials(username, password)) {
    return res.status(401).json({
      ok: false,
      error: 'Username atau password salah.'
    });
  }

  return res.status(200).json({ ok: true, role: 'admin', ...createSession() });
}
