// api/tb.js - Serverless Proxy ThingsBoard (Mendukung LoRa RSSI, Record Temporal, & Custom Host Admin)
let cachedToken = null;
let tokenExpiry = 0;
let cachedHost = null;

function isValidAdmin(req) {
  const authHeader = req.headers.authorization || '';
  const expectedToken = process.env.ADMIN_SESSION_TOKEN;
  if (!expectedToken) return false;
  return authHeader === `Bearer ${expectedToken}`;
}

function sanitizeHost(rawHost) {
  const fallback = (process.env.TB_HOST || 'https://thingsboard.cloud').trim().replace(/\/+$/, '');
  if (!rawHost || typeof rawHost !== 'string') return fallback;
  const cleaned = rawHost.trim().replace(/\/+$/, '');
  if (/^https?:\/\//i.test(cleaned)) {
    return cleaned;
  }
  return fallback;
}

function sanitizeDeviceId(rawId) {
  const fallback = (process.env.TB_DEVICE_ID || '').trim();
  if (!rawId || typeof rawId !== 'string') return fallback;
  const cleaned = rawId.trim();
  if (/^[0-9a-fA-F-]{32,36}$/.test(cleaned)) {
    return cleaned;
  }
  return fallback;
}

async function getTbToken(tbHost, username, password, forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedToken && cachedHost === tbHost && now < tokenExpiry) {
    return cachedToken;
  }

  const res = await fetch(`${tbHost}/api/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username, password }),
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`ThingsBoard Login Gagal (${res.status}): ${errText}`);
  }

  const data = await res.json();
  cachedToken = data.token;
  cachedHost = tbHost;
  tokenExpiry = now + 45 * 60 * 1000;
  return cachedToken;
}

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-TB-Host, X-TB-Device-Id');

  if (req.method === 'OPTIONS') {
    return res.status(200).end();
  }

  const username = process.env.TB_USERNAME;
  const password = process.env.TB_PASSWORD;

  const adminAuthorized = isValidAdmin(req);
  const customHost = adminAuthorized
    ? (req.headers['x-tb-host'] || req.query?.tbHost || req.body?.tbHost)
    : null;
  const customDeviceId = adminAuthorized
    ? (req.headers['x-tb-device-id'] || req.query?.tbDeviceId || req.body?.tbDeviceId)
    : null;

  const tbHost = sanitizeHost(customHost);
  const deviceId = sanitizeDeviceId(customDeviceId);

  if (!username || !password || !deviceId) {
    return res.status(500).json({
      error: 'Konfigurasi Environment Variables ThingsBoard belum lengkap di Vercel.',
      activeHost: tbHost,
    });
  }

  try {
    let token = await getTbToken(tbHost, username, password);

    const fetchWithRetry = async (url, options = {}) => {
      let response = await fetch(url, {
        ...options,
        headers: {
          ...(options.headers || {}),
          'X-Authorization': `Bearer ${token}`,
          'Content-Type': 'application/json',
        },
      });
      if (response.status === 401) {
        token = await getTbToken(tbHost, username, password, true);
        response = await fetch(url, {
          ...options,
          headers: {
            ...(options.headers || {}),
            'X-Authorization': `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
        });
      }
      return response;
    };

    if (req.method === 'GET') {
      const mode = req.query.mode || 'latest';
      // Mendukung kunci lengkap maupun kunci ringkas (t) dari gateway LoRa
      const keys = 'ph,tds,ec,water_temp,t,air_temp,humidity,rssi_lora,snr_lora,status,node_mode';

      if (mode === 'latest') {
        const tbRes = await fetchWithRetry(
          `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/values/timeseries?keys=${keys}`
        );
        if (!tbRes.ok) {
          throw new Error(`Gagal ambil telemetry terbaru (${tbRes.status})`);
        }
        const data = await tbRes.json();
        return res.status(200).json({
          ok: true,
          source: 'thingsboard',
          activeHost: tbHost,
          activeDeviceId: deviceId,
          telemetry: data,
        });
      }

      if (mode === 'history' || mode === 'records') {
        const range = req.query.range || '1h';
        const limit = Math.min(parseInt(req.query.limit || '120', 10) || 120, 500);
        const now = Date.now();
        const rangeMsMap = {
          '1h': 60 * 60 * 1000,
          '6h': 6 * 60 * 60 * 1000,
          '24h': 24 * 60 * 60 * 1000,
          '7d': 7 * 24 * 60 * 60 * 1000,
        };
        const duration = rangeMsMap[range] || rangeMsMap['1h'];
        const startTs = now - duration;

        const url = `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/values/timeseries?keys=${keys}&startTs=${startTs}&endTs=${now}&limit=${limit}&agg=NONE`;
        const tbRes = await fetchWithRetry(url);
        if (!tbRes.ok) {
          throw new Error(`Gagal ambil record historis (${tbRes.status})`);
        }
        const data = await tbRes.json();
        return res.status(200).json({
          ok: true,
          source: 'thingsboard',
          activeHost: tbHost,
          range,
          limit,
          telemetry: data,
        });
      }

      return res.status(400).json({ error: 'Parameter mode tidak dikenali.' });
    }

    if (req.method === 'POST') {
      if (!adminAuthorized) {
        return res.status(401).json({ error: 'Akses ditolak. Login Admin diperlukan.' });
      }

      const { action, method, params, attributes } = req.body || {};

      if (action === 'test_connection') {
        const testRes = await fetchWithRetry(`${tbHost}/api/device/${deviceId}`);
        if (!testRes.ok) {
          return res.status(testRes.status).json({
            ok: false,
            error: `Koneksi ke ${tbHost} gagal (HTTP ${testRes.status}). Periksa URL tunnel/IP dan Device ID.`,
          });
        }
        const deviceInfo = await testRes.json();
        return res.status(200).json({
          ok: true,
          message: `Terhubung ke "${deviceInfo.name || deviceId}"`,
          activeHost: tbHost,
          activeDeviceId: deviceId,
        });
      }

      if (action === 'rpc') {
        const rpcRes = await fetchWithRetry(`${tbHost}/api/plugins/rpc/oneway/${deviceId}`, {
          method: 'POST',
          body: JSON.stringify({
            method: method || 'setControl',
            params: params || {},
          }),
        });
        if (!rpcRes.ok) {
          const errMsg = await rpcRes.text();
          throw new Error(`RPC gagal (${rpcRes.status}): ${errMsg}`);
        }
        return res.status(200).json({ ok: true, message: `Perintah ${method} dikirim via Gateway` });
      }

      if (action === 'attributes') {
        const attrRes = await fetchWithRetry(
          `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/SHARED_SCOPE`,
          {
            method: 'POST',
            body: JSON.stringify(attributes || {}),
          }
        );
        if (!attrRes.ok) {
          const errMsg = await attrRes.text();
          throw new Error(`Update Shared Attributes gagal (${attrRes.status}): ${errMsg}`);
        }
        return res.status(200).json({ ok: true, message: 'Target ideal tersinkron ke ESP32' });
      }

      return res.status(400).json({ error: 'Action POST tidak valid.' });
    }

    return res.status(405).json({ error: 'Method tidak diizinkan.' });
  } catch (err) {
    return res.status(502).json({
      ok: false,
      error: err.message || 'Gagal terhubung ke server ThingsBoard',
      activeHost: tbHost,
    });
  }
}
