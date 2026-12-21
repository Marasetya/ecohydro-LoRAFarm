// api/tb.js - Serverless Proxy ThingsBoard (Mendukung LoRa RSSI, Record Temporal, & Custom Host Admin)
import { isValidSession } from './_auth.js';

let cachedToken = null;
let tokenExpiry = 0;
let cachedHost = null;

const MINUTE = 60 * 1000;
const RANGE_MS = { '1h': 60 * MINUTE, '6h': 6 * 60 * MINUTE, '24h': 24 * 60 * MINUTE, '7d': 7 * 24 * 60 * MINUTE };
// Lebar rata-rata per titik; 0 = data mentah. Node mengirim tiap 30 detik, jadi rentang panjang
// harus dirata-ratakan supaya seluruh rentang terwakili, bukan hanya data terbarunya.
const BUCKET_MS = {
  history: { '1h': 0, '6h': 5 * MINUTE, '24h': 15 * MINUTE, '7d': 60 * MINUTE },
  records: { '1h': 0, '6h': 0, '24h': 5 * MINUTE, '7d': 30 * MINUTE },
};
// Cukup untuk 6 jam data mentah (720 paket + 720 heartbeat gateway)
const RAW_LIMIT = 2000;
const NUMERIC_KEYS = 'ph,tds,ec,water_temp,t,air_temp,temp,humidity,hum,rx_rssi,rx_age_s,rssi_lora';
const LATEST_KEYS = `${NUMERIC_KEYS},status,phFault,tdsFault,node_mode`;

// Catatan tindakan operator disimpan sebagai telemetri perangkat (satu kunci, isi JSON)
// supaya ikut tersimpan bersama data sensor dan bisa dipakai untuk analisis.
const ACTION_KEY = 'action_log';
const ACTION_UNITS = { ab: 'ml', ph_up: 'ml', ph_down: 'ml', air: 'liter', ganti: 'liter', kalibrasi: '', lain: '' };
const ACTION_MAX_AGE_MS = 30 * 24 * 60 * MINUTE;

function parseAction(entry) {
  try {
    const v = typeof entry.value === 'string' ? JSON.parse(entry.value) : entry.value;
    if (!v || !Object.hasOwn(ACTION_UNITS, v.kind)) return null;
    return { ts: entry.ts, kind: v.kind, amount: Number.isFinite(v.amount) ? v.amount : null, unit: ACTION_UNITS[v.kind], note: String(v.note || '') };
  } catch (_) {
    return null;
  }
}

// Durasi dosis ditentukan server, bukan oleh pemanggil
const DOSE_MS = { dose_ab: 3000, dose_ph_down: 2000, dose_ph_up: 2000, dose_water: 5000 };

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

  const adminAuthorized = isValidSession(req.headers.authorization);
  // Jangan diam-diam melayani sesi habis sebagai publik: perangkat yang dibaca bisa berbeda
  if (req.headers.authorization && !adminAuthorized) {
    return res.status(401).json({
      ok: false,
      sessionExpired: true,
      error: 'Sesi operator sudah habis. Silakan masuk lagi.',
    });
  }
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
      if (mode === 'latest') {
        const tbRes = await fetchWithRetry(
          `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/values/timeseries?keys=${LATEST_KEYS}`
        );
        // Target operator untuk badge; kegagalan di sini tidak boleh menggagalkan telemetri
        let targets = null;
        try {
          const attrRes = await fetchWithRetry(
            `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/values/attributes/SHARED_SCOPE?keys=target_ph_min,target_ph_max,target_tds_min,target_tds_max`
          );
          if (attrRes.ok) {
            targets = Object.fromEntries((await attrRes.json()).map((a) => [a.key, a.value]));
          }
        } catch (_) {}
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
          targets,
        });
      }

      if (mode === 'history' || mode === 'records') {
        const range = Object.hasOwn(RANGE_MS, req.query.range || '') ? req.query.range : '1h';
        const interval = BUCKET_MS[mode][range];
        const now = Date.now();
        let startTs = now - RANGE_MS[range];
        let query = `limit=${RAW_LIMIT}&agg=NONE`;
        if (interval) {
          startTs = Math.floor(startTs / interval) * interval;
          query = `interval=${interval}&agg=AVG`;
        }

        const url = `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/values/timeseries?keys=${NUMERIC_KEYS}&startTs=${startTs}&endTs=${now}&${query}`;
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
          interval,
          telemetry: data,
        });
      }

      if (mode === 'actions') {
        const now = Date.now();
        const url = `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/values/timeseries?keys=${ACTION_KEY}&startTs=${now - ACTION_MAX_AGE_MS}&endTs=${now + 5 * MINUTE}&limit=1000&agg=NONE`;
        const tbRes = await fetchWithRetry(url);
        if (!tbRes.ok) {
          throw new Error(`Gagal ambil catatan tindakan (${tbRes.status})`);
        }
        const data = await tbRes.json();
        const actions = (data[ACTION_KEY] || []).map(parseAction).filter(Boolean).sort((a, b) => b.ts - a.ts);
        return res.status(200).json({ ok: true, source: 'thingsboard', activeHost: tbHost, actions });
      }

      return res.status(400).json({ error: 'Parameter mode tidak dikenali.' });
    }

    if (req.method === 'POST') {
      if (!adminAuthorized) {
        return res.status(401).json({ error: 'Akses ditolak. Login Admin diperlukan.' });
      }

      const { action, method, attributes } = req.body || {};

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
        if (!Object.hasOwn(DOSE_MS, method || '')) {
          return res.status(400).json({ ok: false, error: 'Perintah dosis tidak dikenal.' });
        }
        // Dosis hanya diteruskan jika alat sendiri melaporkan bahwa pompanya terpasang
        const modeRes = await fetchWithRetry(
          `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/values/timeseries?keys=node_mode`
        );
        const modeData = modeRes.ok ? await modeRes.json() : {};
        if (modeData.node_mode?.[0]?.value !== 'full_actuator') {
          return res.status(409).json({ ok: false, error: 'Alat di kebun tidak memiliki pompa dosis.' });
        }
        const rpcRes = await fetchWithRetry(`${tbHost}/api/plugins/rpc/oneway/${deviceId}`, {
          method: 'POST',
          body: JSON.stringify({
            method,
            params: { duration_ms: DOSE_MS[method] },
          }),
        });
        if (!rpcRes.ok) {
          const errMsg = await rpcRes.text();
          throw new Error(`RPC gagal (${rpcRes.status}): ${errMsg}`);
        }
        return res.status(200).json({ ok: true, message: `Perintah ${method} dikirim via Gateway` });
      }

      if (action === 'log_action') {
        const entry = req.body?.entry || {};
        if (!Object.hasOwn(ACTION_UNITS, entry.kind || '')) {
          return res.status(400).json({ ok: false, error: 'Jenis tindakan tidak dikenal.' });
        }
        const unit = ACTION_UNITS[entry.kind];
        let amount = null;
        if (unit) {
          amount = Number(entry.amount);
          if (!Number.isFinite(amount) || amount <= 0 || amount > 100000) {
            return res.status(400).json({ ok: false, error: 'Jumlah harus lebih dari 0.' });
          }
          amount = Math.round(amount * 100) / 100;
        }
        const note = String(entry.note || '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, 200);
        if (entry.kind === 'lain' && !note) {
          return res.status(400).json({ ok: false, error: 'Tulis keterangan untuk tindakan lainnya.' });
        }
        const now = Date.now();
        const ts = Math.round(Number(entry.ts));
        if (!Number.isFinite(ts) || ts > now + 2 * MINUTE || ts < now - ACTION_MAX_AGE_MS) {
          return res.status(400).json({ ok: false, error: 'Waktu harus dalam 30 hari terakhir dan tidak boleh di masa depan.' });
        }
        const saveRes = await fetchWithRetry(`${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/timeseries/ANY`, {
          method: 'POST',
          body: JSON.stringify({ ts, values: { [ACTION_KEY]: JSON.stringify({ kind: entry.kind, amount, note }) } }),
        });
        if (!saveRes.ok) {
          const errMsg = await saveRes.text();
          throw new Error(`Catatan gagal disimpan (${saveRes.status}): ${errMsg}`);
        }
        return res.status(200).json({ ok: true, entry: { ts, kind: entry.kind, amount, unit, note } });
      }

      if (action === 'delete_action') {
        const ts = Number(req.body?.ts);
        if (!Number.isSafeInteger(ts) || ts <= 0) {
          return res.status(400).json({ ok: false, error: 'Catatan tidak dikenal.' });
        }
        const delRes = await fetchWithRetry(
          `${tbHost}/api/plugins/telemetry/DEVICE/${deviceId}/timeseries/delete?keys=${ACTION_KEY}&deleteAllDataForKeys=false&startTs=${ts}&endTs=${ts + 1}&rewriteLatestIfDeleted=true`,
          { method: 'DELETE' }
        );
        if (!delRes.ok) {
          const errMsg = await delRes.text();
          throw new Error(`Catatan gagal dihapus (${delRes.status}): ${errMsg}`);
        }
        return res.status(200).json({ ok: true });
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
        return res.status(200).json({ ok: true, message: 'Target tersimpan di ThingsBoard' });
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
