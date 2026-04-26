const express = require('express');
const { createHmac } = require('crypto');
const app = express();
app.use(express.json());

app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type, x-bybit-key, x-bybit-secret, x-bybit-demo');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.all('/', async (req, res) => {
  const endpoint = req.query.endpoint;
  if (!endpoint || !endpoint.startsWith('/v5/')) {
    return res.json({ retCode: -1, retMsg: 'Endpoint non valido — deve iniziare con /v5/' });
  }

  const method = req.method === 'POST' ? 'POST' : 'GET';

  // ── Bybit Demo usa api-demo.bybit.com, Live usa api.bybit.com ──
  const isDemo  = req.headers['x-bybit-demo'] === 'true';
  const BASE_URL = isDemo ? 'https://api-demo.bybit.com' : 'https://api.bybit.com';

  // ── Chiamate pubbliche: nessuna chiave richiesta ──
  const apiKey = req.headers['x-bybit-key']    || '';
  const secret = req.headers['x-bybit-secret'] || '';

  // Build query string e body
  let queryStr = '';
  let bodyStr  = '';

  if (method === 'GET') {
    const params = { ...req.query };
    delete params.endpoint;
    queryStr = Object.keys(params).length ? new URLSearchParams(params).toString() : '';
  } else {
    bodyStr = (req.body && Object.keys(req.body).length) ? JSON.stringify(req.body) : '';
  }

  const fullUrl = queryStr
    ? `${BASE_URL}${endpoint}?${queryStr}`
    : `${BASE_URL}${endpoint}`;

  // ── Chiamate pubbliche (no auth) ──
  if (!apiKey || !secret) {
    try {
      const response = await fetch(fullUrl, {
        method,
        headers: { 'Content-Type': 'application/json' },
        ...(method === 'POST' ? { body: bodyStr || '{}' } : {}),
      });
      const data = await response.json();
      return res.json(data);
    } catch(e) {
      return res.json({ retCode: -1, retMsg: e.message });
    }
  }

  // ── Chiamate autenticate: firma Bybit V5 ──
  // Signature: timestamp + apiKey + recvWindow + (queryString | body)
  const ts         = String(Date.now());
  const recvWindow = '5000';
  const signPayload = ts + apiKey + recvWindow + (method === 'GET' ? queryStr : bodyStr);
  const signature   = createHmac('sha256', secret).update(signPayload).digest('hex');

  try {
    const response = await fetch(fullUrl, {
      method,
      headers: {
        'X-BAPI-API-KEY':     apiKey,
        'X-BAPI-SIGN':        signature,
        'X-BAPI-TIMESTAMP':   ts,
        'X-BAPI-RECV-WINDOW': recvWindow,
        'Content-Type':       'application/json',
      },
      ...(method === 'POST' ? { body: bodyStr || '{}' } : {}),
    });
    const data = await response.json();
    res.json(data);
  } catch(e) {
    res.json({ retCode: -1, retMsg: e.message });
  }
});

app.listen(process.env.PORT || 3000, () => console.log('Bybit proxy running'));
