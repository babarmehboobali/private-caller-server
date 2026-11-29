import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

Object.assign(process.env, {
  NO_LISTEN: '1', TELNYX_API_KEY: 'test-only', TELNYX_CONNECTION_ID: 'test-connection',
  TELNYX_NUMBER: '+15551234567', ALLOWED_CALLBACKS: '+15551234568',
  APP_TOKEN: 'test-token-with-at-least-24-characters',
});
const { server, verifyTelnyx } = await import('./server.js');
const actualFetch = globalThis.fetch;
const requests = [];
globalThis.fetch = async (url, options = {}) => {
  if (!String(url).startsWith('https://api.telnyx.com/v2/')) return actualFetch(url, options);
  requests.push({ url: String(url), body: options.body ? JSON.parse(options.body) : null });
  return Response.json({ data: { call_control_id: `mock-leg-${requests.length}` } });
};
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const base = `http://127.0.0.1:${server.address().port}`;
after(async () => {
  globalThis.fetch = actualFetch;
  await new Promise(resolve => server.close(resolve));
});
async function api(path, body, auth = true) {
  const r = await actualFetch(base + path, {
    method: body === undefined ? 'GET' : 'POST',
    headers: auth ? { Authorization: `Bearer ${process.env.APP_TOKEN}` } : {},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: r.status, body: await r.json() };
}
async function event(type, id, state) {
  await api('/webhooks/telnyx', { data: { event_type: type, payload: {
    call_control_id: id, client_state: Buffer.from(JSON.stringify(state)).toString('base64'),
  } } });
}

test('signature accepts current timestamps and rejects expired or nonnumeric timestamps', () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const key = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32).toString('base64');
  const raw = '{"data":{}}';
  const now = Date.now();
  for (const [ts, expected] of [[String(Math.floor(now / 1000)), true], [String(Math.floor(now / 1000) - 301), false], ['NaN', false], ['Infinity', false]]) {
    const sig = crypto.sign(null, Buffer.from(`${ts}|${raw}`), privateKey).toString('base64');
    assert.equal(verifyTelnyx(raw, sig, ts, key, now), expected, ts);
  }
});

test('call API rejects unauthorized and disallowed callbacks before dialing', async () => {
  const before = requests.length;
  assert.equal((await api('/api/call', {}, false)).status, 401);
  assert.equal((await api('/api/call', { to: '+15551234569', callback: '+15551234570' })).status, 403);
  assert.equal(requests.length, before);
});

test('automatic recording updates app status; invalid switches never reach the provider', async () => {
  const call = await api('/api/call', { to: '+15551234569', callback: '+15551234568', record: true });
  assert.equal(call.status, 200);
  const req = call.body.req;
  const a = call.body.call_control_id;
  await event('call.answered', a, { role: 'a', dest: '+15551234569', cid: 'private', req, rec: true });
  let b;
  for (let i = 0; i < 50; i++) {
    b = requests.find(r => r.url.endsWith('/calls') && r.body?.link_to === a);
    if (b) break;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.ok(b, 'destination leg is dialed');
  const bState = JSON.parse(Buffer.from(b.body.client_state, 'base64'));
  await event('call.answered', `mock-leg-${requests.indexOf(b) + 1}`, bState);
  let status;
  for (let i = 0; i < 50; i++) {
    status = (await api(`/api/call-status?req=${req}`)).body;
    if (status.recording) break;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(status.state, 'answered');
  assert.equal(status.recording, true);
  const before = requests.length;
  assert.equal((await api('/api/record', { req, on: 'false' })).status, 400);
  assert.equal(requests.length, before);
  assert.equal((await api('/api/record', { req, on: false })).body.recording, false);
});

test('health reports the server version; new endpoints require the app token', async () => {
  const h = await api('/health', undefined, false);
  assert.equal(h.body.ok, true);
  assert.equal(h.body.version, '1.8.1');
  for (const p of ['/api/gateways', '/api/peers/check?to=%2B15551234569']) {
    assert.equal((await api(p, undefined, false)).status, 401, p);
  }
  assert.deepEqual((await api('/api/gateways')).body, { gateways: [] });
  assert.equal((await api('/api/peers/check?to=%2B15551234569')).body.online, false);
  assert.equal((await api('/api/gateway/call', { gateway_id: 'nope', to: '+15551234569' })).status, 404);
});

test('websocket rejects a wrong token and lists gateways that register', async () => {
  const { WebSocket } = await import('ws');
  const wsBase = base.replace('http', 'ws');
  const bad = new WebSocket(`${wsBase}/ws?token=wrong`);
  await new Promise((resolve) => { bad.on('error', resolve); bad.on('unexpected-response', resolve); bad.on('close', resolve); });
  const ws = new WebSocket(`${wsBase}/ws`, { headers: { Authorization: `Bearer ${process.env.APP_TOKEN}` } });
  await new Promise((resolve) => ws.on('open', resolve));
  ws.send(JSON.stringify({ type: 'gw_register', id: 'gw1', name: 'Spare phone', sims: [{ subscriptionId: 1, slotIndex: 0 }] }));
  let list;
  for (let i = 0; i < 50; i++) {
    list = (await api('/api/gateways')).body.gateways;
    if (list.length) break;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(list[0].id, 'gw1');
  const dial = new Promise((resolve) => ws.on('message', (m) => { const x = JSON.parse(String(m)); if (x.type === 'gw_dial') resolve(x); }));
  assert.equal((await api('/api/gateway/call', { gateway_id: 'gw1', to: '+15551234569', private_number: true })).status, 200);
  const cmd = await dial;
  assert.equal(cmd.to, '+15551234569');
  assert.equal(cmd.privateNumber, true);
  ws.close();
});

test('gateway Wi-Fi link dials the gateway phone with the destination, not the PSTN', async () => {
  const a = 'gw-a-leg-1';
  const before = requests.length;
  await event('call.answered', a, { role: 'a', dest: '+923001234567', cid: 'gw-private', req: 'gwreq-12345678', gw: { priv: true, sim: 2 } });
  let b;
  for (let i = 0; i < 100; i++) {
    b = requests.slice(before).find(r => r.url.endsWith('/calls') && r.body?.link_to === a);
    if (b) break;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.ok(b, 'gateway leg dialed');
  assert.match(b.body.to, /^sip:/);
  const h = Object.fromEntries(b.body.custom_headers.map((x) => [x.name, x.value]));
  assert.equal(h['X-Gw-Dial'], '+923001234567');
  assert.equal(h['X-Gw-Private'], '1');
  assert.equal(h['X-Gw-Sim'], '2');
  assert.equal(b.body.privacy, undefined);
});

test('least-cost route is off unless configured', async () => {
  const { lcrRoute } = await import('./server.js');
  assert.equal(lcrRoute('+923001234567'), null); // LCR off unless configured
});
