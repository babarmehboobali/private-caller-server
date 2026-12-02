import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

Object.assign(process.env, {
  ACCOUNTS_FILE: '/tmp/pc-test-accounts-' + process.pid + '.json', NO_LISTEN: '1', TELNYX_API_KEY: 'test-only', TELNYX_CONNECTION_ID: 'test-connection',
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
  assert.equal(h.body.version, '2.0.1');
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

test('own signalling: /ws pairs main phone and SIM phone and relays call setup, audio offer and hangup', async () => {
  const { WebSocket } = await import('ws');
  const url = base.replace('http', 'ws') + '/ws';
  const open = (headers) => new Promise((resolve, reject) => {
    const w = new WebSocket(url, { headers });
    const inbox = [];
    w.on('message', (d) => inbox.push(JSON.parse(String(d))));
    w.on('open', () => resolve({ w, inbox }));
    w.on('error', reject);
    w.on('unexpected-response', (_q, r) => reject(new Error('HTTP ' + r.statusCode)));
  });
  const waitFor = async (box, pred) => {
    for (let i = 0; i < 200; i++) { const m = box.inbox.find(pred); if (m) return m; await new Promise(r => setTimeout(r, 10)); }
    throw new Error('timeout');
  };
  await assert.rejects(open({ Authorization: 'Bearer wrong-token-wrong-token-wrong' }));
  const auth = { Authorization: `Bearer ${process.env.APP_TOKEN}` };
  const gw = await open(auth);
  const hello = await waitFor(gw, (m) => m.type === 'hello');
  assert.ok(hello.iceServers[0].urls.some((u) => u.startsWith('stun:')));
  gw.w.send(JSON.stringify({ type: 'gw_register', id: 'gw-test', name: 'Spare', sims: [] }));
  await waitFor(gw, (m) => m.type === 'gw_registered');
  const app = await open(auth);
  await waitFor(app, (m) => m.type === 'gw_list' && m.gateways.some((g) => g.id === 'gw-test'));
  app.w.send(JSON.stringify({ type: 'link_call', callId: 'c1', gatewayId: 'gw-test', to: '+923001234567', sim: 1, hide: false }));
  const call = await waitFor(gw, (m) => m.type === 'link_call');
  assert.equal(call.to, '+923001234567');
  app.w.send(JSON.stringify({ type: 'rtc', callId: 'c1', kind: 'offer', sdp: 'v=0' }));
  assert.equal((await waitFor(gw, (m) => m.type === 'rtc')).sdp, 'v=0');
  gw.w.send(JSON.stringify({ type: 'link_state', callId: 'c1', state: 'active' }));
  await waitFor(app, (m) => m.type === 'link_state' && m.state === 'active');
  // Busy: a second call to the same SIM phone is refused.
  app.w.send(JSON.stringify({ type: 'link_call', callId: 'c2', gatewayId: 'gw-test', to: '+923001234567' }));
  assert.match((await waitFor(app, (m) => m.type === 'link_hangup' && m.callId === 'c2')).reason, /already/);
  app.w.send(JSON.stringify({ type: 'link_hangup', callId: 'c1', reason: 'user' }));
  await waitFor(gw, (m) => m.type === 'link_hangup' && m.callId === 'c1');
  assert.equal((await api('/api/rtc-config')).status, 200);
  gw.w.close(); app.w.close();
});

test('accounts: register, login, wrong password, isolation between accounts, change password', async () => {
  const post = async (p, body, extra = {}) => {
    const r = await actualFetch(base + p, { method: 'POST', headers: { Authorization: `Bearer ${process.env.APP_TOKEN}`, ...extra }, body: JSON.stringify(body) });
    return { status: r.status, body: await r.json() };
  };
  assert.equal((await post('/api/auth/login', { username: 'home', password: 'secret1' })).body.code, 'no_account');
  const reg = await post('/api/auth/register', { username: 'Home', password: 'secret1' });
  assert.equal(reg.status, 200); assert.equal(reg.body.username, 'home');
  assert.equal((await post('/api/auth/register', { username: 'home', password: 'other12' })).status, 409);
  assert.equal((await post('/api/auth/register', { username: 'home', password: 'secret1' })).status, 200); // re-create is idempotent
  assert.equal((await post('/api/auth/login', { username: 'home', password: 'nope123' })).status, 401);
  const a = (await post('/api/auth/login', { username: 'home', password: 'secret1' })).body.session;
  const b = (await post('/api/auth/register', { username: 'office', password: 'secret2' })).body.session;
  const { WebSocket } = await import('ws');
  const url = base.replace('http', 'ws') + '/ws';
  const open = (sess) => new Promise((resolve, reject) => {
    const w = new WebSocket(url, { headers: { Authorization: `Bearer ${process.env.APP_TOKEN}`, 'X-Session': sess } });
    const inbox = []; w.on('message', (d) => inbox.push(JSON.parse(String(d))));
    w.on('open', () => resolve({ w, inbox })); w.on('error', reject);
    w.on('unexpected-response', (_q, r) => reject(new Error('HTTP ' + r.statusCode)));
  });
  const waitFor = async (box, pred) => { for (let i = 0; i < 200; i++) { const m = box.inbox.find(pred); if (m) return m; await new Promise(r => setTimeout(r, 10)); } throw new Error('timeout'); };
  await assert.rejects(open('bogus.token.sig'));
  const gwA = await open(a);
  gwA.w.send(JSON.stringify({ type: 'gw_register', id: 'gw-home-1', name: 'Kitchen', sims: [], battery: 80 }));
  await waitFor(gwA, (m) => m.type === 'gw_registered');
  const appA = await open(a); const appB = await open(b);
  const listA = await waitFor(appA, (m) => m.type === 'gw_list' && m.gateways.length === 1);
  assert.equal(listA.gateways[0].battery, 80);
  await new Promise(r => setTimeout(r, 50));
  assert.ok(appB.inbox.filter((m) => m.type === 'gw_list').every((m) => m.gateways.every((g) => g.id !== 'gw-home-1')), 'other account must not see it');
  appB.w.send(JSON.stringify({ type: 'link_call', callId: 'x1', gatewayId: 'gw-home-1', to: '+923001234567' }));
  assert.match((await waitFor(appB, (m) => m.type === 'link_hangup' && m.callId === 'x1')).reason, /offline/);
  gwA.w.send(JSON.stringify({ type: 'link_call', callId: 'x2', gatewayId: 'gw-home-1', to: '+923001234567' }));
  assert.match((await waitFor(gwA, (m) => m.type === 'link_hangup' && m.callId === 'x2')).reason, /This phone/);
  const ch = await post('/api/auth/password', { password: 'secret1', new_password: 'secret9' }, { 'X-Session': a });
  assert.equal(ch.status, 200);
  await assert.rejects(open(a)); // old session invalid after password change
  await open(ch.body.session).then(({ w }) => w.close());
  const exp = await api('/api/auth/export');
  assert.equal(exp.body.count, 2);
  for (const x of [gwA, appA, appB]) x.w.close();
});

test('sms: send through another phone and relay incoming sms to the same account only', async () => {
  const { WebSocket } = await import('ws');
  const url = base.replace('http', 'ws') + '/ws';
  const open = () => new Promise((resolve, reject) => {
    const w = new WebSocket(url, { headers: { Authorization: `Bearer ${process.env.APP_TOKEN}` } });
    const inbox = []; w.on('message', (d) => inbox.push(JSON.parse(String(d))));
    w.on('open', () => resolve({ w, inbox })); w.on('error', reject);
  });
  const waitFor = async (box, pred) => { for (let i = 0; i < 200; i++) { const m = box.inbox.find(pred); if (m) return m; await new Promise(r => setTimeout(r, 10)); } throw new Error('timeout'); };
  const gw = await open(); gw.w.send(JSON.stringify({ type: 'gw_register', id: 'gw-sms', name: 'Hall', sims: [] }));
  await waitFor(gw, (m) => m.type === 'gw_registered');
  const app = await open();
  app.w.send(JSON.stringify({ type: 'sms_send', msgId: 'm1', gatewayId: 'gw-sms', to: '+923001234567', body: 'hi' }));
  const cmd = await waitFor(gw, (m) => m.type === 'sms_send');
  assert.equal(cmd.body, 'hi');
  gw.w.send(JSON.stringify({ type: 'sms_status', msgId: 'm1', status: 'sent' }));
  await waitFor(app, (m) => m.type === 'sms_status' && m.status === 'sent');
  gw.w.send(JSON.stringify({ type: 'sms_in', from: '+923009999999', body: 'hello back', sim: 'SIM 1' }));
  const inc = await waitFor(app, (m) => m.type === 'sms_in');
  assert.equal(inc.phone, 'Hall');
  const late = await open(); // a phone that connects later still gets it (short in-memory queue)
  assert.equal((await waitFor(late, (m) => m.type === 'sms_in')).body, 'hello back');
  for (const x of [gw, app, late]) x.w.close();
});

test('per-device sessions: remove a phone from My phones, lock after repeated wrong passwords', async () => {
  const post = async (p, body, extra = {}) => {
    const r = await actualFetch(base + p, { method: 'POST', headers: { Authorization: `Bearer ${process.env.APP_TOKEN}`, ...extra }, body: JSON.stringify(body) });
    return { status: r.status, body: await r.json() };
  };
  const p1 = (await post('/api/auth/register', { username: 'fam', password: 'pass123', device: 'gw-phone1' })).body.session;
  const p2 = (await post('/api/auth/login', { username: 'fam', password: 'pass123', device: 'gw-phone2' })).body.session;
  assert.notEqual(p1, p2);
  const { WebSocket } = await import('ws');
  const url = base.replace('http', 'ws') + '/ws';
  const open = (sess) => new Promise((resolve, reject) => {
    const w = new WebSocket(url, { headers: { Authorization: `Bearer ${process.env.APP_TOKEN}`, 'X-Session': sess } });
    w.on('open', () => resolve(w)); w.on('error', reject);
    w.on('unexpected-response', (_q, r) => reject(new Error('HTTP ' + r.statusCode)));
  });
  const w2 = await open(p2);
  const closed = new Promise((r) => w2.on('close', (code) => r(code)));
  assert.equal((await post('/api/auth/revoke', { device: 'gw-phone1' }, { 'X-Session': p1 })).status, 400); // can't remove yourself
  assert.equal((await post('/api/auth/revoke', { device: 'gw-phone2' }, { 'X-Session': p1 })).status, 200);
  assert.equal(await closed, 4003);
  await assert.rejects(open(p2));
  assert.equal((await post('/api/auth/login', { username: 'fam', password: 'pass123', device: 'gw-phone2' })).body.code, 'revoked');
  assert.equal((await post('/api/auth/allow', { device: 'gw-phone2' }, { 'X-Session': p1 })).status, 200);
  assert.equal((await post('/api/auth/login', { username: 'fam', password: 'pass123', device: 'gw-phone2' })).status, 200);
  for (let i = 0; i < 10; i++) await post('/api/auth/login', { username: 'fam', password: 'wrong99' });
  assert.equal((await post('/api/auth/login', { username: 'fam', password: 'pass123' })).status, 429);
});

test('internet call from app: not answered until destination answers; rejected if they never do', async () => {
  const hook = (payload) => api('/webhooks/telnyx', { data: { event_type: payload.t, payload: payload.p } });
  const dest = '+923001234567', cid = 'private';
  const sig = crypto.createHmac('sha256', process.env.APP_TOKEN).update(`${dest}|${cid}`).digest('hex');
  const b64s = (o) => Buffer.from(JSON.stringify(o)).toString('base64');
  const headers = [{ name: 'X-Dial', value: dest }, { name: 'X-Cid', value: cid }, { name: 'X-Auth', value: sig }, { name: 'X-Req', value: 'req-early-0001' }];

  // 1) answered path
  requests.length = 0;
  await hook({ t: 'call.initiated', p: { call_control_id: 'app-leg-1', direction: 'incoming', from: 'sip:x', custom_headers: headers } });
  assert.ok(!requests.some((r) => r.url.includes('/calls/app-leg-1/actions/answer')), 'app leg must not be answered yet');
  const dial = requests.find((r) => r.url.endsWith('/calls') && r.body?.to === dest);
  assert.ok(dial, 'destination dialed'); assert.equal(dial.body.privacy, 'id');
  const bId = `mock-leg-${requests.indexOf(dial) + 1}`;
  await hook({ t: 'call.answered', p: { call_control_id: bId, client_state: b64s({ role: 'b', req: 'req-early-0001', a: 'app-leg-1', early: true }) } });
  assert.ok(requests.some((r) => r.url.includes('/calls/app-leg-1/actions/answer')), 'app leg answered after destination');
  await hook({ t: 'call.answered', p: { call_control_id: 'app-leg-1', client_state: b64s({ role: 'a', early: true, b: bId, req: 'req-early-0001' }) } });
  const br = requests.find((r) => r.url.includes('/calls/app-leg-1/actions/bridge'));
  assert.equal(br?.body.call_control_id, bId);

  // 2) never answered: app leg rejected, never answered
  requests.length = 0;
  headers[3].value = 'req-early-0002';
  await hook({ t: 'call.initiated', p: { call_control_id: 'app-leg-2', direction: 'incoming', from: 'sip:x', custom_headers: headers } });
  const dial2 = requests.find((r) => r.url.endsWith('/calls') && r.body?.to === dest);
  const b2 = `mock-leg-${requests.indexOf(dial2) + 1}`;
  await hook({ t: 'call.hangup', p: { call_control_id: b2, hangup_cause: 'timeout', client_state: b64s({ role: 'b', req: 'req-early-0002', a: 'app-leg-2', early: true }) } });
  assert.ok(requests.some((r) => r.url.includes('/calls/app-leg-2/actions/reject')), 'app leg rejected');
  assert.ok(!requests.some((r) => r.url.includes('/calls/app-leg-2/actions/answer')), 'never answered');
  const st = await api('/api/call-status?req=req-early-0002');
  assert.equal(st.body.state, 'failed');
});

test('incoming SIM call: rings other phones, first to answer gets it, others stop ringing; caller hang-up stops ringing', async () => {
  const { WebSocket } = await import('ws');
  const url = base.replace('http', 'ws') + '/ws';
  const auth = { Authorization: `Bearer ${process.env.APP_TOKEN}` };
  const open = () => new Promise((resolve, reject) => {
    const w = new WebSocket(url, { headers: auth }); const inbox = [];
    w.on('message', (d) => inbox.push(JSON.parse(String(d)))); w.on('open', () => resolve({ w, inbox })); w.on('error', reject);
  });
  const waitFor = async (box, pred) => {
    for (let i = 0; i < 200; i++) { const m = box.inbox.find(pred); if (m) return m; await new Promise(r => setTimeout(r, 10)); }
    throw new Error('timeout');
  };
  const gw = await open(); gw.w.send(JSON.stringify({ type: 'gw_register', id: 'gw-home', name: 'Home', sims: [] }));
  await waitFor(gw, (m) => m.type === 'gw_registered');
  const a = await open(), b = await open();
  await new Promise(r => setTimeout(r, 50));

  gw.w.send(JSON.stringify({ type: 'gw_incoming', callId: 'in-1', from: '+923331112222', sim: 'Jazz' }));
  const ringA = await waitFor(a, (m) => m.type === 'link_incoming' && m.callId === 'in-1');
  await waitFor(b, (m) => m.type === 'link_incoming' && m.callId === 'in-1');
  assert.equal(ringA.from, '+923331112222'); assert.equal(ringA.phone, 'Home');
  a.w.send(JSON.stringify({ type: 'link_accept', callId: 'in-1' }));
  await waitFor(gw, (m) => m.type === 'link_accept' && m.callId === 'in-1');
  assert.match((await waitFor(b, (m) => m.type === 'link_hangup' && m.callId === 'in-1')).reason, /another phone/);
  b.w.send(JSON.stringify({ type: 'link_accept', callId: 'in-1' })); // too late
  await waitFor(b, (m) => m.type === 'link_hangup' && m.callId === 'in-1' && /another phone/.test(m.reason));
  a.w.send(JSON.stringify({ type: 'rtc', callId: 'in-1', kind: 'offer', sdp: 'v=0' }));
  assert.equal((await waitFor(gw, (m) => m.type === 'rtc' && m.callId === 'in-1')).sdp, 'v=0');
  a.w.send(JSON.stringify({ type: 'link_hangup', callId: 'in-1', reason: 'Ended' }));
  await waitFor(gw, (m) => m.type === 'link_hangup' && m.callId === 'in-1');

  // Caller gives up before anyone answers: every phone stops ringing.
  gw.w.send(JSON.stringify({ type: 'gw_incoming', callId: 'in-2', from: '+923331112222' }));
  await waitFor(a, (m) => m.type === 'link_incoming' && m.callId === 'in-2');
  gw.w.send(JSON.stringify({ type: 'link_hangup', callId: 'in-2', reason: 'Caller hung up' }));
  await waitFor(a, (m) => m.type === 'link_hangup' && m.callId === 'in-2');
  await waitFor(b, (m) => m.type === 'link_hangup' && m.callId === 'in-2');
  gw.w.close(); a.w.close(); b.w.close();
});
