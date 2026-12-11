// Integration tests. Each run starts real server processes against temporary data folders.
// Run with:  npm test
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.join(__dirname, '..');
const HOUR = 36e5;
const sleep = ms => new Promise(r => setTimeout(r, ms));

async function startServer(dir, extraEnv = {}) {
  const port = 20000 + Math.floor(Math.random() * 20000);
  const child = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    env: { ...process.env, PORT: String(port), DATA_DIR: dir, APP_URL: 'http://app.test', ...extraEnv },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let logs = '';
  child.stdout.on('data', d => (logs += d));
  child.stderr.on('data', d => (logs += d));
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 100; i++) {
    try { await fetch(base + '/'); break; } catch { await sleep(50); }
  }
  return { base, logs: () => logs, stop: () => child.kill() };
}

async function call(base, method, p, body, token) {
  const r = await fetch(base + '/api' + p, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined
  });
  return { status: r.status, body: await r.json().catch(() => ({})), headers: r.headers };
}

// Latest one-time link token of a kind ('verify' or 'reset') printed by the dev mail hook
const lastToken = (logs, kind) => {
  const m = [...logs().matchAll(new RegExp(`\\?${kind}=([0-9a-f]{64})`, 'g'))];
  return m.length ? m[m.length - 1][1] : null;
};

let dir, srv, base, aliceToken, aliceEmail = 'alice@x.com';

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pxs-test-'));
  srv = await startServer(dir);
  base = srv.base;
});
after(() => srv && srv.stop());

test('register validates input', async () => {
  assert.equal((await call(base, 'POST', '/register', { username: 'ab', email: 'a@a.co', password: 'password1' })).status, 400);
  assert.equal((await call(base, 'POST', '/register', { username: 'alice', email: 'nope', password: 'password1' })).status, 400);
  assert.equal((await call(base, 'POST', '/register', { username: 'alice', email: 'a@a.co', password: 'short' })).status, 400);
});

test('register creates an account, rejects duplicate username and email', async () => {
  const r = await call(base, 'POST', '/register', { username: 'Alice', email: aliceEmail, password: 'password123' });
  assert.equal(r.status, 201);
  assert.equal(r.body.user.username, 'alice');
  assert.equal(r.body.user.emailVerified, false);
  aliceToken = r.body.token;
  assert.equal((await call(base, 'POST', '/register', { username: 'alice', email: 'b@x.com', password: 'password123' })).status, 409);
  assert.equal((await call(base, 'POST', '/register', { username: 'bobby', email: aliceEmail, password: 'password123' })).status, 409);
});

test('verification link verifies the email and is single use', async () => {
  await sleep(100);
  const token = lastToken(srv.logs, 'verify');
  assert.ok(token, 'verification token was mailed');
  assert.equal((await call(base, 'POST', '/verify', { token })).status, 200);
  assert.equal((await call(base, 'POST', '/verify', { token })).status, 400);
  const me = await call(base, 'GET', '/me', null, aliceToken);
  assert.equal(me.body.user.emailVerified, true);
});

test('login locks out after 10 failures, even with the right password', async () => {
  await call(base, 'POST', '/register', { username: 'carol', email: 'carol@x.com', password: 'password123' });
  for (let i = 0; i < 10; i++) {
    assert.equal((await call(base, 'POST', '/login', { username: 'carol', password: 'wrong-pass' })).status, 401);
  }
  assert.equal((await call(base, 'POST', '/login', { username: 'carol', password: 'wrong-pass' })).status, 429);
  assert.equal((await call(base, 'POST', '/login', { username: 'carol', password: 'password123' })).status, 429);
});

test('mining, daily bonus, and logout', async () => {
  const login = await call(base, 'POST', '/login', { username: 'alice', password: 'password123' });
  const token = login.body.token;
  const start = await call(base, 'POST', '/mine', {}, token);
  assert.ok(start.body.user.miningSince, 'mining started');
  const stop = await call(base, 'POST', '/mine', {}, token);
  assert.equal(stop.body.user.miningSince, null, 'mining stopped');

  const daily = await call(base, 'POST', '/daily', {}, token);
  assert.equal(daily.status, 200);
  assert.ok(daily.body.user.balance >= 10);
  assert.equal((await call(base, 'POST', '/daily', {}, token)).status, 429, 'second claim blocked');

  assert.equal((await call(base, 'POST', '/logout', {}, token)).status, 200);
  assert.equal((await call(base, 'GET', '/me', null, token)).status, 401, 'token dead after logout');
});

test('forgot and reset: link is single use, old sessions are revoked', async () => {
  const session = (await call(base, 'POST', '/login', { username: 'alice', password: 'password123' })).body.token;
  assert.equal((await call(base, 'POST', '/forgot', { email: aliceEmail })).status, 200);
  // Unknown email gets the same answer, and no mail
  assert.equal((await call(base, 'POST', '/forgot', { email: 'nobody@x.com' })).status, 200);
  await sleep(100);
  const token = lastToken(srv.logs, 'reset');
  assert.ok(token, 'reset token was mailed');

  assert.equal((await call(base, 'POST', '/reset', { token, password: 'short' })).status, 400);
  assert.equal((await call(base, 'POST', '/reset', { token, password: 'newpassword1' })).status, 200);
  assert.equal((await call(base, 'POST', '/reset', { token, password: 'newpassword1' })).status, 400, 'reuse blocked');

  assert.equal((await call(base, 'GET', '/me', null, session)).status, 401, 'old session revoked');
  assert.equal((await call(base, 'POST', '/login', { username: 'alice', password: 'password123' })).status, 401);
  const ok = await call(base, 'POST', '/login', { username: 'alice', password: 'newpassword1' });
  assert.equal(ok.status, 200);
  aliceToken = ok.body.token;
});

test('referral pays only after the referee verifies and mines enough', async () => {
  const aliceBefore = (await call(base, 'GET', '/me', null, aliceToken)).body.user.balance;
  const dave = await call(base, 'POST', '/register', { username: 'dave', email: 'dave@x.com', password: 'password123', referral: 'alice' });
  assert.equal(dave.status, 201);
  const daveToken = dave.body.token;

  // Make mining look like it ran for 2 hours by editing the row directly
  const dbFile = path.join(dir, 'pxs.sqlite');
  const sql = new DatabaseSync(dbFile);
  const setMining = () => sql.prepare('UPDATE users SET mining_since=? WHERE username=?').run(Date.now() - 2 * HOUR, 'dave');

  // Unverified referee: no payout
  setMining();
  await call(base, 'POST', '/mine', {}, daveToken);
  assert.equal((await call(base, 'GET', '/me', null, aliceToken)).body.user.balance, aliceBefore, 'no payout while unverified');

  // Verify, then mine again: payout happens once
  await sleep(100);
  await call(base, 'POST', '/verify', { token: lastToken(srv.logs, 'verify') });
  setMining();
  await call(base, 'POST', '/mine', {}, daveToken);
  const paid = (await call(base, 'GET', '/me', null, aliceToken)).body.user.balance;
  assert.equal(+(paid - aliceBefore).toFixed(2), 25, 'referrer paid the bonus');

  setMining();
  await call(base, 'POST', '/mine', {}, daveToken);
  assert.equal((await call(base, 'GET', '/me', null, aliceToken)).body.user.balance, paid, 'paid only once');

  const alice = (await call(base, 'GET', '/me', null, aliceToken)).body.user;
  assert.equal(alice.referrals, 1);
  sql.close();
});

test('oversized request body is rejected', async () => {
  const big = JSON.stringify({ username: 'x', email: 'x@x.com', password: 'a'.repeat(20000) });
  const r = await fetch(base + '/api/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: big }).catch(e => e);
  assert.ok(!(r instanceof Error) && r.status === 413, 'expected HTTP 413');
});

test('static files: security headers, allowed types only, traversal blocked', async () => {
  const index = await fetch(base + '/');
  assert.equal(index.status, 200);
  assert.match(index.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(index.headers.get('x-frame-options'), 'DENY');
  assert.equal((await fetch(base + '/server.js')).status, 404, 'server source not served');
  assert.equal((await fetch(base + '/%2e%2e/server.js')).status, 404, 'encoded traversal blocked');
  assert.equal((await fetch(base + '/..%2fserver.js')).status, 404, 'encoded slash traversal blocked');
  assert.equal((await fetch(base + '/api/nope')).status, 401, 'unknown API route still needs login');
});

test('legacy data.json is imported on first start', async () => {
  const legacyDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pxs-legacy-'));
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync('legacy-pass-1', salt, 64).toString('hex');
  fs.writeFileSync(path.join(legacyDir, 'data.json'), JSON.stringify({
    users: { legacy: { username: 'legacy', email: 'legacy@x.com', password: `${salt}:${hash}`, balance: 42, miningSince: null, lastDaily: 0, referrals: 0, referredBy: null, referralPaid: false } },
    sessions: {}
  }));
  const s = await startServer(legacyDir);
  try {
    const login = await call(s.base, 'POST', '/login', { username: 'legacy', password: 'legacy-pass-1' });
    assert.equal(login.status, 200);
    assert.equal(login.body.user.balance, 42);
    assert.equal(login.body.user.emailVerified, true, 'pre-existing accounts are grandfathered as verified');
    assert.ok(fs.existsSync(path.join(legacyDir, 'data.json.migrated')));
    assert.match(s.logs(), /Migrated 1 users/);
  } finally {
    s.stop();
  }
});
