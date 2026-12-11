// PXS Coin backend. Requires Node 22.13+ (built-in SQLite). No npm install needed.
// Run: node server.js  ->  http://localhost:3000
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
const APP_URL = (process.env.APP_URL || `http://localhost:${PORT}`).replace(/\/$/, '');
const DATA_DIR = process.env.DATA_DIR || __dirname;
const DB_FILE = path.join(DATA_DIR, 'pxs.sqlite');
const LEGACY_JSON = path.join(DATA_DIR, 'data.json');   // migrated automatically on first run
const PUBLIC_DIR = fs.existsSync(path.join(__dirname, 'public', 'index.html')) ? path.join(__dirname, 'public') : __dirname;
const TRUST_PROXY = process.env.TRUST_PROXY === '1';    // only when a proxy you control sets X-Forwarded-For
const HTTPS = process.env.HTTPS === '1';                // only when served over HTTPS (adds HSTS)

const MIN = 6e4, HOUR = 36e5, DAY = 864e5;
const SESSION_TTL = 30 * DAY;
const VERIFY_TTL = DAY;
const RESET_TTL = HOUR;
const RESEND_COOLDOWN = MIN;
const MAX_BODY = 16 * 1024;
const LOGIN_WINDOW = 15 * MIN;
const LOGIN_MAX_FAILS = 10;

// rate: PXS/hour | maxHours: mining cap | dailyBonus | referralBonus
// referralMinPxs: referee must verify their email AND collect this much before the referrer is paid
// launchDate: pre-launch date
const CONFIG = { rate: 2, maxHours: 24, dailyBonus: 10, referralBonus: 25, referralMinPxs: 2, launchDate: '2027-03-17' };

// When Supabase credentials are present, all application API traffic uses Supabase Auth
// and the pxs_coin schema. The secret key is read only by this Node server.
const SUPABASE_API = process.env.SUPABASE_URL && process.env.SUPABASE_PUBLISHABLE_KEY && process.env.SUPABASE_SECRET_KEY
  ? require('./supabase-api').createSupabaseApi({
      url: process.env.SUPABASE_URL,
      publishableKey: process.env.SUPABASE_PUBLISHABLE_KEY,
      secretKey: process.env.SUPABASE_SECRET_KEY,
      appUrl: APP_URL
    })
  : null;

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.webp': 'image/webp', '.svg': 'image/svg+xml', '.ico': 'image/x-icon'
};
const SECURITY = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  ...(HTTPS ? { 'Strict-Transport-Security': 'max-age=31536000' } : {})
};

// ---------- Database ----------
const db = new DatabaseSync(DB_FILE);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    balance REAL NOT NULL DEFAULT 0,
    mining_since INTEGER,
    last_daily INTEGER NOT NULL DEFAULT 0,
    referrals INTEGER NOT NULL DEFAULT 0,
    referred_by TEXT,
    referral_paid INTEGER NOT NULL DEFAULT 0,
    email_verified INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    exp INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS auth_tokens (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    exp INTEGER NOT NULL
  );
`);

const q = {
  countUsers: db.prepare('SELECT COUNT(*) AS n FROM users'),
  userByName: db.prepare('SELECT * FROM users WHERE username = ?'),
  userByEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
  insertUser: db.prepare(`INSERT INTO users (username,email,password,balance,mining_since,last_daily,referrals,referred_by,referral_paid,email_verified,created_at)
                          VALUES (?,?,?,?,?,?,?,?,?,?,?)`),
  updateUser: db.prepare(`UPDATE users SET email=?,password=?,balance=?,mining_since=?,last_daily=?,referrals=?,referral_paid=?,email_verified=? WHERE username=?`),
  insertSession: db.prepare('INSERT INTO sessions (token_hash,username,exp) VALUES (?,?,?)'),
  sessionByHash: db.prepare('SELECT * FROM sessions WHERE token_hash = ?'),
  delSessionByHash: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
  delSessionsOfUser: db.prepare('DELETE FROM sessions WHERE username = ?'),
  delExpiredSessions: db.prepare('DELETE FROM sessions WHERE exp < ?'),
  insertToken: db.prepare('INSERT INTO auth_tokens (token_hash,username,kind,exp) VALUES (?,?,?,?)'),
  tokenByHash: db.prepare('SELECT * FROM auth_tokens WHERE token_hash = ? AND kind = ?'),
  delToken: db.prepare('DELETE FROM auth_tokens WHERE token_hash = ?'),
  delExpiredTokens: db.prepare('DELETE FROM auth_tokens WHERE exp < ?')
};

const tx = fn => {
  db.exec('BEGIN IMMEDIATE');
  try { const out = fn(); db.exec('COMMIT'); return out; }
  catch (e) { db.exec('ROLLBACK'); throw e; }
};
const toUser = r => (r ? {
  username: r.username, email: r.email, password: r.password, balance: r.balance,
  miningSince: r.mining_since, lastDaily: r.last_daily, referrals: r.referrals,
  referredBy: r.referred_by, referralPaid: !!r.referral_paid, emailVerified: !!r.email_verified
} : null);
const getUser = name => toUser(q.userByName.get(name));
const saveUser = u => q.updateUser.run(u.email, u.password, u.balance, u.miningSince, u.lastDaily, u.referrals,
  u.referralPaid ? 1 : 0, u.emailVerified ? 1 : 0, u.username);

// One-time import of the old data.json. Existing accounts are marked verified (they predate the check).
const migrateLegacy = () => {
  if (q.countUsers.get().n > 0 || !fs.existsSync(LEGACY_JSON)) return;
  const d = JSON.parse(fs.readFileSync(LEGACY_JSON, 'utf8')); // a bad file stops startup instead of losing data
  const users = Object.values(d.users || {});
  tx(() => {
    for (const u of users) {
      q.insertUser.run(u.username, u.email, u.password, u.balance || 0, u.miningSince ?? null, u.lastDaily || 0,
        u.referrals || 0, u.referredBy ?? null, u.referralPaid ? 1 : 0, 1, Date.now());
    }
  });
  fs.renameSync(LEGACY_JSON, LEGACY_JSON + '.migrated');
  console.log(`Migrated ${users.length} users from data.json. Old sessions were cleared; users log in again.`);
};
migrateLegacy();

// Periodic cleanup of expired sessions and tokens
setInterval(() => {
  const now = Date.now();
  q.delExpiredSessions.run(now);
  q.delExpiredTokens.run(now);
}, HOUR).unref();

// ---------- Crypto helpers ----------
const sha = s => crypto.createHash('sha256').update(String(s)).digest('hex');
const hashPassword = pw => {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
};
const checkPassword = (pw, stored) => {
  try {
    const [salt, hash] = stored.split(':');
    const a = Buffer.from(hash, 'hex');
    const b = crypto.scryptSync(pw, salt, 64);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch { return false; }
};
// Used for unknown usernames so login takes the same time whether or not the account exists
const DUMMY_HASH = hashPassword(crypto.randomBytes(12).toString('hex'));

// ---------- Sessions and one-time tokens (stored as hashes, never raw) ----------
const issue = (res, u, code = 200) => {
  const token = crypto.randomBytes(32).toString('hex');
  q.insertSession.run(sha(token), u.username, Date.now() + SESSION_TTL);
  send(res, code, { token, user: view(u), config: CONFIG });
};
const sessionUser = token => {
  if (!token) return null;
  const s = q.sessionByHash.get(sha(token));
  if (!s) return null;
  if (s.exp < Date.now()) { q.delSessionByHash.run(sha(token)); return null; }
  return getUser(s.username);
};
const makeAuthToken = (username, kind, ttl) => {
  const raw = crypto.randomBytes(32).toString('hex');
  q.insertToken.run(sha(raw), username, kind, Date.now() + ttl);
  return raw;
};
// Consumes the token (single use). Returns the username, or null if invalid or expired.
const useAuthToken = (raw, kind) => {
  if (!raw) return null;
  const row = q.tokenByHash.get(sha(raw), kind);
  if (!row) return null;
  q.delToken.run(sha(raw));
  return row.exp >= Date.now() ? row.username : null;
};

// ---------- Mail hook ----------
// Development: prints messages to the console. Production: replace the body with your provider
// (SES, Postmark, Resend, or SMTP) and keep the same signature.
const sendMail = (to, subject, text) => {
  console.log(`\n[mail] to: ${to}\n[mail] subject: ${subject}\n${text}\n`);
};
const sendVerification = u => {
  const raw = makeAuthToken(u.username, 'verify', VERIFY_TTL);
  sendMail(u.email, 'Verify your PXS Coin email',
    `Confirm your email to unlock referral rewards:\n${APP_URL}/?verify=${raw}\n\nThis link expires in 24 hours.`);
};

// ---------- Rate limiting ----------
const fails = new Map();
const isLimited = key => { const f = fails.get(key); return !!f && Date.now() - f.first < LOGIN_WINDOW && f.n >= LOGIN_MAX_FAILS; };
const recordFail = key => {
  const f = fails.get(key);
  if (!f || Date.now() - f.first >= LOGIN_WINDOW) fails.set(key, { n: 1, first: Date.now() });
  else f.n++;
};
const cooldowns = new Map();
// true if the action happened too recently; otherwise records it and returns false
const throttled = (key, ms) => {
  const last = cooldowns.get(key) || 0;
  if (Date.now() - last < ms) return true;
  cooldowns.set(key, Date.now());
  return false;
};
setInterval(() => {
  const now = Date.now();
  for (const [k, f] of fails) if (now - f.first >= LOGIN_WINDOW) fails.delete(k);
  for (const [k, t] of cooldowns) if (now - t >= RESEND_COOLDOWN) cooldowns.delete(k);
}, LOGIN_WINDOW).unref();

const clientIp = req => {
  if (TRUST_PROXY) {
    // Take the last entry: the one our own proxy appended. Earlier entries can be spoofed by the client.
    const xf = String(req.headers['x-forwarded-for'] || '');
    if (xf) return xf.split(',').pop().trim();
  }
  return req.socket.remoteAddress || '';
};

// ---------- HTTP helpers ----------
const view = u => ({
  username: u.username, email: u.email, balance: +u.balance.toFixed(2), miningSince: u.miningSince,
  lastDaily: u.lastDaily, referrals: u.referrals, emailVerified: u.emailVerified
});
const earned = u => (u.miningSince ? Math.min((Date.now() - u.miningSince) / HOUR, CONFIG.maxHours) * CONFIG.rate : 0);

const send = (res, code, data) => {
  res.writeHead(code, { 'Content-Type': 'application/json', ...SECURITY });
  res.end(JSON.stringify(data));
};

const readBody = req => new Promise((resolve, reject) => {
  let raw = '', tooBig = false;
  req.on('data', c => {
    if (tooBig) return;
    raw += c;
    if (raw.length > MAX_BODY) { tooBig = true; reject(new Error('too large')); req.resume(); }
  });
  req.on('end', () => {
    if (tooBig) return;
    let body;
    try { body = JSON.parse(raw || '{}'); } catch { body = {}; }
    resolve(body && typeof body === 'object' ? body : {});
  });
});

// ---------- API ----------
async function api(req, res, url) {
  const route = `${req.method} ${url.pathname}`;

  let body = {};
  if (req.method === 'POST') {
    try { body = await readBody(req); }
    catch { return send(res, 413, { error: 'Request too large' }); }
  }

  const token = (req.headers.authorization || '').replace(/^Bearer /, '');
  if (SUPABASE_API) return SUPABASE_API(req, res, url, body, token);
  const user = sessionUser(token);
  const ip = clientIp(req);

  if (route === 'POST /api/register') {
    const username = String(body.username || '').trim().toLowerCase();
    const email = String(body.email || '').trim().toLowerCase();
    const password = String(body.password || '');
    if (!/^[a-z0-9_]{3,20}$/.test(username)) return send(res, 400, { error: 'Username: 3-20 letters, numbers or _' });
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return send(res, 400, { error: 'Enter a valid email' });
    if (password.length < 8 || password.length > 128) return send(res, 400, { error: 'Password needs 8-128 characters' });
    if (getUser(username)) return send(res, 409, { error: 'Username already taken' });
    if (q.userByEmail.get(email)) return send(res, 409, { error: 'Email already registered' });

    const refKey = String(body.referral || '').trim().toLowerCase();
    const u = { username, email, password: hashPassword(password), balance: 0, miningSince: null, lastDaily: 0,
      referrals: 0, referredBy: null, referralPaid: false, emailVerified: false };
    try {
      tx(() => {
        const ref = refKey ? getUser(refKey) : null;
        if (ref) { ref.referrals++; saveUser(ref); u.referredBy = ref.username; }
        q.insertUser.run(u.username, u.email, u.password, 0, null, 0, 0, u.referredBy, 0, 0, Date.now());
      });
    } catch (e) {
      if (String(e.message).includes('UNIQUE')) return send(res, 409, { error: 'Username or email already taken' });
      throw e;
    }
    sendVerification(u);
    return issue(res, u, 201);
  }

  if (route === 'POST /api/login') {
    const name = String(body.username || '').trim().toLowerCase();
    const key = ip + '|' + name;
    if (isLimited(key)) return send(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
    const u = getUser(name);
    const ok = checkPassword(String(body.password || ''), u ? u.password : DUMMY_HASH);
    if (!u || !ok) {
      recordFail(key);
      return send(res, 401, { error: 'Wrong username or password' });
    }
    fails.delete(key);
    return issue(res, u);
  }

  if (route === 'POST /api/logout') {
    if (token) q.delSessionByHash.run(sha(token));
    return send(res, 200, { ok: true });
  }

  if (route === 'POST /api/verify') {
    const name = useAuthToken(String(body.token || ''), 'verify');
    const u = name && getUser(name);
    if (!u) return send(res, 400, { error: 'This verification link is invalid or has expired.' });
    u.emailVerified = true;
    saveUser(u);
    return send(res, 200, { ok: true });
  }

  if (route === 'POST /api/forgot') {
    // Same answer whether or not the email exists, so this can't be used to find accounts
    const email = String(body.email || '').trim().toLowerCase();
    const u = email ? toUser(q.userByEmail.get(email)) : null;
    if (u && !throttled('forgot:' + u.username, RESEND_COOLDOWN)) {
      const raw = makeAuthToken(u.username, 'reset', RESET_TTL);
      sendMail(u.email, 'Reset your PXS Coin password',
        `Reset your password here (valid 1 hour):\n${APP_URL}/?reset=${raw}\n\nIf you did not request this, ignore this email.`);
    }
    return send(res, 200, { ok: true });
  }

  if (route === 'POST /api/reset') {
    const password = String(body.password || '');
    if (password.length < 8 || password.length > 128) return send(res, 400, { error: 'Password needs 8-128 characters' });
    const name = useAuthToken(String(body.token || ''), 'reset');
    const u = name && getUser(name);
    if (!u) return send(res, 400, { error: 'This reset link is invalid or has expired. Request a new one.' });
    tx(() => {
      u.password = hashPassword(password);
      u.emailVerified = true;           // using the reset link proves ownership of the email
      saveUser(u);
      q.delSessionsOfUser.run(u.username); // sign out every existing session
    });
    return send(res, 200, { ok: true });
  }

  if (!user) return send(res, 401, { error: 'Please log in' });

  if (route === 'GET /api/me') return send(res, 200, { user: view(user), config: CONFIG });

  if (route === 'POST /api/resend-verification') {
    if (user.emailVerified) return send(res, 200, { ok: true });
    if (throttled('resend:' + user.username, RESEND_COOLDOWN)) {
      return send(res, 429, { error: 'Please wait a minute before requesting another email.' });
    }
    sendVerification(user);
    return send(res, 200, { ok: true });
  }

  if (route === 'POST /api/mine') {
    let collected = 0;
    tx(() => {
      if (user.miningSince) {
        collected = earned(user);
        user.balance += collected;
        user.miningSince = null;
        if (user.referredBy && user.emailVerified && !user.referralPaid && collected >= CONFIG.referralMinPxs) {
          const referrer = getUser(user.referredBy);
          if (referrer) {
            referrer.balance += CONFIG.referralBonus;
            saveUser(referrer);
            user.referralPaid = true;
          }
        }
      } else {
        user.miningSince = Date.now();
      }
      saveUser(user);
    });
    return send(res, 200, { user: view(user), collected: +collected.toFixed(2) });
  }

  if (route === 'POST /api/daily') {
    const wait = DAY - (Date.now() - user.lastDaily);
    if (wait > 0) return send(res, 429, { error: `Next bonus in ${Math.ceil(wait / HOUR)}h` });
    user.balance += CONFIG.dailyBonus;
    user.lastDaily = Date.now();
    saveUser(user);
    return send(res, 200, { user: view(user) });
  }

  send(res, 404, { error: 'Not found' });
}

// ---------- Static files and server ----------
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (url.pathname.startsWith('/api/')) return await api(req, res, url);
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(res, 405, { error: 'Method not allowed' });

    let rel;
    try { rel = decodeURIComponent(url.pathname); }
    catch { return send(res, 400, { error: 'Bad request' }); }

    const file = path.join(PUBLIC_DIR, rel === '/' ? 'index.html' : rel);
    const type = MIME[path.extname(file).toLowerCase()];
    const inside = file.startsWith(PUBLIC_DIR + path.sep);
    if (!inside || !type || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
      return send(res, 404, { error: 'Not found' });
    }
    res.writeHead(200, { 'Content-Type': type, 'Cache-Control': 'no-cache', ...SECURITY });
    fs.createReadStream(file).pipe(res);
  } catch (e) {
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: 'Server error' });
  }
});

if (require.main === module) {
  server.listen(PORT, () => console.log(`PXS Coin running at http://localhost:${PORT}`));
}
module.exports = { server };
