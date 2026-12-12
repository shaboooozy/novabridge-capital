require('dotenv').config();
const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const { verifyMessage } = require('ethers');
const nacl = require('tweetnacl');
const bs58 = require('bs58');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';
const SESSION_SECRET = process.env.SESSION_SECRET;
const DATABASE_URL = process.env.DATABASE_URL;
const APP_URL = process.env.APP_URL || `http://localhost:${PORT}`;
const onVercel = Boolean(process.env.VERCEL);

if (!onVercel) {
  if (isProduction && (!SESSION_SECRET || SESSION_SECRET.length < 32)) {
    throw new Error('SESSION_SECRET must be at least 32 characters in production.');
  }
  if (!DATABASE_URL) throw new Error('DATABASE_URL is required.');
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized: false },
  max: Number(process.env.DB_POOL_MAX || (onVercel ? 1 : 10)),
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

const q = (text, params = []) => pool.query(text, params);
const email = s => String(s || '').trim().toLowerCase();
const money = cents => Number(cents || 0) / 100;
const cents = amount => Math.round(Number(amount) * 100);
const tokenHash = token => crypto.createHash('sha256').update(token).digest('hex');
const makeToken = () => crypto.randomBytes(32).toString('hex');
const walletPatterns = {
  bitcoin: /^(bc1[ac-hj-np-z02-9]{11,87}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/,
  ethereum: /^0x[a-fA-F0-9]{40}$/,
  solana: /^[1-9A-HJ-NP-Za-km-z]{32,44}$/,
  xrp: /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/,
  stellar: /^G[A-Z2-7]{55}$/,
  zcash: /^(t1|t3)[a-zA-Z0-9]{33}$/
};
const defaultDepositAddresses = {
  bitcoin: { name: 'Bitcoin', address: 'bc1qymu6sdct5zehsg9tghnswn3pqt88kkcddss2gz' },
  ethereum: { name: 'Ethereum', address: '0x0207ac5E02613c726610a0f88f14619ddbe164f1' },
  solana: { name: 'Solana', address: '2CQ4hAJAdGMck42XAunaxjUdWeeFHHjvNVpSq9BBBvrU' },
  xrp: { name: 'XRP', address: 'rLx5MED8Fh3VQenyEdQDt4fEy7YGemrQV9' },
  stellar: { name: 'Stellar', address: 'GAHM5IJJEF3MUH7KGNKVCI7R66XYGLJVA5FXM55ST3LITOUXRAY7GPO4' },
  zcash: { name: 'Zcash', address: 't1MLXZDifNbQtVCrB4KzcbiXzitUqEKA2vu' }
};
const parseId = value => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : null;
};
const accountNumber = id => {
  const n = (Number(id) * 104729 + 48031) % 90000000 + 10000000;
  const s = String(n);
  return `${s.slice(0, 4)}-${s.slice(4)}`;
};
const mapUser = row => ({
  id: row.id,
  name: row.name,
  email: row.email,
  role: row.role,
  accountNumber: accountNumber(row.id),
  emailVerified: Boolean(row.email_verified_at),
  email_verified_at: row.email_verified_at,
  flagged: Boolean(row.flagged),
  flagReason: row.flag_reason || '',
  flagged_at: row.flagged_at,
  accountStatus: row.account_status || 'active',
  adminNotes: row.admin_notes || '',
  created_at: row.created_at,
  cash: money(row.cash_cents)
});
const mailer = process.env.SMTP_HOST ? nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: Number(process.env.SMTP_PORT || 587),
  secure: process.env.SMTP_SECURE === 'true',
  auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASSWORD } : undefined
}) : null;
async function sendMail(to, subject, text) {
  if (process.env.RESEND_API_KEY) {
    const from = process.env.EMAIL_FROM || 'NovaBridge <onboarding@resend.dev>';
    const response = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + process.env.RESEND_API_KEY,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ from, to: [to], subject, text })
    });
    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      console.error('Resend error', response.status, detail.slice(0, 300));
      const error = new Error('Email could not be sent.');
      error.code = 'MAIL_FAILED';
      throw error;
    }
    return { sent: true };
  }
  if (mailer) {
    await mailer.sendMail({ from: process.env.EMAIL_FROM, to, subject, text });
    return { sent: true };
  }
  if (!isProduction) console.log(`Development email for ${to}: ${subject}\n${text}`);
  return { sent: false };
}
const audit = async (req, action, metadata = {}) => {
  try { await q('INSERT INTO audit_logs(user_id,action,ip_address,metadata) VALUES($1,$2,$3,$4)', [req.session.userId || null, action, req.ip, metadata]); }
  catch (err) { console.error('Audit log failed:', err.message); }
};

async function initDb() {
  if (isProduction && (!SESSION_SECRET || SESSION_SECRET.length < 32)) {
    throw new Error('SESSION_SECRET must be at least 32 characters in production.');
  }
  if (!DATABASE_URL) throw new Error('DATABASE_URL is required.');
  await q(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      email_verified_at TIMESTAMPTZ,
      verification_token_hash TEXT,
      reset_token_hash TEXT,
      reset_token_expires_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified_at TIMESTAMPTZ;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS verification_token_hash TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS reset_token_hash TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS reset_token_expires_at TIMESTAMPTZ;
    CREATE TABLE IF NOT EXISTS portfolios (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      cash_cents BIGINT NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS activities (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      activity TEXT NOT NULL,
      type TEXT NOT NULL,
      amount_cents BIGINT NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'Pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS activities_user_id_id_idx ON activities(user_id, id DESC);
    CREATE TABLE IF NOT EXISTS products (
      id BIGSERIAL PRIMARY KEY,
      slug TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      description TEXT NOT NULL,
      risk_level TEXT NOT NULL,
      minimum_cents BIGINT NOT NULL,
      status TEXT NOT NULL DEFAULT 'draft',
      verified_at TIMESTAMPTZ,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      action TEXT NOT NULL,
      ip_address INET,
      metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS audit_logs_created_at_idx ON audit_logs(created_at DESC);
    CREATE TABLE IF NOT EXISTS withdrawal_requests (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      network TEXT NOT NULL,
      wallet_address TEXT NOT NULL,
      amount_cents BIGINT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Pending',
      reviewed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
      reviewed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS withdrawal_requests_user_id_idx ON withdrawal_requests(user_id, id DESC);
    ALTER TABLE users ADD COLUMN IF NOT EXISTS flagged BOOLEAN NOT NULL DEFAULT FALSE;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS flag_reason TEXT;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS flagged_at TIMESTAMPTZ;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS flagged_by BIGINT REFERENCES users(id) ON DELETE SET NULL;
    ALTER TABLE users ADD COLUMN IF NOT EXISTS account_status TEXT NOT NULL DEFAULT 'active';
    ALTER TABLE users ADD COLUMN IF NOT EXISTS admin_notes TEXT NOT NULL DEFAULT '';
    ALTER TABLE withdrawal_requests ADD COLUMN IF NOT EXISTS review_note TEXT;
    ALTER TABLE withdrawal_requests ADD COLUMN IF NOT EXISTS activity_id BIGINT REFERENCES activities(id) ON DELETE SET NULL;
    CREATE TABLE IF NOT EXISTS funding_requests (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      network TEXT NOT NULL,
      deposit_address TEXT NOT NULL,
      amount_cents BIGINT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Pending',
      activity_id BIGINT REFERENCES activities(id) ON DELETE SET NULL,
      reviewed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
      reviewed_at TIMESTAMPTZ,
      review_note TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS funding_requests_user_id_idx ON funding_requests(user_id, id DESC);
    CREATE TABLE IF NOT EXISTS linked_wallets (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      network TEXT NOT NULL,
      address TEXT NOT NULL,
      label TEXT NOT NULL DEFAULT '',
      source TEXT NOT NULL DEFAULT 'manual',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (user_id, network, address)
    );
    CREATE INDEX IF NOT EXISTS linked_wallets_user_id_idx ON linked_wallets(user_id, id DESC);
    ALTER TABLE linked_wallets ADD COLUMN IF NOT EXISTS wallet_name TEXT NOT NULL DEFAULT '';
    CREATE TABLE IF NOT EXISTS credit_applications (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      product TEXT NOT NULL,
      amount_cents BIGINT NOT NULL,
      purpose TEXT NOT NULL DEFAULT '',
      network TEXT NOT NULL DEFAULT '',
      wallet_address TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'Pending',
      review_note TEXT,
      reviewed_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
      reviewed_at TIMESTAMPTZ,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS credit_applications_user_id_idx ON credit_applications(user_id, id DESC);
    ALTER TABLE credit_applications ADD COLUMN IF NOT EXISTS collateral_amount TEXT NOT NULL DEFAULT '';
    ALTER TABLE credit_applications ADD COLUMN IF NOT EXISTS collateral_symbol TEXT NOT NULL DEFAULT '';
    ALTER TABLE credit_applications ADD COLUMN IF NOT EXISTS collateral_usd_cents BIGINT NOT NULL DEFAULT 0;
    ALTER TABLE credit_applications ADD COLUMN IF NOT EXISTS collateral_address TEXT NOT NULL DEFAULT '';
    ALTER TABLE credit_applications ADD COLUMN IF NOT EXISTS collateral_status TEXT NOT NULL DEFAULT 'Awaiting';
    ALTER TABLE credit_applications ADD COLUMN IF NOT EXISTS collateral_tx TEXT NOT NULL DEFAULT '';
    CREATE UNIQUE INDEX IF NOT EXISTS credit_applications_collateral_tx_uidx
      ON credit_applications (lower(collateral_tx))
      WHERE collateral_tx <> '';
    ALTER TABLE funding_requests ADD COLUMN IF NOT EXISTS settlement_reference TEXT;
    CREATE UNIQUE INDEX IF NOT EXISTS funding_requests_settlement_ref_idx
      ON funding_requests(settlement_reference)
      WHERE settlement_reference IS NOT NULL;
    CREATE TABLE IF NOT EXISTS allocations (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      amount_cents BIGINT NOT NULL,
      status TEXT NOT NULL DEFAULT 'Pending',
      activity_id BIGINT REFERENCES activities(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      settled_at TIMESTAMPTZ
    );
    CREATE INDEX IF NOT EXISTS allocations_user_id_idx ON allocations(user_id, id DESC);
    CREATE TABLE IF NOT EXISTS deposit_wallets (
      id BIGSERIAL PRIMARY KEY,
      network TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      address TEXT NOT NULL,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      updated_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS client_trades (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      side TEXT NOT NULL,
      pair TEXT NOT NULL,
      symbol TEXT NOT NULL,
      order_type TEXT NOT NULL,
      amount_cents BIGINT NOT NULL,
      price_cents BIGINT NOT NULL,
      units NUMERIC NOT NULL,
      status TEXT NOT NULL DEFAULT 'Recorded',
      tx_hash TEXT NOT NULL,
      activity_id BIGINT REFERENCES activities(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS client_trades_user_id_idx ON client_trades(user_id, id DESC);
  `);
  for (const [network, info] of Object.entries(defaultDepositAddresses)) {
    await q(
      'INSERT INTO deposit_wallets(network,name,address,active) VALUES($1,$2,$3,TRUE) ON CONFLICT (network) DO NOTHING',
      [network, info.name, info.address]
    );
  }
  await q(
    `UPDATE deposit_wallets SET address=$1, name='Ethereum', active=TRUE, updated_at=NOW() WHERE network='ethereum'`,
    [defaultDepositAddresses.ethereum.address]
  );
  if (process.env.ADMIN_EMAIL) {
    await q("UPDATE users SET role='admin', email_verified_at=COALESCE(email_verified_at, NOW()) WHERE email=$1", [email(process.env.ADMIN_EMAIL)]);
  }
}

let dbPromise = null;
function ensureDb() {
  if (!dbPromise) {
    dbPromise = initDb().catch(err => {
      dbPromise = null;
      console.error('Database initialization failed:', err);
      throw err;
    });
  }
  return dbPromise;
}

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  crossOriginOpenerPolicy: false
}));
app.use(express.json({ limit: '100kb' }));
// Public pages do not need the database. Register them before the DB gate
// so a slow or unavailable database cannot take the website down.
app.get(['/admin', '/admin.html'], (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});
app.get('/dashboard/apps', (req, res) => res.sendFile(path.join(__dirname, 'public', 'dashboard.html')));
app.get(['/', '/index.html', '/indexx.html', '/indexxX.html'], sendLanding);
app.use(express.static(path.join(__dirname, 'public'), { index: false }));
app.use((req, res, next) => {
  if (!req.path.startsWith('/api/')) return next();
  ensureDb().then(() => next()).catch(err => {
    const detail = String((err && err.message) || 'database unavailable').slice(0, 180);
    console.error('Database not ready for request:', detail);
    res.status(503).json({ error: 'Service unavailable', detail });
  });
});
app.use((req, res, next) => { res.on('finish', () => { if (req.path.startsWith('/api/')) console.log(`${req.method} ${req.path} ${res.statusCode}`); }); next(); });

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
app.use(['/api/register', '/api/login'], authLimiter);

app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  secret: SESSION_SECRET || 'development-only-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: isProduction,
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

function auth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Authentication required' });
  next();
}

function admin(req, res, next) {
  if (!req.session.userId || req.session.role !== 'admin') return res.status(403).json({ error: 'Administrator access required' });
  next();
}

async function verified(req, res, next) {
  const result = await q('SELECT email_verified_at FROM users WHERE id=$1', [req.session.userId]);
  if (!result.rows[0]?.email_verified_at) return res.status(403).json({ error: 'Verify your email before requesting a withdrawal or allocation.' });
  next();
}

async function getUserRestriction(userId) {
  const result = await q('SELECT flagged, account_status FROM users WHERE id=$1', [userId]);
  const u = result.rows[0];
  if (!u) return { status: 401, error: 'Account not found.' };
  if (u.account_status === 'suspended') return { status: 403, error: 'This account is suspended.' };
  if (u.flagged || u.account_status === 'flagged') return { status: 403, error: 'This account is restricted. Contact support.' };
  return null;
}

async function restricted(req, res, next) {
  const block = await getUserRestriction(req.session.userId);
  if (block) return res.status(block.status).json({ error: block.error });
  next();
}

async function listDepositWallets(activeOnly = true) {
  const result = await q(
    activeOnly
      ? 'SELECT id,network,name,address,active,updated_at FROM deposit_wallets WHERE active=TRUE ORDER BY id'
      : 'SELECT id,network,name,address,active,updated_at FROM deposit_wallets ORDER BY id'
  );
  return result.rows;
}

app.get('/api/health', async (req, res) => {
  try { await q('SELECT 1'); res.json({ ok: true, service: 'novabridge', database: 'connected', time: new Date().toISOString() }); }
  catch (_) { res.status(503).json({ ok: false }); }
});

app.get('/api/products', async (req, res) => {
  const result = await q("SELECT slug,name,category,description,risk_level,minimum_cents,status,verified_at FROM products WHERE status='active' AND verified_at IS NOT NULL ORDER BY id");
  res.json({ products: result.rows.map(product => ({ ...product, minimum: money(product.minimum_cents) })) });
});

app.get('/api/deposit-addresses', auth, async (req, res) => {
  const wallets = await listDepositWallets(true);
  const eth = defaultDepositAddresses.ethereum.address;
  res.json({
    networks: wallets.map(wallet => ({
      id: wallet.network,
      name: wallet.name,
      address: wallet.network === 'ethereum' ? eth : wallet.address
    }))
  });
});

app.post('/api/register', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const e = email(req.body.email);
    const pw = String(req.body.password || '');
    if (name.length < 2 || name.length > 100) return res.status(400).json({ error: 'Enter your name.' });
    if (!/^\S+@\S+\.\S+$/.test(e)) return res.status(400).json({ error: 'Enter a valid email.' });
    if (pw.length < 8 || pw.length > 200) return res.status(400).json({ error: 'Password must be 8–200 characters.' });

    const hash = await bcrypt.hash(pw, 12);
    const verificationToken = makeToken();
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      const r = await client.query('INSERT INTO users(name,email,password_hash,verification_token_hash) VALUES($1,$2,$3,$4) RETURNING id,name,email', [name, e, hash, tokenHash(verificationToken)]);
      const u = r.rows[0];
      await client.query('INSERT INTO portfolios(user_id) VALUES($1)', [u.id]);
      await client.query('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [u.id, 'account.created', { email: e }]);
      await client.query('COMMIT');
      req.session.userId = u.id;
      req.session.role = 'user';
      const response = { user: u, emailVerificationRequired: true };
      const verificationUrl = `${APP_URL}/api/verify-email?token=${verificationToken}`;
      try {
        const mail = await sendMail(e, 'Verify your NovaBridge email', `Verify your email by opening: ${verificationUrl}`);
        if (!mail.sent) response.emailSent = false;
      } catch (mailErr) {
        console.error(mailErr);
        response.emailSent = false;
      }
      res.status(201).json(response);
    } catch (err) {
      await client.query('ROLLBACK');
      if (err.code === '23505') return res.status(409).json({ error: 'An account with that email already exists.' });
      throw err;
    } finally { client.release(); }
  } catch (err) { console.error(err); res.status(500).json({ error: 'Unable to create account.' }); }
});

app.post('/api/login', async (req, res) => {
  try {
    const e = email(req.body.email), pw = String(req.body.password || '');
    const r = await q('SELECT id,name,email,password_hash,role,email_verified_at,flagged,account_status FROM users WHERE email=$1', [e]);
    const u = r.rows[0];
    if (!u || !(await bcrypt.compare(pw, u.password_hash))) return res.status(401).json({ error: 'Invalid email or password.' });
    if (u.account_status === 'suspended') return res.status(403).json({ error: 'This account is suspended.' });
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Unable to start session.' });
      req.session.userId = u.id;
      req.session.role = u.role;
      audit(req, 'account.login');
      res.json({
        user: {
          id: u.id, name: u.name, email: u.email, role: u.role,
          emailVerified: Boolean(u.email_verified_at), flagged: Boolean(u.flagged), accountStatus: u.account_status,
      accountNumber: accountNumber(u.id)
        }
      });
    });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Unable to sign in.' }); }
});

app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

app.post('/api/verification/send', auth, async (req, res) => {
  try {
    const user = await q('SELECT id,email,email_verified_at FROM users WHERE id=$1', [req.session.userId]);
    if (!user.rows[0]) return res.status(401).json({ error: 'Account not found.' });
    if (user.rows[0].email_verified_at) return res.json({ ok: true, alreadyVerified: true });
    const token = makeToken();
    await q('UPDATE users SET verification_token_hash=$1 WHERE id=$2', [tokenHash(token), user.rows[0].id]);
    const verificationUrl = `${APP_URL}/api/verify-email?token=${token}`;
    const mail = await sendMail(user.rows[0].email, 'Verify your NovaBridge email', `Verify your email by opening: ${verificationUrl}`);
    const response = { ok: true, emailed: mail.sent };
    if (!mail.sent) response.verificationUrl = verificationUrl;
    res.json(response);
  } catch (err) {
    console.error(err);
    res.status(err.code === 'MAIL_FAILED' ? 502 : 500).json({ error: err.code === 'MAIL_FAILED' ? err.message : 'Unable to send verification.' });
  }
});

app.get('/api/verify-email', async (req, res) => {
  const token = String(req.query.token || '');
  if (!token) return res.status(400).send('Invalid verification link.');
  const result = await q('UPDATE users SET email_verified_at=NOW(), verification_token_hash=NULL WHERE verification_token_hash=$1 RETURNING id', [tokenHash(token)]);
  if (!result.rows[0]) return res.status(400).send('This verification link is invalid or has already been used.');
  res.send('Email verified. You can return to NovaBridge and sign in.');
});

app.post('/api/password-reset/request', async (req, res) => {
  const e = email(req.body.email);
  const result = await q('SELECT id FROM users WHERE email=$1', [e]);
  const response = { ok: true, message: 'If an account exists, reset instructions have been sent.' };
  if (result.rows[0]) {
    const token = makeToken();
    await q('UPDATE users SET reset_token_hash=$1, reset_token_expires_at=NOW()+INTERVAL \'30 minutes\' WHERE id=$2', [tokenHash(token), result.rows[0].id]);
    await q('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [result.rows[0].id, 'password.reset_requested', { email: e }]);
    const resetUrl = `${APP_URL}/reset-password.html?token=${token}`;
    try {
      const mail = await sendMail(e, 'Reset your NovaBridge password', `Reset your password by opening: ${resetUrl}`);
      if (!mail.sent) response.emailed = false;
    } catch (mailErr) {
      console.error(mailErr);
      response.emailed = false;
    }
  }
  res.json(response);
});

app.post('/api/password-reset/confirm', async (req, res) => {
  const token = String(req.body.token || '');
  const pw = String(req.body.password || '');
  if (pw.length < 8 || pw.length > 200) return res.status(400).json({ error: 'Password must be 8–200 characters.' });
  const hash = await bcrypt.hash(pw, 12);
  const result = await q('UPDATE users SET password_hash=$1, reset_token_hash=NULL, reset_token_expires_at=NULL WHERE reset_token_hash=$2 AND reset_token_expires_at>NOW() RETURNING id', [hash, tokenHash(token)]);
  if (!result.rows[0]) return res.status(400).json({ error: 'Reset link is invalid or expired.' });
  await q('INSERT INTO audit_logs(user_id,action) VALUES($1,$2)', [result.rows[0].id, 'password.reset_completed']);
  res.json({ ok: true });
});

app.get('/api/me', async (req, res) => {
  if (!req.session.userId) return res.json({ authenticated: false });
  const r = await q('SELECT id,name,email,role,email_verified_at,flagged,flag_reason,account_status,created_at FROM users WHERE id=$1', [req.session.userId]);
  if (!r.rows[0]) return res.status(401).json({ error: 'Account not found.' });
  const u = r.rows[0];
  req.session.role = u.role;
  res.json({
    authenticated: true,
    user: {
      id: u.id, name: u.name, email: u.email, role: u.role, created_at: u.created_at,
      emailVerified: Boolean(u.email_verified_at), flagged: Boolean(u.flagged),
      flagReason: u.flag_reason || '', accountStatus: u.account_status,
      accountNumber: accountNumber(u.id)
    }
  });
});

app.get('/api/dashboard', auth, async (req, res) => {
  const p = await q('SELECT cash_cents FROM portfolios WHERE user_id=$1', [req.session.userId]);
  const pending = await q("SELECT COALESCE(SUM(amount_cents),0) AS amount FROM withdrawal_requests WHERE user_id=$1 AND status='Pending'", [req.session.userId]);
  const user = await q('SELECT email_verified_at,flagged,flag_reason,account_status FROM users WHERE id=$1', [req.session.userId]);
  const a = await q('SELECT activity,type,amount_cents,status,created_at FROM activities WHERE user_id=$1 ORDER BY id DESC LIMIT 20', [req.session.userId]);
  const products = await q("SELECT slug,name,category,description,risk_level,minimum_cents FROM products WHERE status='active' AND verified_at IS NOT NULL ORDER BY id");
  const cashCents = Number(p.rows[0]?.cash_cents || 0);
  const pendingCents = Number(pending.rows[0]?.amount || 0);
  const availableCents = Math.max(0, cashCents - pendingCents);
  const u = user.rows[0] || {};
  let proofOfTrades = [];
  try {
    const events = await q(
      `SELECT asset_symbol, network, tx_hash, amount_cents, status
       FROM wallet_tx_events WHERE user_id=$1 ORDER BY id DESC LIMIT 20`,
      [req.session.userId]
    );
    const settled = await q(
      `SELECT network, settlement_reference, amount_cents, status
       FROM funding_requests
       WHERE user_id=$1 AND settlement_reference IS NOT NULL AND settlement_reference <> ''
       ORDER BY id DESC LIMIT 20`,
      [req.session.userId]
    );
    const seen = new Set();
    proofOfTrades = events.rows.map(row => {
      seen.add(row.tx_hash);
      return {
        pair: `${row.asset_symbol || 'Asset'} · ${row.network}`,
        amount: money(row.amount_cents),
        txHash: row.tx_hash,
        status: row.status
      };
    });
    for (const row of settled.rows) {
      if (seen.has(row.settlement_reference)) continue;
      proofOfTrades.push({
        pair: `${row.network} funding`,
        amount: money(row.amount_cents),
        txHash: row.settlement_reference,
        status: row.status
      });
    }
  } catch (err) {
    console.error(err);
  }
  let recordedTrades = [];
  try {
    const trades = await q(
      `SELECT id, side, pair, symbol, order_type, amount_cents, price_cents, units, status, tx_hash
       FROM client_trades WHERE user_id=$1 ORDER BY id DESC LIMIT 50`,
      [req.session.userId]
    );
    recordedTrades = trades.rows.map(row => ({
      id: row.id,
      side: row.side,
      pair: row.pair,
      symbol: row.symbol,
      orderType: row.order_type,
      amount: money(row.amount_cents),
      price: money(row.price_cents),
      units: Number(row.units),
      status: row.status,
      txHash: row.tx_hash
    }));
  } catch (err) {
    console.error(err);
  }
  let summary = { deposits: 0, pnl: 0, orders: 0 };
  try {
    const profit = await q(
      `SELECT COALESCE(SUM(amount_cents),0) AS amount
       FROM activities
       WHERE user_id=$1 AND status='Completed' AND type IN ('Admin Credit','Profit','Reward')`,
      [req.session.userId]
    );
    const reversed = await q(
      `SELECT COALESCE(SUM(amount_cents),0) AS amount
       FROM activities
       WHERE user_id=$1 AND status='Completed' AND type='Admin Debit'`,
      [req.session.userId]
    );
    const funded = await q(
      `SELECT COALESCE(SUM(amount_cents),0) AS amount
       FROM funding_requests
       WHERE user_id=$1 AND status='Approved'`,
      [req.session.userId]
    );
    const orders = await q('SELECT COUNT(*)::int AS n FROM client_trades WHERE user_id=$1', [req.session.userId]);
    const profitCents = Number(profit.rows[0]?.amount || 0) - Number(reversed.rows[0]?.amount || 0);
    summary = {
      deposits: money(Number(funded.rows[0]?.amount || 0)),
      pnl: money(profitCents),
      orders: Number(orders.rows[0]?.n || 0)
    };
  } catch (err) {
    console.error(err);
  }
  res.json({
    portfolio: { cash: money(cashCents), available: money(availableCents), pendingWithdrawal: money(pendingCents) },
    summary,
    emailVerified: Boolean(u.email_verified_at),
    flagged: Boolean(u.flagged),
    flagReason: u.flag_reason || '',
    accountStatus: u.account_status || 'active',
    activities: a.rows.map(x => ({
      ...x,
      activity: (x.type === 'Admin Credit' || x.type === 'Profit' || /^admin credit$/i.test(String(x.activity || ''))) ? 'Profit' : x.activity,
      type: x.type === 'Admin Credit' ? 'Profit' : x.type,
      amount: money(x.amount_cents)
    })),
    products: products.rows.map(x => ({ ...x, minimum: money(x.minimum_cents) })),
    proofOfTrades: recordedTrades.concat(proofOfTrades),
    trades: recordedTrades.concat(proofOfTrades)
  });
});

const linkMessage = (email, nonce) => `NovaBridge Capital\nLink wallet to ${email}\n${nonce}`;

function recoverPersonalSign(message, signature) {
  let sig = String(signature || '').trim();
  if (/^0x[0-9a-fA-F]{130}$/.test(sig)) {
    const v = parseInt(sig.slice(-2), 16);
    if (v < 27) sig = sig.slice(0, -2) + (v + 27).toString(16).padStart(2, '0');
  }
  const hex = Buffer.from(message, 'utf8').toString('hex');
  for (const candidate of [message, hex, '0x' + hex]) {
    try {
      const addr = verifyMessage(candidate, sig);
      if (addr) return addr.toLowerCase();
    } catch (_) {}
  }
  return '';
}

app.get('/api/linked-wallets/nonce', auth, async (req, res) => {
  const user = await q('SELECT email FROM users WHERE id=$1', [req.session.userId]);
  if (!user.rows[0]) return res.status(401).json({ error: 'Account not found.' });
  const nonce = crypto.randomBytes(16).toString('hex');
  req.session.walletNonce = nonce;
  req.session.save(err => {
    if (err) return res.status(500).json({ error: 'Unable to start the wallet connection.' });
    res.json({ message: linkMessage(user.rows[0].email, nonce) });
  });
});

app.post('/api/linked-wallets/connect', auth, async (req, res) => {
  try {
    const nonce = req.session.walletNonce;
    if (!nonce) return res.status(400).json({ error: 'Start the wallet connection again.' });
    const user = await q('SELECT email FROM users WHERE id=$1', [req.session.userId]);
    if (!user.rows[0]) return res.status(401).json({ error: 'Account not found.' });
    const network = String(req.body.network || '').toLowerCase();
    let address = String(req.body.address || '').trim();
    const signature = String(req.body.signature || '').trim();
    const walletName = String(req.body.walletName || '').trim().slice(0, 40);
    const message = linkMessage(user.rows[0].email, nonce);
    if (network === 'ethereum') {
      address = address.toLowerCase();
      let recovered = '';
      try { recovered = recoverPersonalSign(message, signature); }
      catch { recovered = ''; }
      if (!recovered) return res.status(400).json({ error: 'The wallet signature could not be checked.' });
      if (recovered !== address) return res.status(400).json({ error: 'That wallet did not approve the link.' });
    } else if (network === 'solana') {
      let ok = false;
      try {
        const msg = Buffer.from(message);
        const sig = Buffer.from(signature, 'base64');
        const pub = bs58.decode(address);
        ok = nacl.sign.detached.verify(msg, sig, pub);
      } catch { ok = false; }
      if (!ok) return res.status(400).json({ error: 'That wallet did not approve the link.' });
    } else {
      return res.status(400).json({ error: 'Connect MetaMask, Coinbase, Trust, or Phantom for this link.' });
    }
    if (!walletPatterns[network] || !walletPatterns[network].test(address)) return res.status(400).json({ error: 'The wallet returned an unusable address.' });
    delete req.session.walletNonce;
    const result = await q(
      `INSERT INTO linked_wallets(user_id,network,address,label,source,wallet_name) VALUES($1,$2,$3,$4,'connected',$5)
       ON CONFLICT (user_id, network, address) DO UPDATE SET label=EXCLUDED.label, source='connected', wallet_name=EXCLUDED.wallet_name
       RETURNING id,network,address,label,source,wallet_name,created_at`,
      [req.session.userId, network, address, walletName || network, walletName]
    );
    await audit(req, 'wallet.connected', { network, walletName });
    res.status(201).json({ wallet: result.rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'The wallet could not be linked.' });
  }
});

app.get('/api/linked-wallets', auth, async (req, res) => {
  const result = await q('SELECT id,network,address,label,source,wallet_name,created_at FROM linked_wallets WHERE user_id=$1 ORDER BY id DESC', [req.session.userId]);
  res.json({ wallets: result.rows });
});

app.post('/api/linked-wallets', auth, async (req, res) => {
  const network = String(req.body.network || '').toLowerCase();
  let address = String(req.body.address || '').trim();
  const label = String(req.body.label || '').trim().slice(0, 40);
  const source = req.body.source === 'browser' ? 'browser' : 'manual';
  if (network === 'ethereum') address = address.toLowerCase();
  if (!walletPatterns[network] || !walletPatterns[network].test(address)) return res.status(400).json({ error: 'Enter a valid wallet address for the selected network.' });
  const result = await q(
    `INSERT INTO linked_wallets(user_id,network,address,label,source) VALUES($1,$2,$3,$4,$5)
     ON CONFLICT (user_id, network, address) DO UPDATE SET label=EXCLUDED.label, source=EXCLUDED.source
     RETURNING id,network,address,label,source,created_at`,
    [req.session.userId, network, address, label, source]
  );
  await audit(req, 'wallet.linked', { network, source });
  res.status(201).json({ wallet: result.rows[0] });
});

app.delete('/api/linked-wallets/:id', auth, async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Select a wallet.' });
  const result = await q('DELETE FROM linked_wallets WHERE id=$1 AND user_id=$2 RETURNING id', [id, req.session.userId]);
  if (!result.rows[0]) return res.status(404).json({ error: 'Wallet not found.' });
  await audit(req, 'wallet.unlinked', { linkedWalletId: id });
  res.json({ ok: true });
});

app.get('/api/applications', auth, async (req, res) => {
  const result = await q('SELECT id,product,amount_cents,purpose,network,wallet_address,status,review_note,created_at,collateral_amount,collateral_symbol,collateral_usd_cents,collateral_address,collateral_status,collateral_tx FROM credit_applications WHERE user_id=$1 ORDER BY id DESC', [req.session.userId]);
  res.json({ applications: result.rows.map(applicationView) });
});

const collateralAssets = {
  bitcoin: ['BTC'],
  ethereum: ['ETH', 'USDT', 'USDC', 'DAI'],
  solana: ['SOL', 'USDC'],
  xrp: ['XRP'],
  stellar: ['XLM'],
  zcash: ['ZEC']
};
const assetPriceKey = { BTC: 'bitcoin', ETH: 'ethereum', SOL: 'solana', XRP: 'ripple', XLM: 'stellar', ZEC: 'zcash' };
const applicationView = row => ({
  ...row,
  amount: money(row.amount_cents),
  collateralUsd: money(row.collateral_usd_cents)
});

app.post('/api/applications', auth, restricted, async (req, res) => {
  const product = req.body.product === 'credit_card' ? 'credit_card' : req.body.product === 'loan' ? 'loan' : '';
  const amount = Number(req.body.amount);
  const purpose = String(req.body.purpose || '').trim().slice(0, 240);
  const walletId = parseId(req.body.walletId);
  const symbol = String(req.body.symbol || '').toUpperCase();
  const collateralAmount = Number(req.body.collateralAmount);
  if (!product) return res.status(400).json({ error: 'Choose a loan or a credit card.' });
  if (!Number.isFinite(amount) || amount < 500 || amount > 250000) return res.status(400).json({ error: 'Enter an amount from $500 to $250,000.' });
  if (purpose.length < 3) return res.status(400).json({ error: 'Describe what the credit is for.' });
  if (!walletId) return res.status(400).json({ error: 'Connect a wallet, then choose it on the application.' });
  if (!Number.isFinite(collateralAmount) || collateralAmount <= 0) return res.status(400).json({ error: 'Enter the amount of crypto to pledge.' });
  const wallet = await q('SELECT network,address,wallet_name,label FROM linked_wallets WHERE id=$1 AND user_id=$2', [walletId, req.session.userId]);
  if (!wallet.rows[0]) return res.status(400).json({ error: 'Choose a wallet connected to this account.' });
  const row = wallet.rows[0];
  if (!(collateralAssets[row.network] || []).includes(symbol)) return res.status(400).json({ error: 'That asset cannot be pledged from the selected wallet.' });
  const priceKey = assetPriceKey[symbol];
  const price = priceKey ? (await usdPrices())[priceKey] : 1;
  if (!price) return res.status(400).json({ error: 'The collateral price is unavailable. Try again shortly.' });
  const collateralUsdCents = Math.round(collateralAmount * price * 100);
  const amountCents = cents(amount);
  const requiredCents = Math.ceil(amountCents / 2);
  if (collateralUsdCents < requiredCents) return res.status(400).json({ error: `A $${amount.toLocaleString('en-US')} request needs at least $${(requiredCents / 100).toLocaleString('en-US')} of collateral.` });
  const deposit = await q('SELECT address FROM deposit_wallets WHERE network=$1 AND active=TRUE', [row.network]);
  if (!deposit.rows[0]) return res.status(400).json({ error: 'No collateral address is set for this network.' });
  const saved = await q(
    `INSERT INTO credit_applications(user_id,product,amount_cents,purpose,network,wallet_address,collateral_amount,collateral_symbol,collateral_usd_cents,collateral_address)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
     RETURNING id,product,amount_cents,purpose,network,wallet_address,status,created_at,collateral_amount,collateral_symbol,collateral_usd_cents,collateral_address,collateral_status,collateral_tx`,
    [req.session.userId, product, amountCents, purpose, row.network, row.address, String(collateralAmount), symbol, collateralUsdCents, deposit.rows[0].address]
  );
  await audit(req, 'credit.applied', { product, amount, network: row.network, symbol, collateralAmount });
  res.status(201).json({ application: applicationView(saved.rows[0]) });
});

app.post('/api/applications/:id/collateral', auth, async (req, res) => {
  const id = parseId(req.params.id);
  const tx = String(req.body.tx || '').trim().slice(0, 120);
  if (!id || !tx) return res.status(400).json({ error: 'Enter the transfer id from the wallet.' });
  const existing = await q('SELECT * FROM credit_applications WHERE id=$1 AND user_id=$2', [id, req.session.userId]);
  const item = existing.rows[0];
  if (!item) return res.status(404).json({ error: 'Application not found.' });
  if (item.status !== 'Pending') return res.status(409).json({ error: 'This application is no longer pending.' });
  const dup = await q(
    `SELECT id FROM credit_applications
     WHERE collateral_tx <> '' AND lower(collateral_tx)=lower($1) AND id <> $2`,
    [tx, id]
  );
  if (dup.rows[0]) return res.status(409).json({ error: 'That transfer is already attached to another application.' });
  let checked;
  try {
    checked = await verifyCollateralOnChain(item, tx);
  } catch (err) {
    console.error(err);
    return res.status(400).json({ error: 'The transfer could not be checked yet. Try again after it confirms.' });
  }
  if (!checked.ok) return res.status(400).json({ error: checked.error });
  try {
    const saved = await q(
      `UPDATE credit_applications SET collateral_tx=$1, collateral_status=$2 WHERE id=$3
       RETURNING id,product,amount_cents,purpose,network,wallet_address,status,created_at,collateral_amount,collateral_symbol,collateral_usd_cents,collateral_address,collateral_status,collateral_tx`,
      [tx, checked.status, id]
    );
    await audit(req, 'credit.collateral_sent', { applicationId: id, status: checked.status, tx });
    res.json({ ok: true, status: checked.status, application: applicationView(saved.rows[0]) });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ error: 'That transfer is already attached to another application.' });
    console.error(err);
    res.status(500).json({ error: 'The collateral transfer could not be saved.' });
  }
});

function topicAddress(addr) {
  return '0x' + String(addr || '').toLowerCase().replace(/^0x/, '').padStart(64, '0');
}

const ERC20_COLLATERAL = {
  USDT: { address: '0xdAC17F958D2ee523a2206206994597C13D831ec7', decimals: 6 },
  USDC: { address: '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', decimals: 6 },
  DAI: { address: '0x6B175474E89094C44Da98b954EedeAC495271d0F', decimals: 18 }
};
const TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';

async function verifyCollateralOnChain(item, tx) {
  const network = item.network;
  const symbol = item.collateral_symbol;
  const expected = Number(item.collateral_amount);
  const from = item.wallet_address;
  const to = item.collateral_address;
  if (!Number.isFinite(expected) || expected <= 0) return { ok: false, error: 'The pledged amount is not valid.' };

  if (network === 'ethereum') {
    if (!/^0x[a-fA-F0-9]{64}$/.test(tx)) return { ok: false, error: 'Enter the Ethereum transaction hash.' };
    if (symbol === 'ETH') {
      const sent = await ethRpc('eth_getTransactionByHash', [tx]);
      const receipt = await ethRpc('eth_getTransactionReceipt', [tx]);
      if (!sent || !sent.from || sent.from.toLowerCase() !== String(from).toLowerCase()) return { ok: false, error: 'That transfer was not sent from the linked wallet.' };
      if (!sent.to || sent.to.toLowerCase() !== String(to).toLowerCase()) return { ok: false, error: 'That transfer was not sent to the collateral address.' };
      if (units(sent.value, 18) < expected * 0.99) return { ok: false, error: 'That transfer is smaller than the pledged amount.' };
      return { ok: true, status: receipt && receipt.status === '0x1' ? 'Received' : 'Sent' };
    }
    const token = ERC20_COLLATERAL[symbol];
    if (!token) return { ok: false, error: 'That collateral asset cannot be verified on-chain.' };
    const receipt = await ethRpc('eth_getTransactionReceipt', [tx]);
    if (!receipt) return { ok: false, error: 'That transfer is not on Ethereum yet.' };
    const fromTopic = topicAddress(from);
    const toTopic = topicAddress(to);
    let moved = 0n;
    for (const log of receipt.logs || []) {
      if (String(log.address || '').toLowerCase() !== token.address.toLowerCase()) continue;
      const topics = log.topics || [];
      if (String(topics[0] || '').toLowerCase() !== TRANSFER_TOPIC) continue;
      if (String(topics[1] || '').toLowerCase() !== fromTopic) continue;
      if (String(topics[2] || '').toLowerCase() !== toTopic) continue;
      try { moved += BigInt(log.data); } catch (_) {}
    }
    if (units(moved.toString(), token.decimals) < expected * 0.99) {
      return { ok: false, error: 'That transfer was not sent from the linked wallet to the collateral address, or it is smaller than the pledged amount.' };
    }
    return { ok: true, status: receipt.status === '0x1' ? 'Received' : 'Sent' };
  }

  if (network === 'bitcoin') {
    if (!/^[a-fA-F0-9]{64}$/.test(tx)) return { ok: false, error: 'Enter the Bitcoin transaction id.' };
    const body = await fetchJson(`https://blockstream.info/api/tx/${encodeURIComponent(tx)}`);
    const spentFrom = (body.vin || []).some(vin => vin.prevout && vin.prevout.scriptpubkey_address === from);
    if (!spentFrom) return { ok: false, error: 'That transfer was not sent from the linked wallet.' };
    let sats = 0;
    for (const vout of body.vout || []) {
      if (vout.scriptpubkey_address === to) sats += Number(vout.value || 0);
    }
    if (sats / 1e8 < expected * 0.99) return { ok: false, error: 'That transfer was not sent to the collateral address or is smaller than the pledged amount.' };
    return { ok: true, status: body.status && body.status.confirmed ? 'Received' : 'Sent' };
  }

  if (network === 'solana') {
    if (!/^[1-9A-HJ-NP-Za-km-z]{64,88}$/.test(tx)) return { ok: false, error: 'Enter the Solana transaction signature.' };
    const body = await rpc('https://api.mainnet-beta.solana.com', 'getTransaction', [tx, { encoding: 'jsonParsed', maxSupportedTransactionVersion: 0 }]);
    if (!body || !body.meta) return { ok: false, error: 'That transfer is not on Solana yet.' };
    if (symbol === 'SOL') {
      const instructions = [
        ...((body.transaction && body.transaction.message && body.transaction.message.instructions) || []),
        ...((body.meta.innerInstructions) || []).flatMap(group => group.instructions || [])
      ];
      let lamports = 0;
      for (const ix of instructions) {
        const info = ix.parsed && ix.parsed.info;
        if (ix.parsed && ix.parsed.type === 'transfer' && info && info.source === from && info.destination === to) {
          lamports += Number(info.lamports || 0);
        }
      }
      if (lamports / 1e9 < expected * 0.99) return { ok: false, error: 'That transfer was not sent from the linked wallet to the collateral address, or it is smaller than the pledged amount.' };
    } else if (symbol === 'USDC') {
      const mint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
      const sum = (rows, owner) => (rows || []).filter(b => b.mint === mint && b.owner === owner).reduce((total, b) => total + Number(b.uiTokenAmount && b.uiTokenAmount.uiAmount || 0), 0);
      const received = sum(body.meta.postTokenBalances, to) - sum(body.meta.preTokenBalances, to);
      const sent = sum(body.meta.preTokenBalances, from) - sum(body.meta.postTokenBalances, from);
      if (received < expected * 0.99 || sent < expected * 0.99) {
        return { ok: false, error: 'That transfer was not sent from the linked wallet to the collateral address, or it is smaller than the pledged amount.' };
      }
    } else {
      return { ok: false, error: 'That collateral asset cannot be verified on-chain.' };
    }
    return { ok: true, status: body.meta.err == null ? 'Received' : 'Sent' };
  }

  if (network === 'xrp') {
    if (!/^[A-F0-9]{64}$/i.test(tx)) return { ok: false, error: 'Enter the XRP transaction hash.' };
    const data = await fetchJson('https://s1.ripple.com:51234/', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ method: 'tx', params: [{ transaction: tx, binary: false }] })
    });
    const t = data.result || {};
    if (t.Account !== from) return { ok: false, error: 'That transfer was not sent from the linked wallet.' };
    if (t.Destination !== to) return { ok: false, error: 'That transfer was not sent to the collateral address.' };
    const drops = typeof t.Amount === 'string' ? Number(t.Amount) : 0;
    if (drops / 1e6 < expected * 0.99) return { ok: false, error: 'That transfer is smaller than the pledged amount.' };
    const success = Boolean(t.validated && t.meta && t.meta.TransactionResult === 'tesSUCCESS');
    return { ok: true, status: success ? 'Received' : 'Sent' };
  }

  if (network === 'stellar') {
    if (!/^[a-fA-F0-9]{64}$/.test(tx)) return { ok: false, error: 'Enter the Stellar transaction hash.' };
    const ops = await fetchJson(`https://horizon.stellar.org/transactions/${encodeURIComponent(tx)}/operations`);
    const records = (ops._embedded && ops._embedded.records) || [];
    const pay = records.find(record => (record.type === 'payment' || record.type === 'create_account') && record.from === from && (record.to === to || record.account === to));
    if (!pay) return { ok: false, error: 'That transfer was not sent from the linked wallet to the collateral address.' };
    const got = Number(pay.amount || pay.starting_balance || 0);
    if (got < expected * 0.99) return { ok: false, error: 'That transfer is smaller than the pledged amount.' };
    if (symbol === 'XLM' && pay.asset_type && pay.asset_type !== 'native') return { ok: false, error: 'That transfer is not native XLM.' };
    return { ok: true, status: pay.transaction_successful === false ? 'Sent' : 'Received' };
  }

  if (network === 'zcash') {
    if (!/^[a-fA-F0-9]{64}$/.test(tx)) return { ok: false, error: 'Enter the Zcash transaction id.' };
    const data = await fetchJson(`https://api.blockchair.com/zcash/dashboards/transaction/${encodeURIComponent(tx)}`);
    const entry = data.data && data.data[tx];
    if (!entry) return { ok: false, error: 'That transfer is not on Zcash yet.' };
    const spentFrom = (entry.inputs || []).some(input => input.recipient === from);
    if (!spentFrom) return { ok: false, error: 'That transfer was not sent from the linked wallet.' };
    let zat = 0;
    for (const output of entry.outputs || []) {
      if (output.recipient === to) zat += Number(output.value || 0);
    }
    if (zat / 1e8 < expected * 0.99) return { ok: false, error: 'That transfer was not sent to the collateral address or is smaller than the pledged amount.' };
    return { ok: true, status: entry.transaction && entry.transaction.block_id ? 'Received' : 'Sent' };
  }

  return { ok: false, error: 'Collateral on this network could not be verified on-chain.' };
}

app.post('/api/withdrawals', auth, verified, restricted, async (req, res) => {
  const network = String(req.body.network || '').toLowerCase();
  const walletAddress = String(req.body.walletAddress || '').trim();
  const amount = Number(req.body.amount);
  if (!walletPatterns[network] || !walletPatterns[network].test(walletAddress)) return res.status(400).json({ error: 'Enter a valid wallet address for the selected network.' });
  if (!Number.isFinite(amount) || amount <= 0) return res.status(400).json({ error: 'Enter a valid withdrawal amount.' });

  const amountCents = cents(amount);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const portfolio = await client.query('SELECT cash_cents FROM portfolios WHERE user_id=$1 FOR UPDATE', [req.session.userId]);
    const pending = await client.query("SELECT COALESCE(SUM(amount_cents),0) AS amount FROM withdrawal_requests WHERE user_id=$1 AND status='Pending'", [req.session.userId]);
    const availableCents = Number(portfolio.rows[0]?.cash_cents || 0) - Number(pending.rows[0]?.amount || 0);
    if (amountCents > availableCents) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Insufficient available balance.' }); }
    const activity = await client.query('INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5) RETURNING id', [req.session.userId, `Withdrawal request · ${network}`, 'Withdrawal', amountCents, 'Pending']);
    const request = await client.query('INSERT INTO withdrawal_requests(user_id,network,wallet_address,amount_cents,activity_id) VALUES($1,$2,$3,$4,$5) RETURNING id,network,wallet_address,amount_cents,status,created_at', [req.session.userId, network, walletAddress, amountCents, activity.rows[0].id]);
    await client.query('COMMIT');
    await audit(req, 'withdrawal.requested', { withdrawalId: request.rows[0].id, network, amount, walletAddress });
    res.status(201).json({ ok: true, withdrawal: { ...request.rows[0], amount: money(amountCents) } });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Withdrawal request could not be created.' });
  } finally { client.release(); }
});

app.get('/api/admin/audit-logs', auth, admin, async (req, res) => {
  const result = await q('SELECT id,user_id,action,ip_address,metadata,created_at FROM audit_logs ORDER BY id DESC LIMIT 100');
  res.json({ logs: result.rows });
});

app.get('/api/admin/users', auth, admin, async (req, res) => {
  const result = await q(`
    SELECT u.id,u.name,u.email,u.role,u.email_verified_at,u.flagged,u.flag_reason,u.flagged_at,u.account_status,u.admin_notes,u.created_at,p.cash_cents
    FROM users u
    LEFT JOIN portfolios p ON p.user_id = u.id
    ORDER BY u.id DESC
    LIMIT 200
  `);
  res.json({ users: result.rows.map(mapUser) });
});

app.get('/api/admin/withdrawals', auth, admin, async (req, res) => {
  const result = await q(`
    SELECT w.id,w.user_id,w.network,w.wallet_address,w.amount_cents,w.status,w.created_at,u.name,u.email
    FROM withdrawal_requests w
    JOIN users u ON u.id=w.user_id
    ORDER BY w.id DESC
    LIMIT 200
  `);
  res.json({ withdrawals: result.rows.map(item => ({ ...item, amount: money(item.amount_cents) })) });
});

app.post('/api/admin/users/:id/credit', auth, admin, async (req, res) => {
  const userId = Number(req.params.id);
  const amount = Number(req.body.amount);
  const note = String(req.body.note || '').trim();
  if (!Number.isInteger(userId) || userId <= 0) return res.status(400).json({ error: 'Select a valid user.' });
  if (!Number.isFinite(amount) || amount <= 0 || amount > 10000000) return res.status(400).json({ error: 'Enter a credit amount between $0.01 and $10,000,000.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const user = await client.query('SELECT id,name,email FROM users WHERE id=$1 FOR UPDATE', [userId]);
    if (!user.rows[0]) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'User not found.' }); }
    const amountCents = cents(amount);
    const label = (!note || /^admin credit$/i.test(note)) ? 'Profit' : note;
    await client.query('UPDATE portfolios SET cash_cents=cash_cents+$1, updated_at=NOW() WHERE user_id=$2', [amountCents, userId]);
    await client.query('INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5)', [userId, label, 'Profit', amountCents, 'Completed']);
    await client.query('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [req.session.userId, 'user.balance_credited', { creditedUserId: userId, creditedUserEmail: user.rows[0].email, amount, note }]);
    await client.query('COMMIT');
    res.json({ ok: true, user: user.rows[0], amount: money(amountCents) });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Balance adjustment failed.' });
  } finally { client.release(); }
});

app.post('/api/admin/users/:id/reward', auth, admin, async (req, res) => {
  const userId = Number(req.params.id);
  const amount = Number(req.body.amount);
  const reference = String(req.body.reference || '').trim();
  const note = String(req.body.note || '').trim();
  if (!Number.isInteger(userId) || userId <= 0) return res.status(400).json({ error: 'Select a valid user.' });
  if (!Number.isFinite(amount) || amount <= 0 || amount > 10000000) return res.status(400).json({ error: 'Enter a reward amount between $0.01 and $10,000,000.' });
  if (!reference || reference.length > 160) return res.status(400).json({ error: 'A verified settlement reference is required.' });

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const user = await client.query('SELECT id,name,email FROM users WHERE id=$1 FOR UPDATE', [userId]);
    if (!user.rows[0]) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'User not found.' }); }
    const duplicate = await client.query("SELECT id FROM activities WHERE type='Reward' AND activity=$1 LIMIT 1", [`Reward ${reference}`]);
    if (duplicate.rows[0]) { await client.query('ROLLBACK'); return res.status(409).json({ error: 'That settlement reference has already been recorded.' }); }
    const amountCents = cents(amount);
    await client.query('UPDATE portfolios SET cash_cents=cash_cents+$1, updated_at=NOW() WHERE user_id=$2', [amountCents, userId]);
    await client.query('INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5)', [userId, `Reward ${reference}`, 'Reward', amountCents, 'Completed']);
    await client.query('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [req.session.userId, 'user.reward_recorded', { creditedUserId: userId, reference, amount, note }]);
    await client.query('COMMIT');
    res.json({ ok: true, user: user.rows[0], amount: money(amountCents), reference });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Reward could not be recorded.' });
  } finally { client.release(); }
});

app.post('/api/admin/products', auth, admin, async (req, res) => {
  const { slug, name, category, description, riskLevel, minimum } = req.body;
  const minimumCents = cents(minimum);
  if (!slug || !name || !category || !description || !riskLevel || !Number.isFinite(minimumCents) || minimumCents < 0) return res.status(400).json({ error: 'Complete all product fields.' });
  const result = await q('INSERT INTO products(slug,name,category,description,risk_level,minimum_cents,status) VALUES($1,$2,$3,$4,$5,$6,\'draft\') RETURNING *', [slug, name, category, description, riskLevel, minimumCents]);
  await audit(req, 'product.created', { productId: result.rows[0].id });
  res.status(201).json({ product: result.rows[0] });
});

app.post('/api/admin/products/:id/verify', auth, admin, async (req, res) => {
  const result = await q("UPDATE products SET status='active', verified_at=NOW(), updated_at=NOW() WHERE id=$1 RETURNING slug,name,status,verified_at", [req.params.id]);
  if (!result.rows[0]) return res.status(404).json({ error: 'Product not found.' });
  await audit(req, 'product.verified', { productId: req.params.id });
  res.json({ product: result.rows[0] });
});

// Funding requests do not increase the balance. A verified payment/custodian webhook
// must call /api/webhooks/funding before settled funds become available.
app.post('/api/funding-request', auth, restricted, async (req, res) => {
  const n = Number(req.body.amount);
  const network = String(req.body.network || '').toLowerCase();
  if (!Number.isFinite(n) || n < 100 || n > 1000000) return res.status(400).json({ error: 'Amount must be between $100 and $1,000,000.' });
  const deposit = (await q('SELECT network,name,address FROM deposit_wallets WHERE network=$1 AND active=TRUE', [network])).rows[0];
  if (!deposit) return res.status(400).json({ error: 'Select a supported network.' });
  if (network === 'ethereum') deposit.address = defaultDepositAddresses.ethereum.address;
  const c = cents(n);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const activity = await client.query('INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5) RETURNING id', [req.session.userId, `USD Funding Request · ${deposit.name}`, 'Funding', c, 'Pending']);
    await client.query('INSERT INTO funding_requests(user_id,network,deposit_address,amount_cents,activity_id) VALUES($1,$2,$3,$4,$5)', [req.session.userId, network, deposit.address, c, activity.rows[0].id]);
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    return res.status(500).json({ error: 'Funding request could not be created.' });
  } finally { client.release(); }
  await audit(req, 'funding.requested', { amount: n, network, depositAddress: deposit.address });
  res.status(201).json({ ok: true, status: 'Pending', network, depositAddress: deposit.address });
});

app.post('/api/trades', auth, restricted, async (req, res) => {
  const side = req.body.side === 'sell' ? 'sell' : 'buy';
  const pair = String(req.body.pair || '').trim().slice(0, 40);
  const symbol = String(req.body.symbol || '').trim().slice(0, 16);
  const orderType = req.body.orderType === 'limit' ? 'limit' : 'market';
  const amount = Number(req.body.amount);
  const price = Number(req.body.price);
  const units = Number(req.body.units);
  if (!pair || !symbol) return res.status(400).json({ error: 'Choose a market.' });
  if (!Number.isFinite(amount) || amount <= 0) return res.status(400).json({ error: 'Enter a valid order size in USD.' });
  if (!Number.isFinite(price) || price <= 0) return res.status(400).json({ error: 'Enter a valid price.' });
  if (!Number.isFinite(units) || units < 0) return res.status(400).json({ error: 'Enter a valid size.' });
  const txHash = '0x' + crypto.randomBytes(16).toString('hex');
  const amountCents = cents(amount);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (side === 'buy') {
      const portfolio = await client.query('SELECT cash_cents FROM portfolios WHERE user_id=$1 FOR UPDATE', [req.session.userId]);
      const pending = await client.query("SELECT COALESCE(SUM(amount_cents),0) AS amount FROM withdrawal_requests WHERE user_id=$1 AND status='Pending'", [req.session.userId]);
      const availableCents = Number(portfolio.rows[0]?.cash_cents || 0) - Number(pending.rows[0]?.amount || 0);
      if (amountCents > availableCents) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Buy orders need credited funds. Available balance is not enough.' });
      }
      await client.query('UPDATE portfolios SET cash_cents=cash_cents-$1, updated_at=NOW() WHERE user_id=$2', [amountCents, req.session.userId]);
    }
    const activity = await client.query(
      'INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5) RETURNING id',
      [req.session.userId, `${side === 'buy' ? 'Buy' : 'Sell'} ${pair} (${orderType})`, 'Trade', amountCents, 'Recorded']
    );
    const row = await client.query(
      `INSERT INTO client_trades(user_id,side,pair,symbol,order_type,amount_cents,price_cents,units,status,tx_hash,activity_id)
       VALUES($1,$2,$3,$4,$5,$6,$7,$8,'Recorded',$9,$10)
       RETURNING id`,
      [req.session.userId, side, pair, symbol, orderType, amountCents, cents(price), units, txHash, activity.rows[0].id]
    );
    await client.query('COMMIT');
    await audit(req, 'trade.recorded', { tradeId: row.rows[0].id, side, pair, amount, price });
    res.status(201).json({
      ok: true,
      message: `${side.toUpperCase()} ${units.toFixed(6)} ${symbol} recorded at ${price}.`,
      trade: { id: row.rows[0].id, side, pair, symbol, orderType, amount, price, units, status: 'Recorded', txHash }
    });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Trade could not be recorded.' });
  } finally {
    client.release();
  }
});

app.post('/api/webhooks/funding', async (req, res) => {
  const secret = req.get('x-webhook-secret');
  if (!process.env.FUNDING_WEBHOOK_SECRET || secret !== process.env.FUNDING_WEBHOOK_SECRET) return res.status(401).json({ error: 'Unauthorized' });
  const { userId, amount, reference, fundingRequestId } = req.body;
  const n = Number(amount);
  const uid = Number(userId);
  if (!Number.isInteger(uid) || uid <= 0 || !Number.isFinite(n) || n <= 0 || !reference) return res.status(400).json({ error: 'Invalid funding event.' });
  const ref = String(reference).trim().slice(0, 160);
  if (!ref) return res.status(400).json({ error: 'Invalid funding event.' });
  const c = cents(n);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const already = await client.query(
      'SELECT id, status FROM funding_requests WHERE settlement_reference=$1',
      [ref]
    );
    if (already.rows[0]) { await client.query('ROLLBACK'); return res.json({ ok: true, duplicate: true }); }
    const priorActivity = await client.query('SELECT id FROM activities WHERE activity=$1 LIMIT 1', [`Funding ${ref}`]);
    if (priorActivity.rows[0]) { await client.query('ROLLBACK'); return res.json({ ok: true, duplicate: true }); }

    let item;
    if (fundingRequestId) {
      const id = parseId(fundingRequestId);
      if (!id) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Invalid funding event.' }); }
      const locked = await client.query(
        'SELECT * FROM funding_requests WHERE id=$1 AND user_id=$2 FOR UPDATE',
        [id, uid]
      );
      item = locked.rows[0];
    } else {
      const locked = await client.query(
        `SELECT * FROM funding_requests
         WHERE user_id=$1 AND status='Pending' AND amount_cents=$2
         ORDER BY id ASC
         LIMIT 1
         FOR UPDATE`,
        [uid, c]
      );
      item = locked.rows[0];
    }
    if (!item || item.status !== 'Pending') {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'No matching pending funding request.' });
    }
    if (Number(item.amount_cents) !== c) {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'Amount does not match the pending funding request.' });
    }
    const updated = await client.query(
      `UPDATE funding_requests
       SET status='Approved', settlement_reference=$1, reviewed_at=NOW(), review_note='Settled by funding webhook'
       WHERE id=$2 AND status='Pending'
       RETURNING id`,
      [ref, item.id]
    );
    if (!updated.rows[0]) {
      await client.query('ROLLBACK');
      return res.status(409).json({ error: 'No matching pending funding request.' });
    }
    await client.query('UPDATE portfolios SET cash_cents=cash_cents+$1, updated_at=NOW() WHERE user_id=$2', [c, uid]);
    if (item.activity_id) {
      await client.query(`UPDATE activities SET status='Approved' WHERE id=$1`, [item.activity_id]);
    } else {
      await client.query(
        'INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5)',
        [uid, `Funding ${ref}`, 'Funding', c, 'Completed']
      );
    }
    await client.query(
      'INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)',
      [uid, 'funding.webhook_settled', { fundingId: item.id, reference: ref, amount: n }]
    );
    await client.query('COMMIT');
    res.json({ ok: true, fundingRequestId: item.id });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') return res.json({ ok: true, duplicate: true });
    console.error(err);
    res.status(500).json({ error: 'Funding event could not be recorded.' });
  }
  finally { client.release(); }
});

app.post('/api/allocation', auth, verified, restricted, async (req, res) => {
  const name = String(req.body.name || '').trim();
  const n = Number(req.body.amount);
  if (!name || name.length > 120 || !Number.isFinite(n) || n < 100) return res.status(400).json({ error: 'Enter a valid allocation.' });
  const c = cents(n);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const p = await client.query('SELECT cash_cents FROM portfolios WHERE user_id=$1 FOR UPDATE', [req.session.userId]);
    const pending = await client.query(
      "SELECT COALESCE(SUM(amount_cents),0) AS amount FROM withdrawal_requests WHERE user_id=$1 AND status='Pending'",
      [req.session.userId]
    );
    const availableCents = Number(p.rows[0]?.cash_cents || 0) - Number(pending.rows[0]?.amount || 0);
    if (!p.rows[0] || availableCents < c) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Insufficient available balance.' }); }
    const activity = await client.query(
      'INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5) RETURNING id',
      [req.session.userId, name, 'Allocation', c, 'Pending']
    );
    await client.query('UPDATE portfolios SET cash_cents=cash_cents-$1, updated_at=NOW() WHERE user_id=$2', [c, req.session.userId]);
    const allocation = await client.query(
      `INSERT INTO allocations(user_id,name,amount_cents,status,activity_id)
       VALUES($1,$2,$3,'Pending',$4)
       RETURNING id,name,amount_cents,status,created_at`,
      [req.session.userId, name, c, activity.rows[0].id]
    );
    await client.query('COMMIT');
    await audit(req, 'allocation.requested', { name, amount: n, allocationId: allocation.rows[0].id });
    res.json({ ok: true, allocation: { ...allocation.rows[0], amount: money(c) } });
  } catch (err) { await client.query('ROLLBACK'); console.error(err); res.status(500).json({ error: 'Allocation could not be recorded.' }); }
  finally { client.release(); }
});

async function settleAllocation(client, allocationId, userId, nextStatus) {
  const locked = await client.query(
    `SELECT * FROM allocations WHERE id=$1 ${userId ? 'AND user_id=$2' : ''} FOR UPDATE`,
    userId ? [allocationId, userId] : [allocationId]
  );
  const item = locked.rows[0];
  if (!item) return { error: { status: 404, message: 'Allocation not found.' } };
  if (item.status !== 'Pending') return { error: { status: 409, message: 'This allocation is no longer pending.' } };
  if (nextStatus === 'Reversed') {
    await client.query(
      'UPDATE portfolios SET cash_cents=cash_cents+$1, updated_at=NOW() WHERE user_id=$2',
      [item.amount_cents, item.user_id]
    );
  }
  await client.query(
    `UPDATE allocations SET status=$1, settled_at=NOW() WHERE id=$2`,
    [nextStatus, item.id]
  );
  if (item.activity_id) {
    await client.query('UPDATE activities SET status=$1 WHERE id=$2', [nextStatus === 'Reversed' ? 'Reversed' : 'Completed', item.activity_id]);
  }
  return { item };
}

app.post('/api/allocations/:id/cancel', auth, async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Select an allocation.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await settleAllocation(client, id, req.session.userId, 'Reversed');
    if (result.error) { await client.query('ROLLBACK'); return res.status(result.error.status).json({ error: result.error.message }); }
    await client.query('COMMIT');
    await audit(req, 'allocation.cancelled', { allocationId: id });
    res.json({ ok: true, status: 'Reversed' });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Allocation could not be cancelled.' });
  } finally { client.release(); }
});

app.post('/api/admin/allocations/:id/complete', auth, admin, async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Select an allocation.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await settleAllocation(client, id, null, 'Completed');
    if (result.error) { await client.query('ROLLBACK'); return res.status(result.error.status).json({ error: result.error.message }); }
    await client.query('COMMIT');
    await audit(req, 'allocation.completed', { allocationId: id });
    res.json({ ok: true, status: 'Completed' });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Allocation could not be completed.' });
  } finally { client.release(); }
});

app.post('/api/admin/allocations/:id/reverse', auth, admin, async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Select an allocation.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await settleAllocation(client, id, null, 'Reversed');
    if (result.error) { await client.query('ROLLBACK'); return res.status(result.error.status).json({ error: result.error.message }); }
    await client.query('COMMIT');
    await audit(req, 'allocation.reversed', { allocationId: id });
    res.json({ ok: true, status: 'Reversed' });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Allocation could not be reversed.' });
  } finally { client.release(); }
});

app.get('/api/admin/users/:id', auth, admin, async (req, res) => {
  const userId = parseId(req.params.id);
  if (!userId) return res.status(400).json({ error: 'Select a valid user.' });
  const result = await q(`
    SELECT u.id,u.name,u.email,u.role,u.email_verified_at,u.flagged,u.flag_reason,u.flagged_at,u.account_status,u.admin_notes,u.created_at,p.cash_cents
    FROM users u LEFT JOIN portfolios p ON p.user_id=u.id WHERE u.id=$1
  `, [userId]);
  if (!result.rows[0]) return res.status(404).json({ error: 'User not found.' });
  const activities = await q('SELECT id,activity,type,amount_cents,status,created_at FROM activities WHERE user_id=$1 ORDER BY id DESC LIMIT 30', [userId]);
  const wallets = await Promise.all((await q('SELECT id,network,address,label,source,wallet_name,created_at FROM linked_wallets WHERE user_id=$1 ORDER BY id DESC', [userId])).rows.map(async wallet => ({ ...wallet, holding: await walletHolding(wallet.network, wallet.address) })));
  res.json({
    user: mapUser(result.rows[0]),
    activities: activities.rows.map(item => ({ ...item, amount: money(item.amount_cents) })),
    wallets
  });
});

app.patch('/api/admin/users/:id', auth, admin, async (req, res) => {
  const userId = parseId(req.params.id);
  if (!userId) return res.status(400).json({ error: 'Select a valid user.' });
  const existing = await q('SELECT id,email,role FROM users WHERE id=$1', [userId]);
  if (!existing.rows[0]) return res.status(404).json({ error: 'User not found.' });
  if (userId === req.session.userId && req.body.role && req.body.role !== 'admin') {
    return res.status(400).json({ error: 'You cannot remove your own administrator role.' });
  }

  const updates = [];
  const params = [];
  const add = (fragment, value) => { params.push(value); updates.push(`${fragment}=$${params.length}`); };

  if (req.body.name !== undefined) {
    const name = String(req.body.name || '').trim();
    if (name.length < 2 || name.length > 100) return res.status(400).json({ error: 'Enter a valid name.' });
    add('name', name);
  }
  if (req.body.email !== undefined) {
    const e = email(req.body.email);
    if (!/^\S+@\S+\.\S+$/.test(e)) return res.status(400).json({ error: 'Enter a valid email.' });
    add('email', e);
  }
  if (req.body.role !== undefined) {
    const role = String(req.body.role || '').toLowerCase();
    if (!['user', 'admin'].includes(role)) return res.status(400).json({ error: 'Role must be user or admin.' });
    add('role', role);
  }
  if (req.body.emailVerified !== undefined) {
    if (req.body.emailVerified) updates.push('email_verified_at=COALESCE(email_verified_at, NOW())');
    else updates.push('email_verified_at=NULL');
  }
  if (req.body.adminNotes !== undefined) add('admin_notes', String(req.body.adminNotes || '').slice(0, 2000));
  if (req.body.accountStatus !== undefined) {
    const status = String(req.body.accountStatus || '').toLowerCase();
    if (!['active', 'flagged', 'suspended'].includes(status)) return res.status(400).json({ error: 'Invalid account status.' });
    add('account_status', status);
    if (status === 'flagged') {
      updates.push('flagged=TRUE');
      updates.push('flagged_at=COALESCE(flagged_at, NOW())');
      params.push(req.session.userId);
      updates.push(`flagged_by=$${params.length}`);
    }
    if (status === 'active') {
      updates.push('flagged=FALSE');
      updates.push('flag_reason=NULL');
      updates.push('flagged_at=NULL');
      updates.push('flagged_by=NULL');
    }
    if (status === 'suspended') updates.push('flagged=TRUE');
  }
  if (req.body.password) {
    const pw = String(req.body.password);
    if (pw.length < 8 || pw.length > 200) return res.status(400).json({ error: 'Password must be 8–200 characters.' });
    add('password_hash', await bcrypt.hash(pw, 12));
  }

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    if (updates.length) {
      params.push(userId);
      await client.query(`UPDATE users SET ${updates.join(', ')} WHERE id=$${params.length}`, params);
    }
    if (req.body.cash !== undefined) {
      const cashAmount = Number(req.body.cash);
      if (!Number.isFinite(cashAmount) || cashAmount < 0 || cashAmount > 10000000) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Enter a cash balance between $0 and $10,000,000.' });
      }
      const nextCents = cents(cashAmount);
      const current = await client.query('SELECT cash_cents FROM portfolios WHERE user_id=$1 FOR UPDATE', [userId]);
      const previous = Number(current.rows[0]?.cash_cents || 0);
      await client.query('UPDATE portfolios SET cash_cents=$1, updated_at=NOW() WHERE user_id=$2', [nextCents, userId]);
      if (previous !== nextCents) {
        await client.query('INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5)', [userId, 'Admin balance adjustment', 'Admin Adjustment', nextCents - previous, 'Completed']);
      }
    }
    const saved = await client.query(`
      SELECT u.id,u.name,u.email,u.role,u.email_verified_at,u.flagged,u.flag_reason,u.flagged_at,u.account_status,u.admin_notes,u.created_at,p.cash_cents
      FROM users u LEFT JOIN portfolios p ON p.user_id=u.id WHERE u.id=$1
    `, [userId]);
    await client.query('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [req.session.userId, 'user.updated', { targetUserId: userId, fields: Object.keys(req.body) }]);
    await client.query('COMMIT');
    if (req.body.role && userId === req.session.userId) req.session.role = saved.rows[0].role;
    res.json({ ok: true, user: mapUser(saved.rows[0]) });
  } catch (err) {
    await client.query('ROLLBACK');
    if (err.code === '23505') return res.status(409).json({ error: 'An account with that email already exists.' });
    console.error(err);
    res.status(500).json({ error: 'Account could not be updated.' });
  } finally { client.release(); }
});

app.post('/api/admin/users/:id/flag', auth, admin, async (req, res) => {
  const userId = parseId(req.params.id);
  const reason = String(req.body.reason || '').trim();
  if (!userId) return res.status(400).json({ error: 'Select a valid user.' });
  if (userId === req.session.userId) return res.status(400).json({ error: 'You cannot flag your own administrator account.' });
  if (!reason || reason.length > 500) return res.status(400).json({ error: 'Enter a flag reason.' });
  const result = await q(
    "UPDATE users SET flagged=TRUE, flag_reason=$1, flagged_at=NOW(), flagged_by=$2, account_status='flagged' WHERE id=$3 RETURNING id,name,email,flagged,flag_reason,account_status",
    [reason, req.session.userId, userId]
  );
  if (!result.rows[0]) return res.status(404).json({ error: 'User not found.' });
  await audit(req, 'user.flagged', { targetUserId: userId, reason });
  res.json({ ok: true, user: result.rows[0] });
});

app.post('/api/admin/users/:id/unflag', auth, admin, async (req, res) => {
  const userId = parseId(req.params.id);
  if (!userId) return res.status(400).json({ error: 'Select a valid user.' });
  const result = await q(
    "UPDATE users SET flagged=FALSE, flag_reason=NULL, flagged_at=NULL, flagged_by=NULL, account_status='active' WHERE id=$1 RETURNING id,name,email,flagged,account_status",
    [userId]
  );
  if (!result.rows[0]) return res.status(404).json({ error: 'User not found.' });
  await audit(req, 'user.unflagged', { targetUserId: userId });
  res.json({ ok: true, user: result.rows[0] });
});

app.post('/api/admin/users/:id/debit', auth, admin, async (req, res) => {
  const userId = parseId(req.params.id);
  const amount = Number(req.body.amount);
  const note = String(req.body.note || '').trim();
  if (!userId) return res.status(400).json({ error: 'Select a valid user.' });
  if (!Number.isFinite(amount) || amount <= 0 || amount > 10000000) return res.status(400).json({ error: 'Enter a debit amount between $0.01 and $10,000,000.' });
  const amountCents = cents(amount);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const user = await client.query('SELECT id,name,email FROM users WHERE id=$1 FOR UPDATE', [userId]);
    if (!user.rows[0]) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'User not found.' }); }
    const portfolio = await client.query('SELECT cash_cents FROM portfolios WHERE user_id=$1 FOR UPDATE', [userId]);
    if (Number(portfolio.rows[0]?.cash_cents || 0) < amountCents) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Insufficient balance to debit.' }); }
    await client.query('UPDATE portfolios SET cash_cents=cash_cents-$1, updated_at=NOW() WHERE user_id=$2', [amountCents, userId]);
    await client.query('INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5)', [userId, note || 'Admin debit', 'Admin Debit', amountCents, 'Completed']);
    await client.query('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [req.session.userId, 'user.balance_debited', { targetUserId: userId, amount, note }]);
    await client.query('COMMIT');
    res.json({ ok: true, user: user.rows[0], amount: money(amountCents) });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Balance debit failed.' });
  } finally { client.release(); }
});

app.get('/api/admin/funding', auth, admin, async (req, res) => {
  const result = await q(`
    SELECT f.id,f.user_id,f.network,f.deposit_address,f.amount_cents,f.status,f.review_note,f.created_at,f.reviewed_at,u.name,u.email
    FROM funding_requests f JOIN users u ON u.id=f.user_id
    ORDER BY f.id DESC LIMIT 200
  `);
  res.json({ funding: result.rows.map(item => ({ ...item, amount: money(item.amount_cents) })) });
});

async function reviewFunding(req, res, decision) {
  const id = parseId(req.params.id);
  const note = String(req.body.note || '').trim();
  if (!id) return res.status(400).json({ error: 'Select a valid funding request.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const request = await client.query('SELECT * FROM funding_requests WHERE id=$1 FOR UPDATE', [id]);
    const item = request.rows[0];
    if (!item) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Funding request not found.' }); }
    if (item.status !== 'Pending') { await client.query('ROLLBACK'); return res.status(409).json({ error: 'This funding request has already been reviewed.' }); }
    const status = decision === 'approve' ? 'Approved' : 'Declined';
    if (decision === 'approve') {
      await client.query('UPDATE portfolios SET cash_cents=cash_cents+$1, updated_at=NOW() WHERE user_id=$2', [item.amount_cents, item.user_id]);
    }
    await client.query('UPDATE funding_requests SET status=$1, reviewed_by=$2, reviewed_at=NOW(), review_note=$3 WHERE id=$4', [status, req.session.userId, note || null, id]);
    await client.query(
      `UPDATE activities SET status=$1 WHERE id=COALESCE($2, (SELECT id FROM activities WHERE user_id=$3 AND type='Funding' AND amount_cents=$4 AND status='Pending' ORDER BY id DESC LIMIT 1))`,
      [status, item.activity_id, item.user_id, item.amount_cents]
    );
    await client.query('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [req.session.userId, decision === 'approve' ? 'funding.approved' : 'funding.declined', { fundingId: id, userId: item.user_id, amount: money(item.amount_cents), note }]);
    await client.query('COMMIT');
    res.json({ ok: true, status, amount: money(item.amount_cents) });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Funding request could not be reviewed.' });
  } finally { client.release(); }
}

app.post('/api/admin/funding/:id/approve', auth, admin, (req, res) => reviewFunding(req, res, 'approve'));
app.post('/api/admin/funding/:id/decline', auth, admin, (req, res) => reviewFunding(req, res, 'decline'));

async function reviewWithdrawal(req, res, decision) {
  const id = parseId(req.params.id);
  const note = String(req.body.note || '').trim();
  if (!id) return res.status(400).json({ error: 'Select a valid withdrawal request.' });
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const request = await client.query('SELECT * FROM withdrawal_requests WHERE id=$1 FOR UPDATE', [id]);
    const item = request.rows[0];
    if (!item) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Withdrawal request not found.' }); }
    if (item.status !== 'Pending') { await client.query('ROLLBACK'); return res.status(409).json({ error: 'This withdrawal request has already been reviewed.' }); }
    const status = decision === 'approve' ? 'Approved' : 'Declined';
    if (decision === 'approve') {
      const portfolio = await client.query('SELECT cash_cents FROM portfolios WHERE user_id=$1 FOR UPDATE', [item.user_id]);
      if (Number(portfolio.rows[0]?.cash_cents || 0) < Number(item.amount_cents)) {
        await client.query('ROLLBACK');
        return res.status(400).json({ error: 'Insufficient balance to approve this withdrawal.' });
      }
      await client.query('UPDATE portfolios SET cash_cents=cash_cents-$1, updated_at=NOW() WHERE user_id=$2', [item.amount_cents, item.user_id]);
    }
    await client.query('UPDATE withdrawal_requests SET status=$1, reviewed_by=$2, reviewed_at=NOW(), review_note=$3 WHERE id=$4', [status, req.session.userId, note || null, id]);
    await client.query(
      `UPDATE activities SET status=$1 WHERE id=COALESCE($2, (SELECT id FROM activities WHERE user_id=$3 AND type='Withdrawal' AND amount_cents=$4 AND status='Pending' ORDER BY id DESC LIMIT 1))`,
      [status, item.activity_id, item.user_id, item.amount_cents]
    );
    await client.query('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [req.session.userId, decision === 'approve' ? 'withdrawal.approved' : 'withdrawal.declined', { withdrawalId: id, userId: item.user_id, amount: money(item.amount_cents), note }]);
    await client.query('COMMIT');
    res.json({ ok: true, status, amount: money(item.amount_cents) });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'Withdrawal request could not be reviewed.' });
  } finally { client.release(); }
}

app.post('/api/admin/withdrawals/:id/approve', auth, admin, (req, res) => reviewWithdrawal(req, res, 'approve'));
app.post('/api/admin/withdrawals/:id/decline', auth, admin, (req, res) => reviewWithdrawal(req, res, 'decline'));

const balanceCache = new Map();
const priceCache = { at: 0, usd: {} };
const units = (raw, decimals) => {
  const value = BigInt(raw || 0);
  const base = 10n ** BigInt(decimals);
  const whole = value / base;
  const frac = (value % base).toString().padStart(decimals, '0').slice(0, 6).replace(/0+$/, '');
  return Number(`${whole.toString()}${frac ? `.${frac}` : ''}`);
};
async function fetchJson(url, options = {}, ms = 6000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    const response = await fetch(url, { ...options, signal: ctrl.signal });
    if (!response.ok) throw new Error(String(response.status));
    return await response.json();
  } finally { clearTimeout(timer); }
}
async function usdPrices() {
  if (Date.now() - priceCache.at < 60000 && priceCache.usd.bitcoin) return priceCache.usd;
  try {
    const data = await fetchJson('https://api.coingecko.com/api/v3/simple/price?ids=bitcoin,ethereum,solana,ripple,stellar,zcash&vs_currencies=usd');
    priceCache.usd = Object.fromEntries(Object.entries(data).map(([key, value]) => [key, Number(value.usd) || 0]));
    priceCache.at = Date.now();
  } catch (_) {}
  return priceCache.usd;
}
async function rpc(url, method, params) {
  const data = await fetchJson(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  if (data.error) throw new Error(data.error.message || 'rpc');
  return data.result;
}
async function ethRpc(method, params) {
  const urls = ['https://ethereum-rpc.publicnode.com', 'https://eth.llamarpc.com'];
  let last;
  for (const url of urls) {
    try { return await rpc(url, method, params); }
    catch (err) { last = err; }
  }
  throw last;
}
async function nativeAndTokens(network, address) {
  if (network === 'ethereum') {
    const eth = units(await ethRpc('eth_getBalance', [address, 'latest']), 18);
    const call = async (token, decimals) => {
      const data = `0x70a08231${address.toLowerCase().replace(/^0x/, '').padStart(64, '0')}`;
      const result = await ethRpc('eth_call', [{ to: token, data }, 'latest']);
      return units(result, decimals);
    };
    const [usdt, usdc, dai] = await Promise.all([
      call('0xdAC17F958D2ee523a2206206994597C13D831ec7', 6).catch(() => 0),
      call('0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', 6).catch(() => 0),
      call('0x6B175474E89094C44Da98b954EedeAC495271d0F', 18).catch(() => 0)
    ]);
    return [{ symbol: 'ETH', amount: eth, price: 'ethereum' }, { symbol: 'USDT', amount: usdt, price: 1 }, { symbol: 'USDC', amount: usdc, price: 1 }, { symbol: 'DAI', amount: dai, price: 1 }];
  }
  if (network === 'bitcoin') {
    const data = await fetchJson(`https://blockstream.info/api/address/${encodeURIComponent(address)}`);
    const sats = Number(data.chain_stats.funded_txo_sum) - Number(data.chain_stats.spent_txo_sum);
    return [{ symbol: 'BTC', amount: sats / 1e8, price: 'bitcoin' }];
  }
  if (network === 'solana') {
    const sol = (await rpc('https://api.mainnet-beta.solana.com', 'getBalance', [address])).value / 1e9;
    let usdc = 0;
    try {
      const token = await rpc('https://api.mainnet-beta.solana.com', 'getTokenAccountsByOwner', [address, { mint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v' }, { encoding: 'jsonParsed' }]);
      usdc = (token.value || []).reduce((sum, item) => sum + Number(item.account.data.parsed.info.tokenAmount.uiAmount || 0), 0);
    } catch (_) {}
    return [{ symbol: 'SOL', amount: sol, price: 'solana' }, { symbol: 'USDC', amount: usdc, price: 1 }];
  }
  if (network === 'xrp') {
    try {
      const data = await fetchJson('https://s1.ripple.com:51234/', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ method: 'account_info', params: [{ account: address, ledger_index: 'validated' }] }) });
      return [{ symbol: 'XRP', amount: Number(data.result.account_data.Balance) / 1e6, price: 'ripple' }];
    } catch (_) { return [{ symbol: 'XRP', amount: 0, price: 'ripple' }]; }
  }
  if (network === 'stellar') {
    try {
      const data = await fetchJson(`https://horizon.stellar.org/accounts/${encodeURIComponent(address)}`);
      const native = (data.balances || []).find(item => item.asset_type === 'native');
      return [{ symbol: 'XLM', amount: Number(native?.balance || 0), price: 'stellar' }];
    } catch (_) { return [{ symbol: 'XLM', amount: 0, price: 'stellar' }]; }
  }
  if (network === 'zcash') {
    const data = await fetchJson(`https://api.blockchair.com/zcash/dashboards/address/${encodeURIComponent(address)}`);
    const zat = Number(data.data?.[address]?.address?.balance || 0);
    return [{ symbol: 'ZEC', amount: zat / 1e8, price: 'zcash' }];
  }
  return [];
}
async function walletHolding(network, address) {
  const key = `${network}:${address}`;
  const hit = balanceCache.get(key);
  if (hit && Date.now() - hit.at < 60000) return hit.value;
  let value = { label: 'Balance unavailable' };
  try {
    const parts = await nativeAndTokens(network, address);
    const prices = await usdPrices();
    const shown = parts.filter(part => part.amount > 0);
    const usd = parts.reduce((sum, part) => sum + part.amount * (part.price === 1 ? 1 : (prices[part.price] || 0)), 0);
    const lines = (shown.length ? shown : parts.slice(0, 1)).map(part => `${part.amount.toLocaleString('en-US', { maximumFractionDigits: 6 })} ${part.symbol}`);
    const usdText = usd.toLocaleString('en-US', { style: 'currency', currency: 'USD' });
    value = { label: `${lines.join(' · ')} · about ${usdText}`, usd };
  } catch (_) {}
  balanceCache.set(key, { at: Date.now(), value });
  return value;
}

app.get('/api/admin/applications', auth, admin, async (req, res) => {
  const result = await q(`
    SELECT a.id,a.user_id,a.product,a.amount_cents,a.purpose,a.network,a.wallet_address,a.status,a.review_note,a.created_at,a.collateral_amount,a.collateral_symbol,a.collateral_usd_cents,a.collateral_address,a.collateral_status,a.collateral_tx,u.name,u.email,p.cash_cents
    FROM credit_applications a
    JOIN users u ON u.id=a.user_id
    LEFT JOIN portfolios p ON p.user_id=a.user_id
    ORDER BY a.id DESC LIMIT 100
  `);
  const rows = result.rows.map(row => ({ ...row, amount: money(row.amount_cents), cash: money(row.cash_cents), collateralUsd: money(row.collateral_usd_cents), accountNumber: accountNumber(row.user_id) }));
  const applications = await Promise.all(rows.map(async row => ({ ...row, holding: await walletHolding(row.network, row.wallet_address) })));
  res.json({ applications });
});

app.post('/api/admin/applications/:id/collateral', auth, admin, async (req, res) => {
  const id = parseId(req.params.id);
  if (!id) return res.status(400).json({ error: 'Choose an application.' });
  const result = await q(`UPDATE credit_applications SET collateral_status='Received' WHERE id=$1 AND status='Pending' RETURNING id,user_id,collateral_amount,collateral_symbol`, [id]);
  if (!result.rows[0]) return res.status(409).json({ error: 'That application is no longer awaiting collateral.' });
  await audit(req, 'credit.collateral_received', { applicationId: id });
  res.json({ ok: true });
});

app.post('/api/admin/applications/:id/:decision', auth, admin, async (req, res) => {
  const id = parseId(req.params.id);
  const approve = req.params.decision === 'approve';
  const decline = req.params.decision === 'decline';
  if (!id || (!approve && !decline)) return res.status(400).json({ error: 'Choose a valid application.' });
  const note = String(req.body.note || '').slice(0, 240);
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const appRow = await client.query('SELECT * FROM credit_applications WHERE id=$1 FOR UPDATE', [id]);
    const item = appRow.rows[0];
    if (!item) { await client.query('ROLLBACK'); return res.status(404).json({ error: 'Application not found.' }); }
    if (item.status !== 'Pending') { await client.query('ROLLBACK'); return res.status(409).json({ error: 'That application is no longer pending.' }); }
    let balance = null;
    if (approve) {
      if (item.collateral_status !== 'Received') { await client.query('ROLLBACK'); return res.status(400).json({ error: 'Collateral has not been received yet.' }); }
      const requiredCents = Math.ceil(Number(item.amount_cents) / 2);
      if (Number(item.collateral_usd_cents) < requiredCents) { await client.query('ROLLBACK'); return res.status(400).json({ error: 'The collateral is less than half the requested amount.' }); }
      const label = item.product === 'credit_card' ? 'Credit line disbursement' : 'Loan disbursement';
      await client.query('UPDATE portfolios SET cash_cents=cash_cents+$1, updated_at=NOW() WHERE user_id=$2', [item.amount_cents, item.user_id]);
      await client.query('INSERT INTO activities(user_id,activity,type,amount_cents,status) VALUES($1,$2,$3,$4,$5)', [item.user_id, label, item.product === 'credit_card' ? 'Credit' : 'Loan', item.amount_cents, 'Completed']);
      const bal = await client.query('SELECT cash_cents FROM portfolios WHERE user_id=$1', [item.user_id]);
      balance = money(bal.rows[0]?.cash_cents || 0);
    }
    const status = approve ? 'Disbursed' : 'Declined';
    await client.query('UPDATE credit_applications SET status=$1, review_note=$2, reviewed_by=$3, reviewed_at=NOW() WHERE id=$4', [status, note || null, req.session.userId, id]);
    await client.query('INSERT INTO audit_logs(user_id,action,metadata) VALUES($1,$2,$3)', [req.session.userId, approve ? 'credit.disbursed' : 'credit.declined', { applicationId: id, userId: item.user_id, amount: money(item.amount_cents), product: item.product }]);
    await client.query('COMMIT');
    res.json({ ok: true, status, amount: money(item.amount_cents), balance });
  } catch (err) {
    await client.query('ROLLBACK');
    console.error(err);
    res.status(500).json({ error: 'The application could not be updated.' });
  } finally { client.release(); }
});

app.get('/api/admin/wallets', auth, admin, async (req, res) => {
  res.json({ wallets: await listDepositWallets(false) });
});

app.put('/api/admin/wallets/:network', auth, admin, async (req, res) => {
  const network = String(req.params.network || '').trim().toLowerCase();
  const name = String(req.body.name || '').trim();
  const address = String(req.body.address || '').trim();
  const active = req.body.active !== false;
  if (!/^[a-z0-9_-]{2,32}$/.test(network)) return res.status(400).json({ error: 'Enter a valid network id.' });
  if (!name || name.length > 60) return res.status(400).json({ error: 'Enter a network name.' });
  if (!address || address.length > 200) return res.status(400).json({ error: 'Enter a wallet address.' });
  if (network === 'ethereum' && address.toLowerCase() !== defaultDepositAddresses.ethereum.address.toLowerCase()) {
    return res.status(400).json({ error: 'The Ethereum deposit address cannot be changed.' });
  }
  if (walletPatterns[network] && !walletPatterns[network].test(address)) return res.status(400).json({ error: 'Enter a valid wallet address for this network.' });
  const result = await q(`
    INSERT INTO deposit_wallets(network,name,address,active,updated_by,updated_at)
    VALUES($1,$2,$3,$4,$5,NOW())
    ON CONFLICT (network) DO UPDATE SET name=EXCLUDED.name, address=EXCLUDED.address, active=EXCLUDED.active, updated_by=EXCLUDED.updated_by, updated_at=NOW()
    RETURNING id,network,name,address,active,updated_at
  `, [network, name, address, active, req.session.userId]);
  await audit(req, 'wallet.updated', { network, name, address, active });
  res.json({ ok: true, wallet: result.rows[0] });
});

function sendLanding(req, res) {
  const origin = `${req.protocol}://${req.get('host')}`;
  let html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
  html = html.replaceAll('href="/dashboard/apps"', `href="${origin}/dashboard/apps"`);
  const bridge = `<script>(function(){document.addEventListener('click',function(e){var t=e.target&&e.target.closest&&e.target.closest('a');if(!t)return;var h=t.getAttribute('href')||'';if(h==='/dashboard/apps'||h.endsWith('/dashboard/apps')){e.preventDefault();e.stopPropagation();location.assign(location.origin+'/dashboard/apps');}},true);})();</script>`;
  html = html.replace(/<body([^>]*)>/i, `<body$1>${bridge}`);
  res.set('Cache-Control', 'no-store');
  res.type('html').send(html);
}

const { createTransactionEngine } = require('./scheduler');

const txEngine = createTransactionEngine({
  pool,
  q,
  cents,
  money,
  ethRpc,
  fetchJson,
  usdPrices
});

ensureDb().then(() => txEngine.ensureSchedulerTables()).catch(() => {});

// External cron / scheduler trigger endpoint
app.post('/api/jobs/tick', async (req, res) => {
  const secret = req.get('x-cron-secret');
  if (!process.env.CRON_SECRET || secret !== process.env.CRON_SECRET) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  try {
    const result = await txEngine.runSchedulerTick();
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Scheduler tick failed' });
  }
});

// Listener status endpoint
app.get('/api/listener/status', auth, admin, async (req, res) => {
  const state = await q('SELECT * FROM wallet_listener_state ORDER BY network');
  const events = await q('SELECT * FROM wallet_tx_events ORDER BY detected_at DESC LIMIT 20');
  res.json({ state: state.rows, events: events.rows });
});

// Recurring transactions routes
app.get('/api/recurring-transactions', auth, async (req, res) => {
  const r = await q('SELECT * FROM recurring_transactions WHERE user_id=$1 ORDER BY id DESC', [req.session.userId]);
  res.json({
    items: r.rows.map(item => ({ ...item, amount: money(item.amount_cents) }))
  });
});

app.post('/api/recurring-transactions', auth, restricted, async (req, res) => {
  const label = String(req.body.label || '').trim().slice(0, 120);
  const amount = Number(req.body.amount);
  const intervalUnit = String(req.body.intervalUnit || 'day').toLowerCase();
  const intervalCount = Math.max(1, Math.min(365, Number(req.body.intervalCount || 1)));
  const pair = String(req.body.pair || req.body.network || 'bitcoin').toLowerCase();
  const markets = new Set(['bitcoin', 'ethereum', 'solana', 'ripple', 'zcash']);
  const minCapital = 2000;

  if (!label) return res.status(400).json({ error: 'Enter a name for the bot.' });
  if (!markets.has(pair)) return res.status(400).json({ error: 'Choose a market for the bot.' });
  if (!Number.isFinite(amount) || amount < minCapital) return res.status(400).json({ error: 'The minimum trading capital for a bot is $2,000.' });
  if (!txEngine.ALLOWED_UNITS.has(intervalUnit)) return res.status(400).json({ error: 'Invalid schedule interval.' });

  const portfolio = await q('SELECT cash_cents FROM portfolios WHERE user_id=$1', [req.session.userId]);
  const pending = await q("SELECT COALESCE(SUM(amount_cents),0) AS amount FROM withdrawal_requests WHERE user_id=$1 AND status='Pending'", [req.session.userId]);
  const availableCents = Number(portfolio.rows[0]?.cash_cents || 0) - Number(pending.rows[0]?.amount || 0);
  if (availableCents < cents(minCapital) || cents(amount) > availableCents) {
    return res.status(400).json({
      error: `Available balance is ${money(Math.max(0, availableCents))}. A bot cannot start until an admin has credited at least $2,000 and the balance covers this capital.`
    });
  }

  const r = await q(
    `INSERT INTO recurring_transactions(
       user_id, action_type, label, amount_cents, network, wallet_address,
       interval_unit, interval_count, next_run_at, status
     )
     VALUES($1, 'bot', $2, $3, $4, NULL, $5, $6, NOW(), 'active')
     RETURNING *`,
    [req.session.userId, label, cents(amount), pair, intervalUnit, intervalCount]
  );
  await audit(req, 'bot.started', { recurringId: r.rows[0].id, amount, pair, intervalUnit, intervalCount });
  res.status(201).json({ item: { ...r.rows[0], amount: money(r.rows[0].amount_cents) } });
});

app.post('/api/recurring-transactions/:id/:action', auth, async (req, res) => {
  const id = parseId(req.params.id);
  const action = req.params.action;
  if (!id || !['pause', 'resume', 'cancel'].includes(action)) return res.status(400).json({ error: 'Invalid action.' });
  if (action === 'resume') {
    const existing = await q('SELECT action_type, amount_cents FROM recurring_transactions WHERE id=$1 AND user_id=$2', [id, req.session.userId]);
    if (existing.rows[0] && existing.rows[0].action_type === 'bot') {
      const portfolio = await q('SELECT cash_cents FROM portfolios WHERE user_id=$1', [req.session.userId]);
      const pending = await q("SELECT COALESCE(SUM(amount_cents),0) AS amount FROM withdrawal_requests WHERE user_id=$1 AND status='Pending'", [req.session.userId]);
      const availableCents = Number(portfolio.rows[0]?.cash_cents || 0) - Number(pending.rows[0]?.amount || 0);
      if (availableCents < 200000 || availableCents < Number(existing.rows[0].amount_cents)) {
        return res.status(400).json({ error: `Available balance is ${money(Math.max(0, availableCents))}. A bot cannot run until an admin has credited at least $2,000.` });
      }
    }
  }
  const nextStatus = action === 'pause' ? 'paused' : action === 'resume' ? 'active' : 'cancelled';
  const r = await q(
    `UPDATE recurring_transactions
     SET status=$1, updated_at=NOW()
     WHERE id=$2 AND user_id=$3 AND status <> 'cancelled'
     RETURNING *`,
    [nextStatus, id, req.session.userId]
  );
  if (!r.rows[0]) return res.status(404).json({ error: 'Recurring rule not found.' });
  await audit(req, `recurring.${action}`, { recurringId: id });
  res.json({ item: { ...r.rows[0], amount: money(r.rows[0].amount_cents) } });
});

// Remote transaction command handler (HMAC signature + replay window + idempotency)
app.post('/api/commands/execute', async (req, res) => {
  const secret = process.env.REMOTE_COMMAND_SECRET;
  const sig = String(req.get('x-command-signature') || '');
  const ts = String(req.get('x-command-timestamp') || '');
  const commandId = String(req.get('x-command-id') || req.body.commandId || '').trim();

  if (!secret || !sig || !ts || !commandId) {
    return res.status(401).json({ error: 'Missing command signature headers or commandId' });
  }
  const ageMs = Math.abs(Date.now() - Number(ts));
  if (!Number.isFinite(ageMs) || ageMs > 5 * 60 * 1000) {
    return res.status(401).json({ error: 'Command timestamp expired' });
  }

  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${ts}.${JSON.stringify(req.body)}`)
    .digest('hex');

  const sigBuf = Buffer.from(sig, 'hex');
  const expBuf = Buffer.from(expected, 'hex');
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return res.status(401).json({ error: 'Invalid command signature' });
  }

  try {
    const out = await txEngine.executeRemoteCommand({
      commandId,
      source: String(req.body.source || 'remote-api').slice(0, 60),
      commandType: String(req.body.commandType || '').trim(),
      targetUserId: req.body.targetUserId ? Number(req.body.targetUserId) : null,
      payload: req.body.payload || {}
    });
    res.json(out);
  } catch (err) {
    res.status(400).json({ error: err.message || 'Command rejected' });
  }
});

app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Not found' });
  sendLanding(req, res);
});

module.exports = app;

if (!onVercel) {
  ensureDb().then(() => {
    txEngine.startBackgroundLoop(30000);
    app.listen(PORT, () => console.log(`NovaBridge listening on ${PORT}`));
  }).catch(err => {
    console.error('Database initialization failed:', err);
    process.exit(1);
  });
}
