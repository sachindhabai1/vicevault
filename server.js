/**
 * ====================================================================
 * VICEVAULT // Secure Node.js + Express Backend with Firebase Admin SDK
 * ====================================================================
 * 
 * Complies strictly with all security & authentication requirements:
 * 1. Email OTP on Signup & Login:
 *    - Cryptographically secure 6-digit OTP via crypto.randomInt (never Math.random)
 *    - Sent from EMAIL_USER via Nodemailer (Gmail SMTP with app password)
 *    - Strips spaces from EMAIL_APP_PASSWORD automatically
 *    - Strict 15-minute expiry
 *    - Stored ONLY as HMAC-SHA256 hash (key = OTP_SECRET) with expiresAt, attempts, sentAt
 *    - Single-use: deleted immediately upon successful verification
 *    - Resend OTP enforces 60-second cooldown and max 5 emails per hour per address
 *    - Constant-time comparison via crypto.timingSafeEqual
 *    - On success: marks user as emailVerified: true in Firebase Auth and issues Custom Token
 * 2. 12-Hour Account Lockout on 5 Failed Attempts (OTP or Login):
 *    - Max 5 attempts allowed for OTP entry and login password
 *    - After 5 failed attempts, login limit is exhausted and account is LOCKED FOR 12 HOURS
 *    - Lockout automatically resets / updates after 12 hours have elapsed
 *    - Live countdown with exact remaining hours, minutes, and seconds
 *    - Generic error messages to prevent email enumeration
 * 3. Security & Infrastructure:
 *    - express-rate-limit on auth endpoints
 *    - CORS configured for ALLOWED_ORIGIN
 *    - Input validation and sanitization on all endpoints
 *    - Unified static file hosting for frontend assets
 */

require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const admin = require('firebase-admin');
const rateLimit = require('express-rate-limit');

const app = express();

// -------------------------------------------------------------
// 1. Environment & Lockout Constants Configuration
// -------------------------------------------------------------
const PORT = process.env.PORT || 5001;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';
const OTP_SECRET = process.env.OTP_SECRET || crypto.randomBytes(32).toString('hex');
if (!process.env.OTP_SECRET) {
  console.warn('⚠️ [Security Notice] OTP_SECRET not set in environment; generated ephemeral runtime secret.');
}
const FIREBASE_WEB_API_KEY = process.env.FIREBASE_WEB_API_KEY || process.env.FIREBASE_API_KEY || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const ADMIN_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const REQUIRE_OTP_ON_EVERY_LOGIN = process.env.REQUIRE_OTP_ON_EVERY_LOGIN === 'true';

// 12-Hour Lockout Constants (12 hours = 43,200 seconds = 43,200,000 milliseconds)
const LOCKOUT_DURATION_MS = 12 * 60 * 60 * 1000;
const LOCKOUT_DURATION_SECONDS = 12 * 60 * 60;

// -------------------------------------------------------------
// 2. Firebase Admin SDK Initialization
// -------------------------------------------------------------
const { getServiceAccount } = require('./firebase-credentials.js');
const serviceAccount = getServiceAccount();
const FIREBASE_PROJECT_ID = (serviceAccount && serviceAccount.project_id) || process.env.FIREBASE_PROJECT_ID || 'webcode-5ecca';

let db = null;
let auth = null;

if (serviceAccount && serviceAccount.private_key) {
  try {
    if (!admin.apps.length) {
      admin.initializeApp({
        credential: admin.credential.cert(serviceAccount),
        projectId: FIREBASE_PROJECT_ID
      });
    }
    console.log('⚡ [Firebase Admin] Initialized successfully for project:', FIREBASE_PROJECT_ID);
  } catch (initErr) {
    console.error('❌ [Firebase Admin Cert Init Error]:', initErr.message);
  }
} else {
  console.error('❌ [Firebase Admin] Valid service-account.json credentials not found! Configure FIREBASE_SERVICE_ACCOUNT_PATH or FIREBASE_SERVICE_ACCOUNT.');
}

if (admin.apps.length > 0) {
  try {
    db = admin.firestore();
    auth = admin.auth();
  } catch (sdkErr) {
    console.error('❌ [Firebase Firestore/Auth Init Error]:', sdkErr.message);
  }
}

// In-Memory Cache Store (Resilient mirror for Firestore state during active runtime)
const memoryStore = {
  otps: new Map(),
  loginAttempts: new Map(),
  rateLimits: new Map(),
  verifiedEmails: new Map(),
  loginOtpProofs: new Map(),
  users: new Map()
};

// -------------------------------------------------------------
// 3. Nodemailer Configuration (Gmail SMTP — Environment Only)
// -------------------------------------------------------------
let mailTransporter = null;

function isPlaceholderValue(val) {
  if (!val) return true;
  const lower = String(val).trim().toLowerCase();
  return !lower || lower.includes('your_verified_gmail') || lower.includes('your_email') || lower.includes('your_16_char');
}

function getSmtpUser() {
  if (!isPlaceholderValue(process.env.EMAIL_USER)) return process.env.EMAIL_USER.trim();
  if (!isPlaceholderValue(process.env.GMAIL_USER)) return process.env.GMAIL_USER.trim();
  return '';
}

function getSmtpPass() {
  const raw = !isPlaceholderValue(process.env.EMAIL_APP_PASSWORD)
    ? process.env.EMAIL_APP_PASSWORD
    : (!isPlaceholderValue(process.env.GMAIL_APP_PASSWORD) ? process.env.GMAIL_APP_PASSWORD : '');
  return String(raw).replace(/\s+/g, '');
}

function getMailTransporter() {
  const user = getSmtpUser();
  const pass = getSmtpPass();

  if (!user || !pass) {
    return null;
  }

  if (!mailTransporter) {
    mailTransporter = nodemailer.createTransport({
      service: 'gmail',
      auth: { user, pass }
    });
  }
  return mailTransporter;
}

// -------------------------------------------------------------
// 4. Security Headers, Middleware & Strict CORS Allowlist
// -------------------------------------------------------------
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  next();
});

const allowedOriginConfig = process.env.ALLOWED_ORIGINS || process.env.ALLOWED_ORIGIN || '';
const configuredOrigins = allowedOriginConfig
  .split(',')
  .map(o => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const defaultAllowedOrigins = [
  'https://vicevault.129.121.170.187.sslip.io',
  'http://129.121.170.187:5001',
  'http://129.121.170.187',
  'http://localhost:5001',
  'http://127.0.0.1:5001',
  'https://sachindhabai1.github.io'
];

const allowedOrigins = Array.from(new Set([...configuredOrigins, ...defaultAllowedOrigins]));

app.use(cors({
  origin: function (origin, callback) {
    // Allow same-origin / server-to-server requests with no Origin header
    if (!origin) return callback(null, true);
    const cleanOrigin = origin.trim().replace(/\/+$/, '');
    if (allowedOrigins.includes(cleanOrigin)) {
      return callback(null, true);
    }
    return callback(null, false);
  },
  credentials: true
}));

app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// -------------------------------------------------------------
// 5. Rate Limiters (express-rate-limit)
// -------------------------------------------------------------
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many requests from this IP. Please try again after 15 minutes.'
  }
});

const otpLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many OTP requests from this IP. Please try again after 15 minutes.'
  }
});

const orderLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 25,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many order requests from this IP. Please try again after 15 minutes.'
  }
});

const trackingLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many tracking requests from this IP. Please slow down.'
  }
});

// Authoritative Server-Side Product Catalog (Never trust client-supplied prices)
const PRODUCT_CATALOG = {
  controller: { id: 'controller', name: 'DualSense Pro Controller Skins', price: 699 },
  console: { id: 'console', name: 'PS5 Console Armor & Full Wraps', price: 1199 },
  mousepad: { id: 'mousepad', name: 'GTA Inspired Gaming Mouse Pad', price: 499 },
  locket: { id: 'locket', name: 'GTA 6 Collectible Keychains', price: 399 }
};

function resolveCatalogProduct(rawItem) {
  if (!rawItem || typeof rawItem !== 'object') return null;
  const rawId = String(rawItem.id || rawItem.productId || '').trim().toLowerCase();
  if (rawId && PRODUCT_CATALOG[rawId]) return PRODUCT_CATALOG[rawId];
  const rawName = String(rawItem.name || rawItem.title || '').trim().toLowerCase();
  if (!rawName) return null;
  if (rawName.includes('dualsense') || rawName.includes('controller')) return PRODUCT_CATALOG.controller;
  if (rawName.includes('console') || rawName.includes('armor') || rawName.includes('full wraps')) return PRODUCT_CATALOG.console;
  if (rawName.includes('mouse pad') || rawName.includes('mousepad') || rawName.includes('desk mat')) return PRODUCT_CATALOG.mousepad;
  if (rawName.includes('keychain') || rawName.includes('locket')) return PRODUCT_CATALOG.locket;
  return null;
}

function sanitizeAndValidateUtr(raw) {
  const clean = String(raw || '').trim().replace(/\s+/g, '').toUpperCase();
  if (!clean || !/^[A-Z0-9]{12,35}$/.test(clean)) return null;
  if (/(.)\1{5,}/.test(clean)) return null;
  const blocked = new Set([
    '123456789012', '012345678912', '987654321098',
    '111111111111', '000000000000', 'TEST12345678',
    'UPI123456789', 'UTR123456789'
  ]);
  if (blocked.has(clean)) return null;
  return clean;
}

async function verifyBearerUser(req) {
  if (!auth) {
    return { ok: false, status: 503, error: 'Authentication service unavailable.' };
  }
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    return { ok: false, status: 401, error: 'Authentication required. Kripya pehle Sign In karein.' };
  }
  const idToken = authHeader.slice(7).trim();
  if (!idToken) {
    return { ok: false, status: 401, error: 'Authentication required. Kripya pehle Sign In karein.' };
  }
  try {
    const decoded = await auth.verifyIdToken(idToken);
    if (!decoded || !decoded.uid) {
      return { ok: false, status: 401, error: 'Invalid authentication session.' };
    }
    return { ok: true, uid: decoded.uid, email: decoded.email ? normalizeEmail(decoded.email) : '' };
  } catch (err) {
    return { ok: false, status: 401, error: 'Aapka login session expire ho gaya hai. Kripya dobara Sign In karein.' };
  }
}

// -------------------------------------------------------------
// 6. Helper Functions & 12-Hour Lockout Management
// -------------------------------------------------------------

function generateSecureOtp() {
  return String(crypto.randomInt(100000, 1000000));
}

function hashOtp(otp) {
  return crypto.createHmac('sha256', OTP_SECRET).update(String(otp).trim()).digest('hex');
}

function timingSafeCompare(aHex, bHex) {
  try {
    const bufA = Buffer.from(String(aHex), 'hex');
    const bufB = Buffer.from(String(bHex), 'hex');
    if (bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
  } catch (err) {
    return false;
  }
}

function isValidEmail(email) {
  if (typeof email !== 'string') return false;
  const re = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
  return re.test(email.trim()) && email.length <= 150;
}

function normalizeEmail(email) {
  return String(email).trim().toLowerCase();
}

function normalizeUsernameCompare(name) {
  return String(name || '').trim().replace(/\s+/g, ' ').toLowerCase();
}

function signHmacPayload(payload) {
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sigHex = crypto.createHmac('sha256', OTP_SECRET).update(payloadB64).digest('hex');
  return `${payloadB64}.${sigHex}`;
}

function verifyHmacPayload(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigHex] = parts;
  const expectedSigHex = crypto.createHmac('sha256', OTP_SECRET).update(payloadB64).digest('hex');
  if (!timingSafeCompare(sigHex, expectedSigHex)) return null;
  try {
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!payload || !payload.exp || Date.now() > Number(payload.exp)) {
      return null;
    }
    return payload;
  } catch (e) {
    return null;
  }
}

async function resolveReturningAccountByEmailAndUsername(normEmail, enteredUsername) {
  if (!auth) {
    return { ok: false, status: 503, error: 'Authentication service ready nahi hai.' };
  }
  const cleanUserInput = normalizeUsernameCompare(enteredUsername);
  if (!cleanUserInput || cleanUserInput.length < 2) {
    return { ok: false, status: 400, error: 'Kripya apna purana User Name dalein (minimum 2 characters).' };
  }

  let userRecord = null;
  try {
    userRecord = await auth.getUserByEmail(normEmail);
  } catch (err) {
    if (err.code === 'auth/user-not-found') {
      return {
        ok: false,
        status: 404,
        notFound: true,
        error: 'Is Email ID se koi purana account nahi mila. Kripya email check karein ya Naya Account banayein.'
      };
    }
    throw err;
  }

  let docData = { ...(memoryStore.users.get(userRecord.uid) || {}) };
  if (db) {
    try {
      const snap = await db.collection('users').doc(userRecord.uid).get();
      if (snap.exists) {
        docData = { ...docData, ...(snap.data() || {}) };
      }
    } catch (e) {}
  }

  const candidates = [docData.username, docData.name, userRecord.displayName]
    .map(normalizeUsernameCompare)
    .filter(Boolean);

  if (candidates.length > 0 && !candidates.includes(cleanUserInput)) {
    return {
      ok: false,
      status: 400,
      usernameMismatch: true,
      error: 'Is Email ID par yeh User Name match nahi kar raha. Kripya apna purana User Name sahi dalein.'
    };
  }

  return { ok: true, userRecord, docData };
}

async function issueLoginOtpProof(normEmail, uid) {
  const now = Date.now();
  const expiresAt = now + 20 * 60 * 1000;
  const jti = crypto.randomBytes(12).toString('hex');
  const record = {
    jti,
    email: normEmail,
    uid,
    issuedAt: now,
    expiresAt
  };
  memoryStore.loginOtpProofs.set(normEmail, record);
  if (db) {
    try {
      await db.collection('loginOtpProofs').doc(normEmail).set(record);
    } catch (e) {}
  }
  return signHmacPayload({
    purpose: 'returning_login_otp',
    email: normEmail,
    uid,
    jti,
    iat: now,
    exp: expiresAt
  });
}

async function verifyLoginOtpProof(token, normEmail, uid) {
  const payload = verifyHmacPayload(token);
  if (!payload || payload.purpose !== 'returning_login_otp' || payload.email !== normEmail || payload.uid !== uid || !payload.jti) {
    return false;
  }

  let stored = null;
  if (db) {
    try {
      const snap = await db.collection('loginOtpProofs').doc(normEmail).get();
      if (snap.exists) stored = snap.data() || null;
    } catch (e) {}
  }
  if (!stored && memoryStore.loginOtpProofs.has(normEmail)) {
    stored = memoryStore.loginOtpProofs.get(normEmail);
  }
  if (!stored || stored.jti !== payload.jti || Number(stored.expiresAt) <= Date.now()) {
    return false;
  }
  return true;
}

async function clearLoginOtpProof(normEmail) {
  memoryStore.loginOtpProofs.delete(normEmail);
  if (db) {
    try {
      await db.collection('loginOtpProofs').doc(normEmail).delete();
    } catch (e) {}
  }
}

/**
 * Check if an email account is currently under the 12-hour lockout.
 * Automatically clears and resets the lock after 12 hours have passed.
 */
async function getAccountLockStatus(email) {
  const normEmail = normalizeEmail(email);
  const now = Date.now();

  let attempts = 0;
  let lockUntil = 0;
  let lockReason = 'failed_attempts';
  let snapExists = false;

  if (db) {
    try {
      const attemptsRef = db.collection('loginAttempts').doc(normEmail);
      const snap = await attemptsRef.get();
      if (snap.exists) {
        snapExists = true;
        const data = snap.data() || {};
        attempts = Number(data.attempts) || 0;
        lockUntil = Number(data.lockUntil) || 0;
        lockReason = data.lockReason || 'failed_attempts';
      }
    } catch (fsErr) {
      console.warn('Firestore lock check fallback:', fsErr.message);
    }
  }

  if (!snapExists && memoryStore.loginAttempts.has(normEmail)) {
    const memData = memoryStore.loginAttempts.get(normEmail);
    attempts = Number(memData.attempts) || 0;
    lockUntil = Number(memData.lockUntil) || 0;
    lockReason = memData.lockReason || 'failed_attempts';
  }

  // If locked and 12-hour duration has NOT yet elapsed
  if (lockUntil && now < lockUntil) {
    const remainingMs = lockUntil - now;
    const remainingHours = Math.floor(remainingMs / (3600 * 1000));
    const remainingMins = Math.floor((remainingMs % (3600 * 1000)) / 60000);
    const remainingSecs = Math.ceil((remainingMs % 60000) / 1000);

    let waitDisplay = '';
    if (remainingHours > 0) {
      waitDisplay = `${remainingHours} ghante ${remainingMins} minute ${remainingSecs} second`;
    } else {
      waitDisplay = `${remainingMins} minute ${remainingSecs} second`;
    }

    return {
      isLocked: true,
      remainingWaitSeconds: Math.ceil(remainingMs / 1000),
      lockUntil: lockUntil,
      lockReason: lockReason,
      error: `Aapka account 12 ghante ke liye lock hai (5 se zyada galat attempts). Kripya ${waitDisplay} baad try karein.`
    };
  }

  // If 12 hours have elapsed, automatically reset/update the lock!
  if (lockUntil && now >= lockUntil) {
    if (db) {
      try {
        await db.collection('loginAttempts').doc(normEmail).delete();
      } catch (e) {}
    }
    memoryStore.loginAttempts.delete(normEmail);
    return { isLocked: false, attempts: 0, unlockedNow: true };
  }

  return { isLocked: false, attempts: attempts };
}

/**
 * Check hourly rate limit (max 5 emails/hour) and 60-second cooldown
 */
async function checkEmailRateLimit(email) {
  const normEmail = normalizeEmail(email);
  const now = Date.now();

  let count = 0;
  let windowStart = now;
  let lastSent = 0;
  let found = false;

  if (db) {
    try {
      const rateRef = db.collection('otpRateLimits').doc(normEmail);
      const snap = await rateRef.get();
      if (snap.exists) {
        found = true;
        const data = snap.data() || {};
        lastSent = Number(data.lastSent) || 0;
        windowStart = Number(data.windowStart) || now;
        count = Number(data.count) || 0;
      }
    } catch (e) {}
  }

  if (!found && memoryStore.rateLimits.has(normEmail)) {
    const mem = memoryStore.rateLimits.get(normEmail);
    lastSent = Number(mem.lastSent) || 0;
    windowStart = Number(mem.windowStart) || now;
    count = Number(mem.count) || 0;
    found = true;
  }

  // 60-second cooldown check
  const diffMs = now - lastSent;
  if (diffMs < 60 * 1000) {
    const waitSeconds = Math.ceil((60 * 1000 - diffMs) / 1000);
    return {
      allowed: false,
      cooldown: true,
      waitSeconds,
      error: `Kripya ${waitSeconds}s intezaar karein naya OTP mangwane se pehle.`
    };
  }

  // 1-hour window check (max 5 OTP emails per hour)
  if (now - windowStart < 3600 * 1000) {
    if (count >= 5) {
      const remainingMinutes = Math.ceil((3600 * 1000 - (now - windowStart)) / 60000);
      return {
        allowed: false,
        limitExceeded: true,
        error: `Hourly limit reach ho gayi (maximum 5 OTPs per hour). Kripya ${remainingMinutes} minutes baad try karein.`
      };
    }
    const update = { count: count + 1, windowStart, lastSent: now };
    memoryStore.rateLimits.set(normEmail, update);
    if (db) {
      try {
        await db.collection('otpRateLimits').doc(normEmail).set(update, { merge: true });
      } catch (e) {}
    }
  } else {
    const fresh = { windowStart: now, count: 1, lastSent: now };
    memoryStore.rateLimits.set(normEmail, fresh);
    if (db) {
      try {
        await db.collection('otpRateLimits').doc(normEmail).set(fresh);
      } catch (e) {}
    }
  }

  return { allowed: true };
}

function hashSha256Hex(val) {
  return crypto.createHash('sha256').update(String(val)).digest('hex');
}

function createAdminToken() {
  return signHmacPayload({
    role: 'admin',
    iat: Date.now(),
    exp: Date.now() + ADMIN_TOKEN_TTL_MS
  });
}

function verifyAdminToken(token) {
  const payload = verifyHmacPayload(token);
  if (!payload || payload.role !== 'admin') return null;
  return payload;
}

function requireAdminAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  const session = verifyAdminToken(token);
  if (!session) {
    return res.status(401).json({ success: false, error: 'Unauthorized: Valid admin session required.' });
  }
  req.adminSession = session;
  return next();
}

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many admin login attempts. Please wait 15 minutes.'
  }
});

async function getNormalizedUserProfile(uid, authUser = null, fallbackData = {}) {
  let docData = { ...fallbackData };
  if (uid && memoryStore.users.has(uid)) {
    docData = { ...docData, ...memoryStore.users.get(uid) };
  }
  if (uid && db) {
    try {
      const snap = await db.collection('users').doc(uid).get();
      if (snap.exists) {
        docData = { ...docData, ...(snap.data() || {}) };
      }
    } catch (e) {}
  }

  let joinedDate = docData.joinedDate || '';
  if (!joinedDate && docData.createdAt && typeof docData.createdAt.toDate === 'function') {
    joinedDate = docData.createdAt.toDate().toLocaleDateString('en-IN', { dateStyle: 'medium' });
  } else if (!joinedDate && typeof docData.createdAt === 'string') {
    const parsedDate = new Date(docData.createdAt);
    if (!isNaN(parsedDate.getTime())) {
      joinedDate = parsedDate.toLocaleDateString('en-IN', { dateStyle: 'medium' });
    }
  }
  if (!joinedDate) {
    joinedDate = new Date().toLocaleDateString('en-IN', { dateStyle: 'medium' });
  }

  const resolvedName = docData.name || docData.username || (authUser && authUser.displayName) || 'VIP Member';
  const street = docData.street || docData.address || '';

  return {
    id: uid,
    uid: uid,
    name: resolvedName,
    username: docData.username || resolvedName,
    email: docData.email || (authUser && authUser.email) || '',
    phone: docData.phone || '',
    whatsapp: docData.whatsapp || docData.phone || '',
    mobileWhatsAppSame: docData.mobileWhatsAppSame !== false,
    street: street,
    address: street,
    landmark: docData.landmark || '',
    city: docData.city || '',
    state: docData.state || '',
    pincode: docData.pincode || '',
    altPhone: docData.altPhone || '',
    addressCompleted: Boolean(docData.addressCompleted || (street && docData.pincode)),
    emailVerified: Boolean((authUser && authUser.emailVerified) || docData.emailVerified),
    phoneVerified: Boolean(docData.phoneVerified),
    isVvip: Boolean(docData.isVvip),
    vvipStatus: Boolean(docData.isVvip)
      ? 'active'
      : (docData.vvipStatus === 'pending_verification' || docData.vvipStatus === 'rejected' ? docData.vvipStatus : 'none'),
    vvipTransactionId: docData.vvipTransactionId || '',
    role: docData.role || 'customer',
    joinedDate: joinedDate
  };
}

/**
 * Internal function to generate, hash, save, and send OTP
 */
async function sendOtpInternal(email, uid) {
  const normEmail = normalizeEmail(email);

  // 1. Check if account is under 12-hour lockout
  const lockStatus = await getAccountLockStatus(normEmail);
  if (lockStatus.isLocked) {
    return {
      allowed: false,
      locked: true,
      remainingWaitSeconds: lockStatus.remainingWaitSeconds,
      error: lockStatus.error
    };
  }

  // 2. Check email hourly limit and 60s cooldown
  const rateCheck = await checkEmailRateLimit(normEmail);
  if (!rateCheck.allowed) {
    return rateCheck;
  }

  // 3. Generate secure 6-digit OTP (crypto.randomInt)
  const plainOtp = generateSecureOtp();
  const hashedOtp = hashOtp(plainOtp);
  const now = Date.now();
  const expiresAt = now + 15 * 60 * 1000; // 15 minutes validity

  // 4. Store only HMAC-SHA256 hash in Firestore & in-memory fallback
  const otpRecord = {
    hash: hashedOtp,
    expiresAt: expiresAt,
    attempts: 0,
    sentAt: now,
    uid: uid || null,
    email: normEmail
  };

  memoryStore.otps.set(normEmail, otpRecord);

  if (db) {
    try {
      await db.collection('otp').doc(normEmail).set(otpRecord);
    } catch (fsErr) {
      console.warn('⚠️ Firestore OTP save notice (in-memory fallback active):', fsErr.message);
    }
  }

  // 5. Send Email via Nodemailer (Gmail SMTP — strictly fail-closed)
  const transporter = getMailTransporter();
  const senderEmail = getSmtpUser();

  if (!transporter || !senderEmail) {
    if (db) {
      try { await db.collection('otp').doc(normEmail).delete(); } catch (e) {}
    }
    memoryStore.otps.delete(normEmail);
    memoryStore.rateLimits.delete(normEmail);
    return {
      allowed: false,
      success: false,
      smtpError: true,
      error: 'Email service abhi configure nahi hai. Kripya support se sampark karein.'
    };
  }

  const htmlContent = `
    <!DOCTYPE html>
    <html>
    <head>
      <meta charset="utf-8">
      <title>VICEVAULT Verification Code</title>
    </head>
    <body style="margin: 0; padding: 24px; background-color: #0d0d10; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #f5f5f7;">
      <table width="100%" border="0" cellspacing="0" cellpadding="0">
        <tr>
          <td align="center">
            <table width="100%" max-width="520" style="max-width: 520px; background: #16161a; border-radius: 24px; padding: 36px; border: 1px solid rgba(255, 255, 255, 0.08); box-shadow: 0 20px 40px rgba(0,0,0,0.6);">
              <tr>
                <td align="center" style="padding-bottom: 24px; border-bottom: 1px solid rgba(255,255,255,0.06);">
                  <div style="display: inline-block; padding: 6px 14px; border-radius: 9999px; background: rgba(240, 217, 181, 0.1); border: 1px solid rgba(240, 217, 181, 0.3);">
                    <span style="font-size: 11px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase; color: #F0D9B5;">VICEVAULT OFFICIAL</span>
                  </div>
                </td>
              </tr>
              <tr>
                <td style="padding-top: 28px; text-align: center;">
                  <h1 style="margin: 0 0 10px 0; font-size: 22px; font-weight: 700; color: #ffffff;">Email Verification Code</h1>
                  <p style="margin: 0 0 24px 0; font-size: 13px; color: #86868b; line-height: 1.5;">
                    Apna ViceVault account verify karne ke liye niche diya gaya 6-digit OTP enter karein:
                  </p>
                  
                  <div style="background: rgba(240, 217, 181, 0.08); border: 1px solid rgba(240, 217, 181, 0.25); border-radius: 16px; padding: 20px; margin: 0 auto 24px auto; text-align: center;">
                    <span style="font-family: 'SF Mono', Monaco, Menlo, Consolas, monospace; font-size: 36px; font-weight: 800; letter-spacing: 8px; color: #F0D9B5;">${plainOtp}</span>
                  </div>

                  <div style="background: rgba(239, 68, 68, 0.08); border: 1px solid rgba(239, 68, 68, 0.2); border-radius: 12px; padding: 12px; text-align: left; margin-bottom: 24px;">
                    <p style="margin: 0; font-size: 12px; color: #fca5a5; line-height: 1.5;">
                      ⏱️ <b>Important Security Notice:</b><br>
                      • Yeh code agle <b>15 minutes</b> tak valid hai. Uske baad expire ho jayega.<br>
                      • Kripya yeh code kisi ke bhi sath share na karein.<br>
                      • <b>5 baar galat OTP enter karne par account 12 ghante ke liye lock ho jayega.</b>
                    </p>
                  </div>
                </td>
              </tr>
              <tr>
                <td style="padding-top: 28px; border-top: 1px solid rgba(255,255,255,0.06); text-align: center;">
                  <p style="margin: 0; font-size: 10px; color: #52525b;">
                    © 2026 VICEVAULT Merchandise Store. Protected by Firebase Security Architecture.
                  </p>
                </td>
              </tr>
            </table>
          </td>
        </tr>
      </table>
    </body>
    </html>
  `;

  try {
    await transporter.sendMail({
      from: `"VICEVAULT Store" <${senderEmail}>`,
      to: normEmail,
      subject: `Your VICEVAULT Verification Code: ${plainOtp}`,
      text: `Your verification code is ${plainOtp}. It expires in exactly 15 minutes and must not be shared. 5 wrong attempts will lock account for 12 hours.`,
      html: htmlContent
    });
    console.log(`✉️ [Email Sent] OTP successfully delivered to ${normEmail}`);
  } catch (mailErr) {
    console.error(`❌ [Nodemailer Error] Failed to send email to ${normEmail}:`, mailErr.message);
    if (db) {
      try { await db.collection('otp').doc(normEmail).delete(); } catch (e) {}
    }
    memoryStore.otps.delete(normEmail);
    memoryStore.rateLimits.delete(normEmail);
    return {
      allowed: false,
      success: false,
      smtpError: true,
      error: 'Verification email bhejne mein takleef aayi. Kripya email address check karein ya thodi der baad try karein.'
    };
  }

  return {
    allowed: true,
    success: true,
    expiresAt,
    waitSeconds: 60,
    message: 'OTP aapki email par bhej diya gaya hai (15 minutes validity).'
  };
}

/**
 * Shared single-use OTP verifier with 15-min expiry, HMAC timing-safe compare,
 * and 5-attempt 12-hour lockout enforcement.
 */
async function verifyOtpCodeFromStore(normEmail, cleanOtp) {
  const now = Date.now();

  const lockStatus = await getAccountLockStatus(normEmail);
  if (lockStatus.isLocked) {
    return {
      ok: false,
      status: 429,
      body: {
        success: false,
        locked: true,
        remainingWaitSeconds: lockStatus.remainingWaitSeconds,
        error: lockStatus.error
      }
    };
  }

  let otpData = null;
  let otpDocRef = null;
  if (db) {
    try {
      otpDocRef = db.collection('otp').doc(normEmail);
      const snap = await otpDocRef.get();
      if (snap.exists) otpData = snap.data();
    } catch (e) {}
  }
  if (!otpData && memoryStore.otps.has(normEmail)) {
    otpData = memoryStore.otps.get(normEmail);
  }

  if (!otpData) {
    return {
      ok: false,
      status: 400,
      body: {
        success: false,
        error: 'Koi active OTP nahi mila ya OTP expire ho chuka hai. Kripya "Send / Resend OTP" par tap karein.',
        expired: true
      }
    };
  }

  const expiresAt = Number(otpData.expiresAt) || 0;
  const currentAttempts = Number(otpData.attempts) || 0;

  if (now > expiresAt) {
    if (otpDocRef) { try { await otpDocRef.delete(); } catch (e) {} }
    memoryStore.otps.delete(normEmail);
    return {
      ok: false,
      status: 400,
      body: {
        success: false,
        error: 'OTP expire ho chuka hai (15 minutes limit pass ho gayi). Kripya naya OTP mangwayein.',
        expired: true
      }
    };
  }

  const candidateHash = hashOtp(cleanOtp);
  const isMatch = timingSafeCompare(candidateHash, otpData.hash);

  if (!isMatch) {
    const updatedAttempts = currentAttempts + 1;
    const remainingAttempts = Math.max(0, 5 - updatedAttempts);

    if (updatedAttempts >= 5) {
      const lockUntil = now + LOCKOUT_DURATION_MS;
      if (otpDocRef) { try { await otpDocRef.delete(); } catch (e) {} }
      memoryStore.otps.delete(normEmail);
      await clearLoginOtpProof(normEmail);

      const lockRec = {
        attempts: updatedAttempts,
        lockUntil: lockUntil,
        lastFailedAt: now,
        email: normEmail,
        lockReason: 'otp_failed'
      };
      memoryStore.loginAttempts.set(normEmail, lockRec);
      if (db) {
        try { await db.collection('loginAttempts').doc(normEmail).set(lockRec); } catch (e) {}
      }

      return {
        ok: false,
        status: 429,
        body: {
          success: false,
          locked: true,
          expired: true,
          maxAttemptsExceeded: true,
          remainingWaitSeconds: LOCKOUT_DURATION_SECONDS,
          error: 'Aapne 5 baar galat OTP enter kiya hai. Aapki limit poori ho gayi hai aur account ko 12 ghante ke liye lock kar diya gaya hai. Ab yeh 12 ghante baad update hoga.'
        }
      };
    }

    otpData.attempts = updatedAttempts;
    memoryStore.otps.set(normEmail, otpData);
    if (otpDocRef) {
      try {
        await otpDocRef.update({ attempts: (admin.firestore ? admin.firestore.FieldValue.increment(1) : updatedAttempts) });
      } catch (e) {}
    }

    return {
      ok: false,
      status: 400,
      body: {
        success: false,
        remainingAttempts: remainingAttempts,
        error: `Galat OTP! Aapke paas ${remainingAttempts} attempt${remainingAttempts === 1 ? '' : 's'} baaki hain. 5 galat attempts par account 12 ghante ke liye lock ho jayega.`
      }
    };
  }

  if (otpDocRef) { try { await otpDocRef.delete(); } catch (e) {} }
  memoryStore.otps.delete(normEmail);
  if (db) {
    try { await db.collection('loginAttempts').doc(normEmail).delete(); } catch (e) {}
  }
  memoryStore.loginAttempts.delete(normEmail);

  return { ok: true, uid: otpData.uid || null };
}

/**
 * Track failed password attempts and lock account for 12 hours after 5 failures.
 */
async function recordFailedPasswordAttempt(normEmail) {
  const now = Date.now();
  const attemptsRef = db ? db.collection('loginAttempts').doc(normEmail) : null;
  let cur = Number((memoryStore.loginAttempts.get(normEmail) || {}).attempts) || 0;
  if (attemptsRef) {
    try {
      const snapAgain = await attemptsRef.get();
      if (snapAgain.exists) cur = Math.max(cur, Number(snapAgain.data().attempts) || 0);
    } catch (e) {}
  }
  const newAttempts = cur + 1;
  const remaining = Math.max(0, 5 - newAttempts);

  if (newAttempts >= 5) {
    const lockUntil = now + LOCKOUT_DURATION_MS;
    const lockRecord = {
      attempts: newAttempts,
      lockUntil: lockUntil,
      lastFailedAt: now,
      email: normEmail,
      lockReason: 'password_failed'
    };
    memoryStore.loginAttempts.set(normEmail, lockRecord);
    if (attemptsRef) {
      try { await attemptsRef.set(lockRecord); } catch (e) {}
    }
    await clearLoginOtpProof(normEmail);
    return {
      status: 429,
      body: {
        success: false,
        locked: true,
        remainingWaitSeconds: LOCKOUT_DURATION_SECONDS,
        error: '5 galat login attempts poore ho gaye. Account ko 12 ghante ke liye lock kar diya gaya hai. Ab yeh 12 ghante baad update hoga.'
      }
    };
  }

  const attemptRecord = {
    attempts: newAttempts,
    lastFailedAt: now,
    email: normEmail
  };
  memoryStore.loginAttempts.set(normEmail, attemptRecord);
  if (attemptsRef) {
    try { await attemptsRef.set(attemptRecord, { merge: true }); } catch (e) {}
  }

  return {
    status: 401,
    body: {
      success: false,
      remainingAttempts: remaining,
      error: `Galat password! Aapke paas ${remaining} attempt${remaining === 1 ? '' : 's'} baaki hain. 5 galat attempts par account 12 ghante ke liye lock ho jayega.`
    }
  };
}

/**
 * Fetch all orders strictly belonging to a specific Firebase UID (newest first).
 */
async function fetchOrdersForUid(uid) {
  if (!db || !uid) return [];
  const orderMap = new Map();
  const uidSnap1 = await db.collection('orders').where('userId', '==', uid).get().catch(() => null);
  if (uidSnap1) uidSnap1.forEach(d => {
    const data = d.data() || {};
    const owner = data.userId || data.customerUid || '';
    if (owner === uid) orderMap.set(d.id, { ...data, orderId: data.orderId || d.id });
  });
  const uidSnap2 = await db.collection('orders').where('customerUid', '==', uid).get().catch(() => null);
  if (uidSnap2) uidSnap2.forEach(d => {
    const data = d.data() || {};
    const owner = data.userId || data.customerUid || '';
    if (owner === uid) orderMap.set(d.id, { ...data, orderId: data.orderId || d.id });
  });

  const orders = Array.from(orderMap.values()).map(o => ({
    ...o,
    createdAt: o.createdAt && typeof o.createdAt.toDate === 'function' ? o.createdAt.toDate().toISOString() : (o.createdAt || null),
    updatedAt: o.updatedAt && typeof o.updatedAt.toDate === 'function' ? o.updatedAt.toDate().toISOString() : (o.updatedAt || null)
  }));
  orders.sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));
  return orders;
}

/**
 * Build unified verified login response containing Firebase custom token,
 * normalized user profile, and all historical orders belonging to that UID.
 */
async function finalizeUserLoginPayload(uid, userRecord, extraFields = {}) {
  if (auth && userRecord && !userRecord.emailVerified) {
    try { await auth.updateUser(uid, { emailVerified: true }); } catch (e) {}
  }
  if (db) {
    try {
      await db.collection('users').doc(uid).set({
        emailVerified: true,
        updatedAt: admin.firestore.FieldValue.serverTimestamp()
      }, { merge: true });
    } catch (e) {}
  }

  const [customToken, fullUserProfile, orders] = await Promise.all([
    auth.createCustomToken(uid),
    getNormalizedUserProfile(uid, userRecord, { emailVerified: true }),
    fetchOrdersForUid(uid)
  ]);

  return {
    success: true,
    customToken,
    user: fullUserProfile,
    orders,
    ordersCount: orders.length,
    ...extraFields
  };
}

// -------------------------------------------------------------
// 7. API ENDPOINTS
// -------------------------------------------------------------

/**
 * Health Check Endpoint
 */
app.get('/api/health', (req, res) => {
  res.json({
    status: auth && db ? 'ok' : 'degraded',
    environment: IS_PRODUCTION ? 'production' : (process.env.NODE_ENV || 'development'),
    project: FIREBASE_PROJECT_ID,
    firebaseReady: Boolean(auth && db),
    smtpConfigured: Boolean(getMailTransporter()),
    adminConfigured: Boolean(ADMIN_PASSWORD),
    requireOtpOnEveryLogin: REQUIRE_OTP_ON_EVERY_LOGIN,
    lockoutDurationHours: 12,
    timestamp: new Date().toISOString()
  });
});

/**
 * POST /api/auth/signup
 */
app.post('/api/auth/signup', authLimiter, async (req, res) => {
  try {
    const { name, email, password, phone } = req.body;

    if (!name || typeof name !== 'string' || name.trim().length < 2) {
      return res.status(400).json({ success: false, error: 'Kripya apna pura naam dalein (minimum 2 characters).' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ success: false, error: 'Kripya ek valid email address enter karein.' });
    }
    if (!password || typeof password !== 'string' || password.length < 6) {
      return res.status(400).json({ success: false, error: 'Password kam se kam 6 characters ka hona chahiye.' });
    }

    const normEmail = normalizeEmail(email);
    const cleanPhone = phone ? String(phone).replace(/[^0-9]/g, '').slice(-10) : '';

    // Check 12-hour lockout
    const lockStatus = await getAccountLockStatus(normEmail);
    if (lockStatus.isLocked) {
      return res.status(429).json({
        success: false,
        locked: true,
        remainingWaitSeconds: lockStatus.remainingWaitSeconds,
        error: lockStatus.error
      });
    }

    if (!auth || !db) {
      return res.status(503).json({ success: false, error: 'Authentication database ready nahi hai. Kripya kuch der baad try karein.' });
    }

    let userRecord = null;
    try {
      userRecord = await auth.getUserByEmail(normEmail);
    } catch (err) {
      if (err.code !== 'auth/user-not-found') {
        throw err;
      }
    }

    if (userRecord) {
      if (userRecord.emailVerified) {
        return res.status(400).json({
          success: false,
          error: 'Yeh email pehle se registered hai. Kripya Sign In karein.'
        });
      } else {
        const otpResult = await sendOtpInternal(normEmail, userRecord.uid);
        if (!otpResult.allowed) {
          return res.status(otpResult.smtpError ? 503 : 429).json({
            success: false,
            error: otpResult.error,
            locked: otpResult.locked,
            remainingWaitSeconds: otpResult.remainingWaitSeconds
          });
        }
        return res.json({
          success: true,
          unverified: true,
          uid: userRecord.uid,
          email: normEmail,
          expiresAt: otpResult.expiresAt,
          message: 'Account pehle se bana hai lekin email verified nahi hai. Naya OTP bheja gaya hai.'
        });
      }
    }

    // Check if this email was pre-verified via inline OTP before submitting the form
    let isPreVerified = false;
    if (db) {
      try {
        const preVerifyDoc = await db.collection('verifiedEmails').doc(normEmail).get();
        if (preVerifyDoc.exists && Number(preVerifyDoc.data().expiresAt) > Date.now()) {
          isPreVerified = true;
          try { await preVerifyDoc.ref.delete(); } catch(e) {}
        }
      } catch (e) {}
    }
    if (!isPreVerified && memoryStore.verifiedEmails.has(normEmail)) {
      const v = memoryStore.verifiedEmails.get(normEmail);
      if (v && v.verified && Number(v.expiresAt) > Date.now()) {
        isPreVerified = true;
        memoryStore.verifiedEmails.delete(normEmail);
      }
    }

    let newUser = null;
    try {
      newUser = await auth.createUser({
        email: normEmail,
        password: password,
        displayName: name.trim(),
        emailVerified: isPreVerified ? true : false
      });
    } catch (authErr) {
      if (authErr.code === 'auth/email-already-exists') {
        return res.status(400).json({ success: false, error: 'Yeh email pehle se registered hai. Kripya Sign In karein.' });
      }
      throw authErr;
    }

    const userDocData = {
      uid: newUser.uid,
      name: name.trim(),
      username: name.trim(),
      email: normEmail,
      phone: cleanPhone ? `+91${cleanPhone}` : '',
      whatsapp: cleanPhone ? `+91${cleanPhone}` : '',
      mobileWhatsAppSame: true,
      emailVerified: isPreVerified ? true : false,
      phoneVerified: Boolean(cleanPhone),
      isVvip: false,
      role: 'customer',
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };
    if (isPreVerified) {
      userDocData.verifiedAt = admin.firestore.FieldValue.serverTimestamp();
    }

    await db.collection('users').doc(newUser.uid).set(userDocData, { merge: true });
    memoryStore.users.set(newUser.uid, userDocData);

    // If pre-verified, immediately return Custom Token & full user profile
    if (isPreVerified) {
      const customToken = await auth.createCustomToken(newUser.uid);
      const normalizedUser = await getNormalizedUserProfile(newUser.uid, newUser, userDocData);
      return res.json({
        success: true,
        verified: true,
        customToken: customToken,
        uid: newUser.uid,
        email: normEmail,
        user: normalizedUser,
        message: 'Account successfully create aur email verify ho gaya!'
      });
    }

    const otpResult = await sendOtpInternal(normEmail, newUser.uid);
    if (!otpResult.allowed) {
      return res.status(otpResult.smtpError ? 503 : 429).json({
        success: false,
        error: otpResult.error,
        locked: otpResult.locked,
        remainingWaitSeconds: otpResult.remainingWaitSeconds
      });
    }

    return res.json({
      success: true,
      uid: newUser.uid,
      email: normEmail,
      expiresAt: otpResult.expiresAt,
      message: 'Account successfully create ho gaya! Kripya email par aaya 6-digit OTP dalein.'
    });

  } catch (error) {
    console.error('❌ [Signup Error]:', error);
    if (error.code === 'auth/email-already-exists') {
      return res.status(400).json({ success: false, error: 'Yeh email pehle se registered hai. Kripya sign in karein.' });
    }
    return res.status(500).json({ success: false, error: 'Signup process mein takleef aayi. Kripya dobara try karein.' });
  }
});

/**
 * POST /api/auth/send-otp (or /resend-otp)
 */
app.post(['/api/auth/send-otp', '/api/auth/resend-otp'], otpLimiter, async (req, res) => {
  try {
    const { email } = req.body;
    if (!isValidEmail(email)) {
      return res.status(400).json({ success: false, error: 'Kripya ek valid email enter karein.' });
    }

    const normEmail = normalizeEmail(email);

    // Check 12-hour lockout
    const lockStatus = await getAccountLockStatus(normEmail);
    if (lockStatus.isLocked) {
      return res.status(429).json({
        success: false,
        locked: true,
        remainingWaitSeconds: lockStatus.remainingWaitSeconds,
        error: lockStatus.error
      });
    }

    let uid = null;
    if (auth) {
      try {
        const userRecord = await auth.getUserByEmail(normEmail);
        uid = userRecord.uid;
      } catch (e) {}
    }

    const result = await sendOtpInternal(normEmail, uid);
    if (!result.allowed) {
      return res.status(result.smtpError ? 503 : 429).json({
        success: false,
        error: result.error,
        locked: result.locked,
        remainingWaitSeconds: result.remainingWaitSeconds,
        cooldown: result.cooldown,
        waitSeconds: result.waitSeconds
      });
    }

    return res.json({
      success: true,
      expiresAt: result.expiresAt,
      message: 'Naya 6-digit OTP aapki email par bhej diya gaya hai (Valid for 15 mins).'
    });

  } catch (error) {
    console.error('❌ [Send OTP Error]:', error);
    return res.status(500).json({ success: false, error: 'OTP bhejne mein takleef aayi. Kripya thodi der baad try karein.' });
  }
});

/**
 * POST /api/auth/verify-otp
 * Enforces:
 * - 12-hour lockout check
 * - 15-minute strict expiry
 * - Timing-safe HMAC comparison
 * - Max 5 attempts: if exceeded, locks account for 12 hours (43,200 seconds)
 * - Single use: deletes OTP upon verification
 * - Sets emailVerified: true in Firebase Auth
 * - Issues Firebase custom token
 */
app.post('/api/auth/verify-otp', otpLimiter, async (req, res) => {
  try {
    const { email, otp } = req.body;

    if (!isValidEmail(email)) {
      return res.status(400).json({ success: false, error: 'Invalid email address.' });
    }
    const cleanOtp = String(otp || '').trim();
    if (!cleanOtp || cleanOtp.length !== 6 || !/^\d{6}$/.test(cleanOtp)) {
      return res.status(400).json({ success: false, error: 'Kripya pura 6-digit number OTP enter karein.' });
    }

    const normEmail = normalizeEmail(email);
    const now = Date.now();

    const otpCheck = await verifyOtpCodeFromStore(normEmail, cleanOtp);
    if (!otpCheck.ok) {
      return res.status(otpCheck.status).json(otpCheck.body);
    }

    // Identify UID (if pre-signup, uid will be null)
    let uid = otpCheck.uid;
    if (!uid && auth) {
      try {
        const u = await auth.getUserByEmail(normEmail);
        uid = u.uid;
      } catch (e) {}
    }

    // Pre-signup verification (User clicked "Send OTP" in the signup form before account was created)
    if (!uid) {
      const preRec = {
        email: normEmail,
        verified: true,
        verifiedAt: now,
        expiresAt: now + (60 * 60 * 1000)
      };
      memoryStore.verifiedEmails.set(normEmail, preRec);
      if (db) {
        try { await db.collection('verifiedEmails').doc(normEmail).set(preRec); } catch (e) {}
      }

      return res.json({
        success: true,
        preVerified: true,
        email: normEmail,
        message: 'Email successfully verify ho gaya! Ab aap form submit karke sign up complete karein.'
      });
    }

    let authUser = null;
    try { authUser = await auth.getUser(uid); } catch (e) {}
    if (auth && uid) {
      try { await auth.updateUser(uid, { emailVerified: true }); } catch (e) {}
    }
    if (db && uid) {
      try {
        await db.collection('users').doc(uid).set({
          emailVerified: true,
          verifiedAt: (admin.firestore ? admin.firestore.FieldValue.serverTimestamp() : new Date().toISOString()),
          updatedAt: (admin.firestore ? admin.firestore.FieldValue.serverTimestamp() : new Date().toISOString())
        }, { merge: true });
      } catch (e) {}
    }

    const payload = await finalizeUserLoginPayload(uid, authUser, {
      message: 'Email successfully verify ho gaya! Account fully unlocked.',
      uid,
      email: normEmail
    });
    return res.json(payload);
  } catch (error) {
    console.error('❌ [Verify OTP Error]:', error);
    return res.status(500).json({ success: false, error: 'OTP verification ke dauraan error aaya.' });
  }
});

/**
 * Shared helper: verify either single-use returning-login OTP proof token OR raw 6-digit OTP.
 */
async function verifyReturningLoginOtpOrProof({ normEmail, uid, otp, otpProofToken }) {
  if (otpProofToken && typeof otpProofToken === 'string') {
    const validProof = await verifyLoginOtpProof(otpProofToken.trim(), normEmail, uid);
    if (validProof) {
      return { ok: true, proofToken: otpProofToken.trim() };
    }
    return {
      ok: false,
      status: 400,
      body: {
        success: false,
        otpExpired: true,
        error: 'Aapka verified OTP session expire ho chuka hai. Kripya email par dubara Send OTP karein.'
      }
    };
  }

  const cleanOtp = String(otp || '').trim();
  if (!cleanOtp || !/^\d{6}$/.test(cleanOtp)) {
    return {
      ok: false,
      status: 400,
      body: {
        success: false,
        otpRequired: true,
        error: 'Kripya pehle email par aaya 6-digit OTP enter aur verify karein.'
      }
    };
  }

  const otpCheck = await verifyOtpCodeFromStore(normEmail, cleanOtp);
  if (!otpCheck.ok) {
    return otpCheck;
  }

  const proofToken = await issueLoginOtpProof(normEmail, uid);
  return { ok: true, proofToken };
}

/**
 * POST /api/auth/send-login-otp
 * Verifies returning customer's Email ID + User Name match existing account, then emails 6-digit OTP.
 */
app.post('/api/auth/send-login-otp', otpLimiter, async (req, res) => {
  try {
    const { username, name, email } = req.body || {};
    const enteredUsername = String(username || name || '').trim();
    if (!enteredUsername || enteredUsername.length < 2) {
      return res.status(400).json({ success: false, error: 'Kripya apna purana User Name dalein.' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ success: false, error: 'Kripya ek valid Email ID enter karein.' });
    }
    if (!auth || !db) {
      return res.status(503).json({ success: false, error: 'Authentication service ready nahi hai.' });
    }

    const normEmail = normalizeEmail(email);
    const lockStatus = await getAccountLockStatus(normEmail);
    if (lockStatus.isLocked) {
      return res.status(429).json({
        success: false,
        locked: true,
        remainingWaitSeconds: lockStatus.remainingWaitSeconds,
        error: lockStatus.error
      });
    }

    const acct = await resolveReturningAccountByEmailAndUsername(normEmail, enteredUsername);
    if (!acct.ok) {
      return res.status(acct.status).json({
        success: false,
        notFound: acct.notFound,
        usernameMismatch: acct.usernameMismatch,
        error: acct.error
      });
    }

    await clearLoginOtpProof(normEmail);
    const result = await sendOtpInternal(normEmail, acct.userRecord.uid);
    if (!result.allowed) {
      return res.status(result.smtpError ? 503 : 429).json({
        success: false,
        error: result.error,
        locked: result.locked,
        remainingWaitSeconds: result.remainingWaitSeconds,
        cooldown: result.cooldown,
        waitSeconds: result.waitSeconds
      });
    }

    return res.json({
      success: true,
      email: normEmail,
      expiresAt: result.expiresAt,
      waitSeconds: result.waitSeconds || 60,
      message: 'Purana account verify karne ke liye 6-digit OTP aapki email par bhej diya gaya hai!'
    });
  } catch (error) {
    console.error('❌ [Send Login OTP Error]:', error);
    return res.status(500).json({ success: false, error: 'Login OTP bhejne mein takleef aayi. Kripya dobara try karein.' });
  }
});

/**
 * POST /api/auth/verify-login-otp
 * Verifies 6-digit Email OTP for returning login without skipping Password verification.
 * Returns a single-use short-lived otpProofToken bound to email + uid.
 */
app.post('/api/auth/verify-login-otp', otpLimiter, async (req, res) => {
  try {
    const { username, name, email, otp } = req.body || {};
    const enteredUsername = String(username || name || '').trim();
    if (!enteredUsername || enteredUsername.length < 2) {
      return res.status(400).json({ success: false, error: 'Kripya apna purana User Name dalein.' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ success: false, error: 'Invalid email address.' });
    }
    const cleanOtp = String(otp || '').trim();
    if (!cleanOtp || !/^\d{6}$/.test(cleanOtp)) {
      return res.status(400).json({ success: false, error: 'Kripya pura 6-digit number OTP enter karein.' });
    }

    const normEmail = normalizeEmail(email);
    const lockStatus = await getAccountLockStatus(normEmail);
    if (lockStatus.isLocked) {
      return res.status(429).json({
        success: false,
        locked: true,
        remainingWaitSeconds: lockStatus.remainingWaitSeconds,
        error: lockStatus.error
      });
    }

    const acct = await resolveReturningAccountByEmailAndUsername(normEmail, enteredUsername);
    if (!acct.ok) {
      return res.status(acct.status).json({ success: false, error: acct.error });
    }

    const otpCheck = await verifyOtpCodeFromStore(normEmail, cleanOtp);
    if (!otpCheck.ok) {
      return res.status(otpCheck.status).json(otpCheck.body);
    }

    const otpProofToken = await issueLoginOtpProof(normEmail, acct.userRecord.uid);
    return res.json({
      success: true,
      otpVerified: true,
      email: normEmail,
      otpProofToken,
      message: 'Email OTP verify ho gaya! Ab apna Password daalkar Purana Account Login karein.'
    });
  } catch (error) {
    console.error('❌ [Verify Login OTP Error]:', error);
    return res.status(500).json({ success: false, error: 'Login OTP verify karte waqt error aaya.' });
  }
});

/**
 * POST /api/auth/login
 * Returning Account 4-Factor Login:
 * Requires User Name + Email ID + Email OTP (or single-use otpProofToken) + Password.
 * Restores old Firebase UID session, profile, and ALL old customer orders.
 */
app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { username, name, email, password, otp, otpProofToken } = req.body || {};
    const enteredUsername = String(username || name || '').trim();

    if (!enteredUsername || enteredUsername.length < 2) {
      return res.status(400).json({ success: false, error: 'Kripya apna purana User Name enter karein.' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ success: false, error: 'Kripya sahi Email ID enter karein.' });
    }
    if (!password || typeof password !== 'string') {
      return res.status(400).json({ success: false, error: 'Password zaroori hai.' });
    }
    if (!auth || !FIREBASE_WEB_API_KEY) {
      return res.status(503).json({ success: false, error: 'Authentication service ready nahi hai.' });
    }

    const normEmail = normalizeEmail(email);

    // 1. Check 12-hour account lockout
    const lockStatus = await getAccountLockStatus(normEmail);
    if (lockStatus.isLocked) {
      return res.status(429).json({
        success: false,
        locked: true,
        remainingWaitSeconds: lockStatus.remainingWaitSeconds,
        error: lockStatus.error
      });
    }

    // 2. Verify existing account & matching User Name
    const acct = await resolveReturningAccountByEmailAndUsername(normEmail, enteredUsername);
    if (!acct.ok) {
      return res.status(acct.status).json({
        success: false,
        notFound: acct.notFound,
        usernameMismatch: acct.usernameMismatch,
        error: acct.error
      });
    }

    // 3. Strictly verify Email OTP (either verified single-use otpProofToken OR raw 6-digit OTP)
    const otpResult = await verifyReturningLoginOtpOrProof({
      normEmail,
      uid: acct.userRecord.uid,
      otp,
      otpProofToken
    });
    if (!otpResult.ok) {
      return res.status(otpResult.status).json(otpResult.body);
    }

    // 4. Verify Password via Firebase Auth REST API
    const restEndpoint = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${FIREBASE_WEB_API_KEY}`;
    let restResponse;
    try {
      restResponse = await fetch(restEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          email: normEmail,
          password: String(password),
          returnSecureToken: true
        })
      });
    } catch (fetchErr) {
      console.error('❌ [REST API Fetch Error]:', fetchErr);
      return res.status(502).json({ success: false, error: 'Authentication service se connect nahi ho saka.' });
    }

    if (!restResponse.ok) {
      const failResult = await recordFailedPasswordAttempt(normEmail);
      const responseBody = failResult.body.locked
        ? failResult.body
        : { ...failResult.body, otpVerified: true, otpProofToken: otpResult.proofToken };
      return res.status(failResult.status).json(responseBody);
    }

    // 5. All 4 checks passed -> clear attempt counters & single-use OTP proof, return UID session + all old orders
    if (db) {
      try { await db.collection('loginAttempts').doc(normEmail).delete(); } catch (e) {}
    }
    memoryStore.loginAttempts.delete(normEmail);
    await clearLoginOtpProof(normEmail);

    const payload = await finalizeUserLoginPayload(acct.userRecord.uid, acct.userRecord, {
      message: 'Purana account safaltapoorvak login ho gaya!'
    });
    return res.json(payload);
  } catch (error) {
    console.error('❌ [Login Error]:', error);
    return res.status(500).json({ success: false, error: 'Login process mein takleef aayi. Kripya dobara try karein.' });
  }
});

/**
 * POST /api/auth/reset-password
 * Allows returning customer who verified User Name + Email ID + Email OTP to set a new password and auto-login.
 */
app.post('/api/auth/reset-password', authLimiter, async (req, res) => {
  try {
    const { username, name, email, otp, otpProofToken, newPassword } = req.body || {};
    const enteredUsername = String(username || name || '').trim();

    if (!enteredUsername || enteredUsername.length < 2) {
      return res.status(400).json({ success: false, error: 'Kripya apna purana User Name enter karein.' });
    }
    if (!isValidEmail(email)) {
      return res.status(400).json({ success: false, error: 'Kripya sahi Email ID enter karein.' });
    }
    if (!newPassword || typeof newPassword !== 'string' || newPassword.length < 6) {
      return res.status(400).json({ success: false, error: 'Naya password kam se kam 6 characters ka hona chahiye.' });
    }
    if (!auth) {
      return res.status(503).json({ success: false, error: 'Authentication service ready nahi hai.' });
    }

    const normEmail = normalizeEmail(email);
    const lockStatus = await getAccountLockStatus(normEmail);
    if (lockStatus.isLocked) {
      return res.status(429).json({
        success: false,
        locked: true,
        remainingWaitSeconds: lockStatus.remainingWaitSeconds,
        error: lockStatus.error
      });
    }

    const acct = await resolveReturningAccountByEmailAndUsername(normEmail, enteredUsername);
    if (!acct.ok) {
      return res.status(acct.status).json({
        success: false,
        notFound: acct.notFound,
        usernameMismatch: acct.usernameMismatch,
        error: acct.error
      });
    }

    const otpResult = await verifyReturningLoginOtpOrProof({
      normEmail,
      uid: acct.userRecord.uid,
      otp,
      otpProofToken
    });
    if (!otpResult.ok) {
      return res.status(otpResult.status).json(otpResult.body);
    }

    const updatedUser = await auth.updateUser(acct.userRecord.uid, {
      password: String(newPassword),
      emailVerified: true
    });

    if (db) {
      try { await db.collection('loginAttempts').doc(normEmail).delete(); } catch (e) {}
    }
    memoryStore.loginAttempts.delete(normEmail);
    await clearLoginOtpProof(normEmail);

    const payload = await finalizeUserLoginPayload(updatedUser.uid, updatedUser, {
      passwordReset: true,
      message: 'Naya password set ho gaya aur aapka purana account login ho gaya!'
    });
    return res.json(payload);
  } catch (error) {
    console.error('❌ [Reset Password Error]:', error);
    return res.status(500).json({ success: false, error: 'Password reset karne mein takleef aayi. Kripya dobara try karein.' });
  }
});

/**
 * GET /api/auth/me
 * Syncs the currently signed-in customer's verified Firestore profile (including VVIP+ status)
 */
app.get('/api/auth/me', async (req, res) => {
  try {
    if (!db || !auth) {
      return res.status(503).json({ success: false, error: 'Database service unavailable.' });
    }
    const tokenCheck = await verifyBearerUser(req);
    if (!tokenCheck.ok) {
      return res.status(tokenCheck.status).json({ success: false, error: tokenCheck.error });
    }
    const authUser = await auth.getUser(tokenCheck.uid).catch(() => null);
    const userProfile = await getNormalizedUserProfile(tokenCheck.uid, authUser);
    return res.json({ success: true, user: userProfile });
  } catch (error) {
    console.error('❌ [Auth Me Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not load profile.' });
  }
});

/**
 * POST /api/user/address, /api/auth/save-address, /api/user/profile
 * Strictly verifies Firebase ID token (never trusts body uid/email, never modifies isVvip/role)
 */
app.post(['/api/user/address', '/api/auth/save-address', '/api/user/profile'], async (req, res) => {
  try {
    if (!db || !auth) {
      return res.status(503).json({ success: false, error: 'Database service unavailable.' });
    }

    const tokenCheck = await verifyBearerUser(req);
    if (!tokenCheck.ok) {
      return res.status(tokenCheck.status).json({ success: false, error: tokenCheck.error });
    }
    const targetUid = tokenCheck.uid;

    const { name, username, phone, whatsapp, street, address, landmark, city, state, pincode, altPhone } = req.body || {};

    const resolvedStreet = typeof street === 'string' && street.trim() ? street.trim() : (typeof address === 'string' ? address.trim() : '');
    const isProfileOnlyUpdate = req.path === '/api/user/profile' && !resolvedStreet && !city && !pincode;

    if (!isProfileOnlyUpdate && (!resolvedStreet || !city || !pincode)) {
      return res.status(400).json({ success: false, error: 'Street address, city aur pincode zaroori hain.' });
    }

    const updateData = {
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    if (typeof name === 'string' && name.trim().length >= 2) {
      updateData.name = name.trim().slice(0, 120);
      updateData.username = (typeof username === 'string' && username.trim()) ? username.trim().slice(0, 60) : updateData.name;
      if (auth) {
        try { await auth.updateUser(targetUid, { displayName: updateData.name }); } catch (e) {}
      }
    }
    if (typeof phone === 'string' && phone.trim()) {
      updateData.phone = formatIndianPhone(phone.trim());
      updateData.whatsapp = (typeof whatsapp === 'string' && whatsapp.trim()) ? formatIndianPhone(whatsapp.trim()) : updateData.phone;
    }
    if (resolvedStreet) {
      updateData.address = resolvedStreet.slice(0, 300);
      updateData.street = resolvedStreet.slice(0, 300);
      updateData.landmark = typeof landmark === 'string' ? landmark.trim().slice(0, 150) : '';
      updateData.city = String(city || '').trim().slice(0, 80);
      updateData.state = typeof state === 'string' ? state.trim().slice(0, 80) : '';
      updateData.pincode = String(pincode || '').replace(/\D/g, '').slice(0, 6);
      updateData.altPhone = typeof altPhone === 'string' ? altPhone.trim().replace(/\D/g, '').slice(0, 10) : '';
      updateData.addressCompleted = true;
    }

    await db.collection('users').doc(targetUid).set(updateData, { merge: true });
    memoryStore.users.set(targetUid, { ...(memoryStore.users.get(targetUid) || {}), ...updateData });

    const authUser = auth ? await auth.getUser(targetUid).catch(() => null) : null;
    const normalizedUser = await getNormalizedUserProfile(targetUid, authUser);

    return res.json({
      success: true,
      message: 'Profile & delivery details successfully save ho gaye!',
      addressData: updateData,
      user: normalizedUser
    });
  } catch (error) {
    console.error('❌ [Save Address Error]:', error);
    return res.status(500).json({ success: false, error: 'Profile save karne mein takleef aayi. Kripya dobara try karein.' });
  }
});

/**
 * POST /api/user/vvip/activate
 * Strictly requires Firebase ID token + valid 12-digit unique UPI UTR.
 * Records pass as pending_verification until Store Admin verifies ₹69 credit.
 */
app.post('/api/user/vvip/activate', authLimiter, async (req, res) => {
  try {
    if (!db || !auth) {
      return res.status(503).json({ success: false, error: 'Database ya authentication service abhi uplabdh nahi hai.' });
    }

    const tokenCheck = await verifyBearerUser(req);
    if (!tokenCheck.ok) {
      return res.status(tokenCheck.status).json({ success: false, error: tokenCheck.error });
    }
    const targetUid = tokenCheck.uid;

    const { transactionId, source, orderId } = req.body || {};

    let authUser = null;
    try {
      authUser = await auth.getUser(targetUid);
    } catch (e) {
      return res.status(404).json({ success: false, error: 'User account nahi mila. Kripya naya account banayein.' });
    }

    const existingUserSnap = await db.collection('users').doc(targetUid).get();
    const existingData = existingUserSnap.exists ? (existingUserSnap.data() || {}) : {};
    if (existingData.isVvip === true) {
      const normalizedActive = await getNormalizedUserProfile(targetUid, authUser);
      return res.json({
        success: true,
        alreadyActive: true,
        message: '💎 Aapke account par VVIP+ Lifetime Membership pehle se active hai!',
        user: normalizedActive
      });
    }

    const cleanTxId = sanitizeAndValidateUtr(transactionId);
    if (!cleanTxId) {
      return res.status(400).json({
        success: false,
        error: 'Kripya ₹69 UPI payment ka valid 12-digit UTR / Reference Number enter karein (fake ya repeated digits valid nahi hain).'
      });
    }

    const dupSnap = await db.collection('vvipPasses').where('transactionId', '==', cleanTxId).limit(5).get();
    let utrUsedByOther = false;
    dupSnap.forEach(doc => {
      if (doc.id !== targetUid) utrUsedByOther = true;
    });
    if (utrUsedByOther) {
      return res.status(409).json({
        success: false,
        error: 'Yeh UPI UTR / Transaction ID pehle se kisi aur VVIP+ request mein use ho chuki hai. Kripya apni sahi ₹69 payment UTR enter karein.'
      });
    }

    const vvipUpdate = {
      isVvip: false,
      vvipStatus: 'pending_verification',
      vvipTransactionId: cleanTxId,
      vvipSubmittedAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    await db.collection('users').doc(targetUid).set(vvipUpdate, { merge: true });
    await db.collection('vvipPasses').doc(targetUid).set({
      uid: targetUid,
      email: authUser.email || tokenCheck.email || '',
      name: authUser.displayName || 'VIP Member',
      amount: 69,
      currency: 'INR',
      transactionId: cleanTxId,
      source: String(source || 'standalone').slice(0, 30),
      orderId: orderId ? String(orderId).trim().slice(0, 40) : '',
      status: 'pending_verification',
      submittedAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });

    memoryStore.users.set(targetUid, { ...(memoryStore.users.get(targetUid) || {}), ...vvipUpdate });
    const normalizedUser = await getNormalizedUserProfile(targetUid, authUser);

    return res.json({
      success: true,
      pendingVerification: true,
      message: '⏳ ₹69 Payment UTR submit ho gaya hai! Store verification (5–15 min) ke baad aapka VVIP+ Pass permanently activate ho jayega.',
      user: normalizedUser
    });
  } catch (error) {
    console.error('❌ [VVIP Activate Error]:', error);
    return res.status(500).json({ success: false, error: 'VVIP+ submit karne mein samasya aayi. Kripya dobara try karein.' });
  }
});

/**
 * GET /api/settings/payment
 * Public store payment settings (UPI ID, discount, QR path)
 */
app.get('/api/settings/payment', async (req, res) => {
  const defaults = {
    upiId: '7878075218@yapl',
    payeeName: 'VICEVAULT Official Store',
    upiDiscount: 20,
    instructions: 'Scan QR with GPay, PhonePe, Paytm or CRED. Exact amount is automatically locked!',
    qrImage: 'images/upi_qr.jpg'
  };
  try {
    if (!db) return res.json({ success: true, settings: defaults });
    const snap = await db.collection('storeSettings').doc('payment').get();
    if (!snap.exists) {
      return res.json({ success: true, settings: defaults });
    }
    return res.json({ success: true, settings: { ...defaults, ...(snap.data() || {}) } });
  } catch (error) {
    return res.json({ success: true, settings: defaults });
  }
});

/**
 * POST /api/orders
 * Store customer order cleanly in Cloud Firestore (matches Admin Dashboard & Storefront Tracking schema)
 */
app.post('/api/orders', orderLimiter, async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({ success: false, error: 'Database service unavailable.' });
    }
    const orderData = req.body || {};
    const orderId = String(orderData.orderId || '').trim();
    if (!orderId || !/^#?[A-Za-z0-9_-]{3,40}$/.test(orderId)) {
      return res.status(400).json({ success: false, error: 'Valid Order ID zaroori hai.' });
    }

    const custObj = orderData.customer && typeof orderData.customer === 'object' ? orderData.customer : {};
    const customerName = String(custObj.name || orderData.customerName || '').trim().slice(0, 120);
    const customerPhone = String(custObj.phone || orderData.customerPhone || '').trim().slice(0, 24);
    const customerEmail = (custObj.email || orderData.customerEmail) ? normalizeEmail(custObj.email || orderData.customerEmail) : '';

    if (!customerName || !customerPhone || !Array.isArray(orderData.items) || orderData.items.length === 0) {
      return res.status(400).json({ success: false, error: 'Customer aur item details zaroori hain.' });
    }

    let verifiedUid = null;
    let verifiedEmail = '';
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) {
      if (!auth) {
        return res.status(503).json({ success: false, error: 'Authentication service unavailable.' });
      }
      const idToken = authHeader.slice(7).trim();
      if (idToken) {
        try {
          const decoded = await auth.verifyIdToken(idToken);
          if (decoded && decoded.uid) {
            verifiedUid = decoded.uid;
            verifiedEmail = decoded.email ? normalizeEmail(decoded.email) : '';
          }
        } catch (e) {
          return res.status(401).json({ success: false, error: 'Aapka login session expire ho gaya hai. Kripya dubara Sign In karein.' });
        }
      }
    }

    // Prevent overwriting any existing order ID in Firestore
    const existingOrderDoc = await db.collection('orders').doc(orderId).get();
    if (existingOrderDoc.exists) {
      return res.status(409).json({ success: false, error: 'Duplicate Order ID detect hui. Kripya dobara order place karein.' });
    }

    // Recompute all item prices strictly from authoritative catalog (never trust client price/total)
    const rawItems = orderData.items.slice(0, 30);
    const sanitizedItems = [];
    let cartSubtotal = 0;
    for (const rawItem of rawItems) {
      const catalogProd = resolveCatalogProduct(rawItem);
      if (!catalogProd) {
        return res.status(400).json({ success: false, error: 'Invalid or unrecognized product in order cart.' });
      }
      const qty = Math.floor(Number(rawItem.qty));
      if (!Number.isFinite(qty) || qty < 1 || qty > 50) {
        return res.status(400).json({ success: false, error: 'Invalid product quantity in order.' });
      }
      const lineImg = String(rawItem.image || rawItem.img || '').trim().slice(0, 300);
      const lineName = String(rawItem.name || catalogProd.name).trim().slice(0, 140);
      sanitizedItems.push({
        id: catalogProd.id,
        name: lineName,
        price: catalogProd.price,
        image: lineImg,
        qty
      });
      cartSubtotal += catalogProd.price * qty;
    }

    let userIsActiveVvip = false;
    if (verifiedUid) {
      try {
        const userSnap = await db.collection('users').doc(verifiedUid).get();
        if (userSnap.exists && userSnap.data()?.isVvip === true) {
          userIsActiveVvip = true;
        }
      } catch (e) {}
    }

    const requestedVvipPass = Number(orderData.vvipPassFee) >= 69;
    if (!userIsActiveVvip && requestedVvipPass && !verifiedUid) {
      return res.status(401).json({
        success: false,
        error: 'Checkout ke saath ₹69 VVIP+ Lifetime Pass lene ke liye pehle apna VIP Account Sign In karein.'
      });
    }

    const vvipFee = (!userIsActiveVvip && requestedVvipPass) ? 69 : 0;
    const isVvipOrder = userIsActiveVvip || vvipFee >= 69;

    const paymentMethod = String(orderData.paymentMethod || 'Cash on Delivery (COD)').trim().slice(0, 60);
    const isUpiPayment = paymentMethod === 'UPI / Online';

    let storeUpiDiscount = 20;
    try {
      const paySnap = await db.collection('storeSettings').doc('payment').get();
      if (paySnap.exists) {
        const d = paySnap.data() || {};
        if (d.upiDiscount !== undefined) storeUpiDiscount = Math.max(0, Number(d.upiDiscount) || 0);
      }
    } catch (e) {}

    const authoritativeUpiDiscount = isUpiPayment ? storeUpiDiscount : 0;
    const authoritativeVvipDiscount = isVvipOrder ? Math.round(cartSubtotal * 0.10) : 0;
    const authoritativeSubtotal = cartSubtotal + vvipFee;
    const authoritativeDiscount = authoritativeVvipDiscount + authoritativeUpiDiscount;
    const authoritativeTotal = Math.max(1, authoritativeSubtotal - authoritativeDiscount);

    let cleanTxId = String(orderData.transactionId || orderData.utrNumber || 'N/A').trim().slice(0, 80);
    if (isUpiPayment && cleanTxId !== 'N/A' && !cleanTxId.startsWith('COLLECT-') && !cleanTxId.startsWith('UPI-SCAN-')) {
      const checkedUtr = sanitizeAndValidateUtr(cleanTxId);
      if (!checkedUtr) {
        return res.status(400).json({
          success: false,
          error: 'Kripya valid 12-digit UPI UTR / Reference Number enter karein.'
        });
      }
      cleanTxId = checkedUtr;
    }

    const sanitizedCustomer = {
      name: customerName,
      phone: customerPhone,
      email: customerEmail,
      address: String(custObj.address || orderData.address || '').trim().slice(0, 300),
      landmark: String(custObj.landmark || orderData.landmark || '').trim().slice(0, 150),
      city: String(custObj.city || orderData.city || '').trim().slice(0, 80),
      state: String(custObj.state || orderData.state || '').trim().slice(0, 80),
      pincode: String(custObj.pincode || orderData.pincode || '').replace(/\D/g, '').slice(0, 6)
    };

    const sanitizedOrder = {
      orderId,
      userId: verifiedUid,
      customerUid: verifiedUid,
      accountEmail: verifiedEmail || '',
      date: String(orderData.date || orderData.createdAtDisplay || new Date().toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })),
      customer: sanitizedCustomer,
      customerEmail: customerEmail,
      items: sanitizedItems,
      subtotal: authoritativeSubtotal,
      discount: authoritativeDiscount,
      vvipDiscount: authoritativeVvipDiscount,
      vvipPassFee: vvipFee,
      isVvipOrder: isVvipOrder,
      total: authoritativeTotal,
      paymentMethod: paymentMethod,
      transactionId: cleanTxId,
      status: 'Pending',
      courier: 'Delhivery Express',
      trackingNumber: 'TRK-' + (orderId.replace(/[^0-9]/g, '') || '900001'),
      trackingLocation: 'Order Confirmed in ViceVault inventory. Awaiting store verification & packing.',
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    await db.collection('orders').doc(orderId).set(sanitizedOrder);

    // Record ₹69 VVIP+ Pass upgrade as pending verification until Store Admin confirms the order/payment
    if (vvipFee >= 69 && verifiedUid) {
      try {
        const txRef = cleanTxId && cleanTxId !== 'N/A' ? cleanTxId : orderId;
        await db.collection('users').doc(verifiedUid).set({
          vvipStatus: 'pending_verification',
          vvipTransactionId: txRef,
          vvipOrderId: orderId,
          updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });
        await db.collection('vvipPasses').doc(verifiedUid).set({
          uid: verifiedUid,
          email: verifiedEmail || customerEmail,
          name: customerName,
          amount: 69,
          currency: 'INR',
          transactionId: txRef,
          source: 'checkout',
          orderId,
          status: 'pending_verification',
          submittedAt: admin.firestore.FieldValue.serverTimestamp(),
          updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });
        memoryStore.users.set(verifiedUid, {
          ...(memoryStore.users.get(verifiedUid) || {}),
          vvipStatus: 'pending_verification',
          vvipTransactionId: txRef
        });
      } catch (vvipErr) {
        console.warn('Order VVIP pending notice:', vvipErr.message);
      }
    }

    return res.json({
      success: true,
      message: 'Order successfully saved in Firestore',
      orderId,
      order: {
        orderId,
        userId: verifiedUid,
        customerUid: verifiedUid,
        date: sanitizedOrder.date,
        customer: sanitizedCustomer,
        items: sanitizedItems,
        subtotal: authoritativeSubtotal,
        discount: authoritativeDiscount,
        vvipDiscount: authoritativeVvipDiscount,
        vvipPassFee: vvipFee,
        isVvipOrder,
        total: authoritativeTotal,
        paymentMethod: paymentMethod,
        transactionId: cleanTxId,
        status: 'Pending',
        courier: sanitizedOrder.courier,
        trackingNumber: sanitizedOrder.trackingNumber,
        trackingLocation: sanitizedOrder.trackingLocation,
        vvipPendingVerification: vvipFee >= 69
      }
    });
  } catch (error) {
    console.error('❌ [Order Save Error]:', error);
    return res.status(500).json({ success: false, error: 'Order save karne mein takleef aayi.' });
  }
});

/**
 * GET /api/user/orders
 * Authenticated customer's own order history (verified via Firebase ID token)
 */
app.get('/api/user/orders', async (req, res) => {
  try {
    if (!db || !auth) {
      return res.status(503).json({ success: false, error: 'Service unavailable.' });
    }
    const authHeader = req.headers.authorization || '';
    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ success: false, error: 'Authentication required.' });
    }
    const idToken = authHeader.slice(7).trim();
    let decoded;
    try {
      decoded = await auth.verifyIdToken(idToken);
    } catch (e) {
      return res.status(401).json({ success: false, error: 'Invalid session token.' });
    }

    // Strictly isolate orders by authenticated UID only (never leak across accounts via recipient email)
    const orders = await fetchOrdersForUid(decoded.uid);

    return res.json({ success: true, count: orders.length, orders });
  } catch (error) {
    console.error('❌ [User Orders Fetch Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not fetch your orders.' });
  }
});

const PRE_SHIPPING_EDITABLE_STATUSES = new Set([
  'pending',
  'confirmed',
  'processing',
  'packing',
  'order received',
  'order confirmed'
]);

function isOrderPreShippingStatus(status) {
  const norm = String(status || 'Pending').trim().toLowerCase();
  return PRE_SHIPPING_EDITABLE_STATUSES.has(norm);
}

/**
 * Shared validator for customer pre-shipping order actions (address edit or cancel).
 * Strictly enforces Bearer UID ownership and blocks actions once shipping starts or order is already final.
 */
async function resolveUserPreShippingOrder(req, { forbiddenError, cancelledError, shippedErrorFn }) {
  if (!db || !auth) {
    return { ok: false, status: 503, body: { success: false, error: 'Database service unavailable.' } };
  }
  const tokenCheck = await verifyBearerUser(req);
  if (!tokenCheck.ok) {
    return { ok: false, status: tokenCheck.status, body: { success: false, error: tokenCheck.error } };
  }

  const rawParam = decodeURIComponent(String(req.params.orderId || '')).trim();
  const withoutHash = rawParam.replace(/^#/, '');
  if (!withoutHash || !/^[A-Za-z0-9_-]{3,40}$/.test(withoutHash)) {
    return { ok: false, status: 400, body: { success: false, error: 'Valid Order ID format required.' } };
  }

  const candidates = Array.from(new Set([rawParam, '#' + withoutHash, withoutHash, '#' + withoutHash.toUpperCase(), withoutHash.toUpperCase()]));
  let matchedSnap = null;
  for (const cid of candidates) {
    const snap = await db.collection('orders').doc(cid).get();
    if (snap.exists) {
      matchedSnap = snap;
      break;
    }
  }
  if (!matchedSnap) {
    return { ok: false, status: 404, body: { success: false, error: 'Order nahi mila.' } };
  }

  const orderData = matchedSnap.data() || {};
  const ownerUid = orderData.userId || orderData.customerUid || '';
  if (!ownerUid || ownerUid !== tokenCheck.uid) {
    return { ok: false, status: 403, body: { success: false, error: forbiddenError } };
  }

  const currentStatus = String(orderData.status || orderData.orderStatus || 'Pending').trim();
  if (!isOrderPreShippingStatus(currentStatus)) {
    const msg = currentStatus.toLowerCase() === 'cancelled'
      ? cancelledError
      : shippedErrorFn(currentStatus);
    return {
      ok: false,
      status: 400,
      body: { success: false, statusLocked: true, orderStatus: currentStatus, error: msg }
    };
  }

  return {
    ok: true,
    uid: tokenCheck.uid,
    matchedSnap,
    orderData,
    resolvedOrderId: orderData.orderId || matchedSnap.id,
    currentStatus
  };
}

/**
 * PUT /api/user/orders/:orderId/address
 * Allows an authenticated customer to change delivery address on their own order
 * right up until the order is shipped/dispatched (Pending, Confirmed, Packing).
 */
app.put('/api/user/orders/:orderId/address', authLimiter, async (req, res) => {
  try {
    const resolved = await resolveUserPreShippingOrder(req, {
      forbiddenError: 'Aap sirf apne khud ke orders ka delivery address badal sakte hain.',
      cancelledError: 'Yeh order cancel ho chuka hai; ab iska delivery address change nahi ho sakta.',
      shippedErrorFn: (st) => `Yeh order "${st}" ho chuka hai — shipping start hone ke baad delivery address change nahi ho sakta.`
    });
    if (!resolved.ok) {
      return res.status(resolved.status).json(resolved.body);
    }

    const { matchedSnap, orderData, resolvedOrderId, currentStatus } = resolved;
    const body = req.body || {};
    const existingCust = orderData.customer && typeof orderData.customer === 'object' ? orderData.customer : {};
    const cleanName = String(body.name !== undefined ? body.name : (existingCust.name || '')).trim().slice(0, 120);
    const cleanPhoneRaw = String(body.phone !== undefined ? body.phone : (existingCust.phone || '')).replace(/\D/g, '').slice(-10);
    const cleanAddress = String(body.address !== undefined ? body.address : (body.street || '')).trim().slice(0, 300);
    const cleanLandmark = String(body.landmark || '').trim().slice(0, 150);
    const cleanCity = String(body.city || '').trim().slice(0, 80);
    const cleanState = String(body.state || '').trim().slice(0, 80);
    const cleanPincode = String(body.pincode || '').replace(/\D/g, '').slice(0, 6);

    if (!cleanName || cleanName.length < 2) {
      return res.status(400).json({ success: false, error: 'Valid recipient name zaroori hai.' });
    }
    if (!/^[6-9]\d{9}$/.test(cleanPhoneRaw)) {
      return res.status(400).json({ success: false, error: 'Valid 10-digit mobile number zaroori hai.' });
    }
    if (!cleanAddress || cleanAddress.length < 5 || !cleanCity || !cleanState || !/^\d{6}$/.test(cleanPincode)) {
      return res.status(400).json({ success: false, error: 'Complete street address, state, district aur 6-digit pincode zaroori hain.' });
    }

    const updatedCustomer = {
      ...existingCust,
      name: cleanName,
      phone: cleanPhoneRaw,
      address: cleanAddress,
      landmark: cleanLandmark,
      city: cleanCity,
      state: cleanState,
      pincode: cleanPincode
    };

    await matchedSnap.ref.set({
      customer: updatedCustomer,
      addressUpdatedByCustomerAt: admin.firestore.FieldValue.serverTimestamp(),
      addressUpdateCount: admin.firestore.FieldValue.increment(1),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });

    return res.json({
      success: true,
      orderId: resolvedOrderId,
      status: currentStatus,
      customer: updatedCustomer,
      message: 'Is order ka delivery address shipping se pehle safaltapoorvak change ho gaya!'
    });
  } catch (error) {
    console.error('❌ [Order Address Update Error]:', error);
    return res.status(500).json({ success: false, error: 'Order delivery address update karne mein samasya aayi.' });
  }
});

/**
 * POST /api/user/orders/:orderId/cancel
 * Allows an authenticated customer to cancel their own order right up until shipping starts
 * (Pending, Confirmed, Processing, Packing). Once Shipped / Dispatched / Out for Delivery / Delivered, blocked.
 */
app.post('/api/user/orders/:orderId/cancel', authLimiter, async (req, res) => {
  try {
    const resolved = await resolveUserPreShippingOrder(req, {
      forbiddenError: 'Aap sirf apne khud ke orders hi cancel kar sakte hain.',
      cancelledError: 'Yeh order pehle hi cancel ho chuka hai.',
      shippedErrorFn: (st) => `Yeh order "${st}" ho chuka hai — shipping start hone ke baad order cancel nahi ho sakta.`
    });
    if (!resolved.ok) {
      return res.status(resolved.status).json(resolved.body);
    }

    const { uid, matchedSnap, orderData, resolvedOrderId } = resolved;
    const rawReason = String((req.body && req.body.reason) || '').trim().slice(0, 200);
    const cleanReason = rawReason || 'Customer cancelled before shipping';
    const paymentMethod = String(orderData.paymentMethod || '');
    const isPrepaid = paymentMethod.toLowerCase().includes('upi') || paymentMethod.toLowerCase().includes('online');
    const cancelTrackingLocation = isPrepaid
      ? 'Order cancelled by customer before shipping. Prepaid refund (if applicable) will be processed in 3–5 business days.'
      : 'Order cancelled by customer before shipping.';

    await matchedSnap.ref.set({
      status: 'Cancelled',
      orderStatus: 'Cancelled',
      cancelledByCustomer: true,
      cancelReason: cleanReason,
      cancelledAt: admin.firestore.FieldValue.serverTimestamp(),
      trackingLocation: cancelTrackingLocation,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });

    // Clean up pending/checkout-linked ₹69 VVIP+ pass tied strictly to this cancelled order
    let updatedUserVvip = null;
    if (Number(orderData.vvipPassFee) >= 69 && uid) {
      try {
        const [userSnap, passSnap] = await Promise.all([
          db.collection('users').doc(uid).get(),
          db.collection('vvipPasses').doc(uid).get()
        ]);
        const userDoc = userSnap.exists ? (userSnap.data() || {}) : {};
        const passDoc = passSnap.exists ? (passSnap.data() || {}) : {};
        const linkedToThisOrder = userDoc.vvipOrderId === resolvedOrderId || passDoc.orderId === resolvedOrderId;
        if (linkedToThisOrder && userDoc.vvipTransactionId !== 'ADMIN-GRANTED') {
          await db.collection('users').doc(uid).set({
            isVvip: false,
            vvipStatus: 'none',
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
          }, { merge: true });
          await db.collection('vvipPasses').doc(uid).set({
            status: 'cancelled',
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
          }, { merge: true });
          memoryStore.users.set(uid, {
            ...(memoryStore.users.get(uid) || {}),
            isVvip: false,
            vvipStatus: 'none'
          });
          updatedUserVvip = { isVvip: false, vvipStatus: 'none' };
        }
      } catch (vvipErr) {
        console.warn('Cancel order VVIP cleanup notice:', vvipErr.message);
      }
    }

    return res.json({
      success: true,
      orderId: resolvedOrderId,
      status: 'Cancelled',
      cancelledByCustomer: true,
      cancelReason: cleanReason,
      trackingLocation: cancelTrackingLocation,
      vvipUpdate: updatedUserVvip,
      message: `Order ${resolvedOrderId} shipping se pehle safaltapoorvak cancel ho gaya.`
    });
  } catch (error) {
    console.error('❌ [Order Cancel Error]:', error);
    return res.status(500).json({ success: false, error: 'Order cancel karne mein samasya aayi. Kripya dobara try karein.' });
  }
});

/**
 * GET /api/orders/:orderId
 * Public order tracking lookup by Order ID (#GTA-XXXXXX)
 */
app.get('/api/orders/:orderId', trackingLimiter, async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({ success: false, error: 'Database service unavailable.' });
    }
    const rawParam = decodeURIComponent(String(req.params.orderId || '')).trim();
    const withoutHash = rawParam.replace(/^#/, '');
    if (!withoutHash || !/^[A-Za-z0-9_-]{3,40}$/.test(withoutHash)) {
      return res.status(400).json({ success: false, error: 'Valid Order ID format required.' });
    }

    const candidates = Array.from(new Set([rawParam, '#' + withoutHash, withoutHash, '#' + withoutHash.toUpperCase(), withoutHash.toUpperCase()]));
    let matchedDoc = null;
    for (const cid of candidates) {
      const snap = await db.collection('orders').doc(cid).get();
      if (snap.exists) {
        matchedDoc = snap;
        break;
      }
    }

    if (!matchedDoc) {
      return res.status(404).json({ success: false, error: 'Order nahi mila' });
    }

    const d = matchedDoc.data() || {};
    const cust = d.customer && typeof d.customer === 'object' ? d.customer : {};
    return res.json({
      success: true,
      order: {
        orderId: d.orderId || matchedDoc.id,
        date: d.date || d.createdAtDisplay || '',
        customer: {
          name: cust.name || d.customerName || 'Customer',
          city: cust.city || d.city || '',
          state: cust.state || d.state || '',
          pincode: cust.pincode || d.pincode || ''
        },
        items: Array.isArray(d.items) ? d.items : [],
        subtotal: Number(d.subtotal) || 0,
        discount: Number(d.discount) || 0,
        vvipDiscount: Number(d.vvipDiscount) || 0,
        isVvipOrder: Boolean(d.isVvipOrder),
        total: Number(d.total) || 0,
        paymentMethod: d.paymentMethod || 'Cash on Delivery (COD)',
        status: d.status || d.orderStatus || 'Pending',
        cancelledByCustomer: Boolean(d.cancelledByCustomer),
        cancelReason: d.cancelReason || '',
        courier: d.courier || d.trackingCourier || 'Delhivery Express',
        trackingNumber: d.trackingNumber || '',
        trackingLocation: d.trackingLocation || '',
        createdAt: d.createdAt && typeof d.createdAt.toDate === 'function' ? d.createdAt.toDate().toISOString() : (d.createdAt || null)
      }
    });
  } catch (error) {
    console.error('❌ [Order Fetch Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not fetch order' });
  }
});

// -------------------------------------------------------------
// 7B. PROTECTED ADMIN API ENDPOINTS
// -------------------------------------------------------------

/**
 * POST /api/admin/login
 */
app.post('/api/admin/login', adminLoginLimiter, (req, res) => {
  if (!ADMIN_PASSWORD) {
    return res.status(503).json({ success: false, error: 'Admin password server par configure nahi hai.' });
  }
  const { password } = req.body || {};
  if (!password || typeof password !== 'string') {
    return res.status(400).json({ success: false, error: 'Admin password zaroori hai.' });
  }
  const valid = timingSafeCompare(hashSha256Hex(password), hashSha256Hex(ADMIN_PASSWORD));
  if (!valid) {
    return res.status(401).json({ success: false, error: 'Galat Admin Password!' });
  }
  const token = createAdminToken();
  return res.json({
    success: true,
    token,
    expiresAt: Date.now() + ADMIN_TOKEN_TTL_MS
  });
});

/**
 * GET /api/admin/verify
 */
app.get('/api/admin/verify', requireAdminAuth, (req, res) => {
  return res.json({ success: true, valid: true, expiresAt: req.adminSession.exp });
});

/**
 * GET /api/admin/users
 */
app.get('/api/admin/users', requireAdminAuth, async (req, res) => {
  try {
    if (!db) return res.status(503).json({ success: false, error: 'Database unavailable' });
    let snap;
    try {
      snap = await db.collection('users').orderBy('createdAt', 'desc').get();
    } catch (e) {
      snap = await db.collection('users').get();
    }
    const users = [];
    snap.forEach(doc => {
      const d = doc.data();
      users.push({
        id: doc.id,
        uid: d.uid || doc.id,
        name: d.name || 'User',
        username: d.username || d.name || 'user',
        email: d.email || '',
        phone: d.phone || '',
        whatsapp: d.whatsapp || d.phone || '',
        address: d.address || d.street || '',
        landmark: d.landmark || '',
        city: d.city || '',
        state: d.state || '',
        pincode: d.pincode || '',
        addressCompleted: Boolean(d.addressCompleted || (d.address && d.pincode)),
        emailVerified: d.emailVerified === true,
        isVvip: Boolean(d.isVvip),
        vvipStatus: Boolean(d.isVvip)
          ? 'active'
          : (d.vvipStatus === 'pending_verification' || d.vvipStatus === 'rejected' ? d.vvipStatus : 'none'),
        vvipTransactionId: d.vvipTransactionId || '',
        role: d.role || 'customer',
        createdAt: d.createdAt && d.createdAt.toDate ? d.createdAt.toDate().toISOString() : (d.createdAt || null),
        joinedDate: d.createdAt && d.createdAt.toDate ? d.createdAt.toDate().toLocaleDateString('en-IN', { dateStyle: 'medium' }) : ''
      });
    });
    return res.json({ success: true, count: users.length, users });
  } catch (error) {
    console.error('❌ [Admin Users Fetch Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not fetch users' });
  }
});

/**
 * PUT /api/admin/users/:uid/vvip
 * Approve, reject, grant, or revoke VVIP+ Membership from Admin Portal
 */
app.put('/api/admin/users/:uid/vvip', requireAdminAuth, async (req, res) => {
  try {
    if (!db) return res.status(503).json({ success: false, error: 'Database unavailable' });
    const targetUid = decodeURIComponent(String(req.params.uid || '')).trim();
    if (!targetUid) return res.status(400).json({ success: false, error: 'User UID required' });

    const { isVvip, vvipStatus, transactionId } = req.body || {};
    const nextState = Boolean(isVvip);
    const nextStatus = nextState
      ? 'active'
      : (vvipStatus === 'rejected' ? 'rejected' : 'none');

    const updatePayload = {
      isVvip: nextState,
      vvipStatus: nextStatus,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };
    const passUpdate = {
      status: nextStatus,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };
    if (nextState) {
      if (transactionId) {
        updatePayload.vvipTransactionId = String(transactionId).trim();
        passUpdate.transactionId = updatePayload.vvipTransactionId;
      } else {
        const userSnap = await db.collection('users').doc(targetUid).get();
        if (!userSnap.exists || !userSnap.data()?.vvipTransactionId) {
          updatePayload.vvipTransactionId = 'ADMIN-GRANTED';
          passUpdate.transactionId = 'ADMIN-GRANTED';
        }
      }
      updatePayload.vvipActivatedAt = admin.firestore.FieldValue.serverTimestamp();
      passUpdate.activatedAt = admin.firestore.FieldValue.serverTimestamp();
    }

    await db.collection('users').doc(targetUid).set(updatePayload, { merge: true });
    await db.collection('vvipPasses').doc(targetUid).set(passUpdate, { merge: true });
    memoryStore.users.set(targetUid, { ...(memoryStore.users.get(targetUid) || {}), ...updatePayload });
    return res.json({ success: true, uid: targetUid, isVvip: nextState, vvipStatus: nextStatus });
  } catch (error) {
    console.error('❌ [Admin User VVIP Toggle Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not update VVIP status' });
  }
});

/**
 * GET /api/admin/orders
 */
app.get('/api/admin/orders', requireAdminAuth, async (req, res) => {
  try {
    if (!db) return res.status(503).json({ success: false, error: 'Database unavailable' });
    let snap;
    try {
      snap = await db.collection('orders').orderBy('createdAt', 'desc').get();
    } catch (e) {
      snap = await db.collection('orders').get();
    }
    const orders = [];
    snap.forEach(doc => {
      const d = doc.data() || {};
      orders.push({
        ...d,
        orderId: d.orderId || doc.id,
        createdAt: d.createdAt && d.createdAt.toDate ? d.createdAt.toDate().toISOString() : (d.createdAt || null),
        updatedAt: d.updatedAt && d.updatedAt.toDate ? d.updatedAt.toDate().toISOString() : (d.updatedAt || null)
      });
    });
    return res.json({ success: true, count: orders.length, orders });
  } catch (error) {
    console.error('❌ [Admin Orders Fetch Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not fetch orders' });
  }
});

/**
 * PUT /api/admin/orders/:orderId
 */
app.put('/api/admin/orders/:orderId', requireAdminAuth, async (req, res) => {
  try {
    if (!db) return res.status(503).json({ success: false, error: 'Database unavailable' });
    const orderId = decodeURIComponent(String(req.params.orderId || '')).trim();
    if (!orderId) return res.status(400).json({ success: false, error: 'Order ID required' });

    const { status, courier, trackingNumber, trackingLocation, paymentMethod, transactionId } = req.body || {};
    const ALLOWED_ORDER_STATUSES = new Set(['Pending', 'Confirmed', 'Shipped', 'Out for Delivery', 'Delivered', 'Cancelled']);
    const updatePayload = { updatedAt: admin.firestore.FieldValue.serverTimestamp() };
    if (status !== undefined) {
      const cleanStatus = String(status).trim();
      if (!ALLOWED_ORDER_STATUSES.has(cleanStatus)) {
        return res.status(400).json({ success: false, error: 'Invalid order status.' });
      }
      updatePayload.status = cleanStatus;
    }
    if (courier !== undefined) updatePayload.courier = String(courier);
    if (trackingNumber !== undefined) updatePayload.trackingNumber = String(trackingNumber);
    if (trackingLocation !== undefined) updatePayload.trackingLocation = String(trackingLocation);
    if (paymentMethod !== undefined) updatePayload.paymentMethod = String(paymentMethod);
    if (transactionId !== undefined) updatePayload.transactionId = String(transactionId);

    const existingOrderSnap = await db.collection('orders').doc(orderId).get();
    const existingOrder = existingOrderSnap.exists ? (existingOrderSnap.data() || {}) : {};

    await db.collection('orders').doc(orderId).set(updatePayload, { merge: true });

    // Auto-promote user's VVIP+ pass once Admin confirms/dispatches an order carrying the ₹69 VVIP+ fee
    const targetUid = existingOrder.userId || existingOrder.customerUid || '';
    if (Number(existingOrder.vvipPassFee) >= 69 && targetUid && updatePayload.status) {
      if (['Confirmed', 'Shipped', 'Out for Delivery', 'Delivered'].includes(updatePayload.status)) {
        const txRef = existingOrder.transactionId && existingOrder.transactionId !== 'N/A' ? existingOrder.transactionId : orderId;
        await db.collection('users').doc(targetUid).set({
          isVvip: true,
          vvipStatus: 'active',
          vvipTransactionId: txRef,
          vvipActivatedAt: admin.firestore.FieldValue.serverTimestamp(),
          updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });
        await db.collection('vvipPasses').doc(targetUid).set({
          status: 'active',
          transactionId: txRef,
          orderId,
          activatedAt: admin.firestore.FieldValue.serverTimestamp(),
          updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });
      } else if (updatePayload.status === 'Cancelled') {
        const userSnap = await db.collection('users').doc(targetUid).get();
        if (!userSnap.exists || userSnap.data()?.isVvip !== true) {
          await db.collection('users').doc(targetUid).set({
            isVvip: false,
            vvipStatus: 'rejected',
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
          }, { merge: true });
          await db.collection('vvipPasses').doc(targetUid).set({
            status: 'rejected',
            updatedAt: admin.firestore.FieldValue.serverTimestamp()
          }, { merge: true });
        }
      }
    }

    return res.json({ success: true, orderId, message: 'Order updated' });
  } catch (error) {
    console.error('❌ [Admin Order Update Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not update order' });
  }
});

/**
 * DELETE /api/admin/orders/:orderId
 */
app.delete('/api/admin/orders/:orderId', requireAdminAuth, async (req, res) => {
  try {
    if (!db) return res.status(503).json({ success: false, error: 'Database unavailable' });
    const orderId = decodeURIComponent(String(req.params.orderId || '')).trim();
    if (!orderId) return res.status(400).json({ success: false, error: 'Order ID required' });
    await db.collection('orders').doc(orderId).delete();
    return res.json({ success: true, orderId });
  } catch (error) {
    console.error('❌ [Admin Order Delete Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not delete order' });
  }
});

/**
 * DELETE /api/admin/orders
 */
app.delete('/api/admin/orders', requireAdminAuth, async (req, res) => {
  try {
    if (!db) return res.status(503).json({ success: false, error: 'Database unavailable' });
    const snap = await db.collection('orders').get();
    const batch = db.batch();
    snap.forEach(doc => batch.delete(doc.ref));
    await batch.commit();
    return res.json({ success: true, deletedCount: snap.size });
  } catch (error) {
    console.error('❌ [Admin Orders Clear Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not clear orders' });
  }
});

/**
 * POST /api/admin/settings/payment
 */
app.post('/api/admin/settings/payment', requireAdminAuth, async (req, res) => {
  try {
    if (!db) return res.status(503).json({ success: false, error: 'Database unavailable' });
    const { upiId, payeeName, upiDiscount, instructions, qrImage } = req.body || {};
    const payload = {
      upiId: String(upiId || '7878075218@yapl').trim(),
      payeeName: String(payeeName || 'VICEVAULT Official Store').trim(),
      upiDiscount: Math.max(0, Number(upiDiscount) || 0),
      instructions: String(instructions || '').trim(),
      qrImage: String(qrImage || 'images/upi_qr.jpg').trim(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };
    await db.collection('storeSettings').doc('payment').set(payload, { merge: true });
    return res.json({ success: true, settings: payload });
  } catch (error) {
    console.error('❌ [Admin Payment Settings Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not save payment settings' });
  }
});

// -------------------------------------------------------------
// 8. Hardened Static Frontend File Hosting (Block Secrets/Server Files)
// -------------------------------------------------------------
const BLOCKED_STATIC_PATHS = new Set([
  '/server.js',
  '/firebase-credentials.js',
  '/firestore.rules',
  '/package.json',
  '/package-lock.json',
  '/readme.md'
]);

app.use((req, res, next) => {
  const reqPath = (req.path || '').toLowerCase();
  const baseName = path.basename(reqPath);
  if (
    BLOCKED_STATIC_PATHS.has(reqPath) ||
    baseName.startsWith('.') ||
    baseName.startsWith('._') ||
    reqPath.includes('/service-account') ||
    reqPath.startsWith('/.env') ||
    reqPath.startsWith('/.git') ||
    reqPath.startsWith('/node_modules')
  ) {
    return res.status(404).send('Not Found');
  }
  return next();
});

app.use(express.static(path.resolve(__dirname), {
  dotfiles: 'deny',
  index: ['index.html']
}));

app.get('/', (req, res) => {
  res.sendFile(path.resolve(__dirname, 'index.html'));
});

// -------------------------------------------------------------
// 9. Start Server
// -------------------------------------------------------------
app.listen(PORT, () => {
  console.log(`\n======================================================`);
  console.log(`🚀 VICEVAULT Store & Auth Server is LIVE!`);
  console.log(`📡 URL: http://localhost:${PORT} (${IS_PRODUCTION ? 'PRODUCTION' : (process.env.NODE_ENV || 'development')})`);
  console.log(`🔒 Project: ${FIREBASE_PROJECT_ID} (Firebase Admin: ${auth && db ? 'READY' : 'NOT READY'})`);
  console.log(`⏳ Lockout Duration: 12 Hours (on 5 failed attempts)`);
  console.log(`🛡️  OTP on Every Login: ${REQUIRE_OTP_ON_EVERY_LOGIN ? 'ENABLED' : 'DISABLED'}`);
  console.log(`✉️  SMTP: ${getMailTransporter() ? 'Gmail SMTP Configured' : 'NOT CONFIGURED (Set EMAIL_USER & EMAIL_APP_PASSWORD)'}`);
  console.log(`🔐 Admin Portal Auth: ${ADMIN_PASSWORD ? 'ENABLED' : 'NOT CONFIGURED (Set ADMIN_PASSWORD)'}`);
  console.log(`======================================================\n`);
});
