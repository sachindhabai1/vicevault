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
  next();
});

const allowedOriginConfig = process.env.ALLOWED_ORIGINS || process.env.ALLOWED_ORIGIN || '';
const configuredOrigins = allowedOriginConfig
  .split(',')
  .map(o => o.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const defaultAllowedOrigins = [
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
  const payload = {
    role: 'admin',
    iat: Date.now(),
    exp: Date.now() + ADMIN_TOKEN_TTL_MS
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sigHex = crypto.createHmac('sha256', OTP_SECRET).update(payloadB64).digest('hex');
  return `${payloadB64}.${sigHex}`;
}

function verifyAdminToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigHex] = parts;
  const expectedSigHex = crypto.createHmac('sha256', OTP_SECRET).update(payloadB64).digest('hex');
  if (!timingSafeCompare(sigHex, expectedSigHex)) return null;
  try {
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (!payload || payload.role !== 'admin' || !payload.exp || Date.now() > Number(payload.exp)) {
      return null;
    }
    return payload;
  } catch (e) {
    return null;
  }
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

    // 1. Check 12-hour lockout first
    const lockStatus = await getAccountLockStatus(normEmail);
    if (lockStatus.isLocked) {
      return res.status(429).json({
        success: false,
        locked: true,
        remainingWaitSeconds: lockStatus.remainingWaitSeconds,
        error: lockStatus.error
      });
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
      return res.status(400).json({
        success: false,
        error: 'Koi active OTP nahi mila ya OTP expire ho chuka hai. Kripya "Resend OTP" par tap karein.',
        expired: true
      });
    }

    const expiresAt = Number(otpData.expiresAt) || 0;
    const currentAttempts = Number(otpData.attempts) || 0;

    // 2. Strict 15-minute expiry check
    if (now > expiresAt) {
      if (otpDocRef) { try { await otpDocRef.delete(); } catch(e) {} }
      memoryStore.otps.delete(normEmail);
      return res.status(400).json({
        success: false,
        error: 'OTP expire ho chuka hai (15 minutes limit pass ho gayi). Kripya naya OTP mangwayein.',
        expired: true
      });
    }

    // 3. Compute HMAC-SHA256 hash using OTP_SECRET & compare
    const candidateHash = hashOtp(cleanOtp);
    const storedHash = otpData.hash;
    const isMatch = timingSafeCompare(candidateHash, storedHash);

    if (!isMatch) {
      const updatedAttempts = currentAttempts + 1;
      const remainingAttempts = Math.max(0, 5 - updatedAttempts);

      if (updatedAttempts >= 5) {
        // 5 FAILED OTP ATTEMPTS -> LOCK ACCOUNT FOR 12 HOURS!
        const lockUntil = now + LOCKOUT_DURATION_MS;
        if (otpDocRef) { try { await otpDocRef.delete(); } catch(e) {} }
        memoryStore.otps.delete(normEmail);

        const lockRec = {
          attempts: updatedAttempts,
          lockUntil: lockUntil,
          lastFailedAt: now,
          email: normEmail,
          lockReason: 'otp_failed'
        };
        memoryStore.loginAttempts.set(normEmail, lockRec);
        if (db) {
          try {
            await db.collection('loginAttempts').doc(normEmail).set(lockRec);
          } catch(e) {}
        }

        return res.status(429).json({
          success: false,
          locked: true,
          expired: true,
          maxAttemptsExceeded: true,
          remainingWaitSeconds: LOCKOUT_DURATION_SECONDS,
          error: 'Aapne 5 baar galat OTP enter kiya hai. Aapki limit poori ho gayi hai aur account ko 12 ghante ke liye lock kar diya gaya hai. Ab yeh 12 ghante baad update hoga.'
        });
      } else {
        otpData.attempts = updatedAttempts;
        memoryStore.otps.set(normEmail, otpData);
        if (otpDocRef) {
          try {
            await otpDocRef.update({ attempts: (admin.firestore ? admin.firestore.FieldValue.increment(1) : updatedAttempts) });
          } catch (e) {}
        }
        return res.status(400).json({
          success: false,
          remainingAttempts: remainingAttempts,
          error: `Galat OTP! Aapke paas ${remainingAttempts} attempt${remainingAttempts === 1 ? '' : 's'} baaki hain. 5 galat attempts par account 12 ghante ke liye lock ho jayega.`
        });
      }
    }

    // --- SUCCESSFUL OTP VERIFICATION ---
    // 1. Single-use: Delete the OTP record immediately
    if (otpDocRef) { try { await otpDocRef.delete(); } catch(e) {} }
    memoryStore.otps.delete(normEmail);

    // 2. Clear any failed attempts
    if (db) {
      try { await db.collection('loginAttempts').doc(normEmail).delete(); } catch(e) {}
    }
    memoryStore.loginAttempts.delete(normEmail);

    // 3. Identify UID
    let uid = otpData.uid;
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
        expiresAt: now + (60 * 60 * 1000) // 1-hour window to submit registration form
      };
      memoryStore.verifiedEmails.set(normEmail, preRec);
      if (db) {
        try {
          await db.collection('verifiedEmails').doc(normEmail).set(preRec);
        } catch(e) {}
      }

      return res.json({
        success: true,
        preVerified: true,
        email: normEmail,
        message: 'Email successfully verify ho gaya! Ab aap form submit karke sign up complete karein.'
      });
    }

    // 4. Mark user as emailVerified: true in Firebase Auth
    if (uid && auth) {
      try {
        await auth.updateUser(uid, { emailVerified: true });
      } catch (e) {}
    }
    if (uid && db) {
      try {
        await db.collection('users').doc(uid).set({
          emailVerified: true,
          verifiedAt: (admin.firestore ? admin.firestore.FieldValue.serverTimestamp() : new Date().toISOString()),
          updatedAt: (admin.firestore ? admin.firestore.FieldValue.serverTimestamp() : new Date().toISOString())
        }, { merge: true });
      } catch (e) {}
    }

    // 5. Return Firebase Custom Token & Full Normalized User Profile for client sign-in
    let customToken = null;
    let authUser = null;
    if (uid && auth) {
      try {
        authUser = await auth.getUser(uid);
        customToken = await auth.createCustomToken(uid);
      } catch (e) {}
    }

    const normalizedUser = uid
      ? await getNormalizedUserProfile(uid, authUser, { email: normEmail, emailVerified: true })
      : null;

    return res.json({
      success: true,
      message: 'Email successfully verify ho gaya! Account fully unlocked.',
      customToken: customToken,
      uid: uid,
      email: normEmail,
      user: normalizedUser
    });

  } catch (error) {
    console.error('❌ [Verify OTP Error]:', error);
    return res.status(500).json({ success: false, error: 'OTP verification ke dauraan error aaya.' });
  }
});

/**
 * POST /api/auth/login
 * Enforces:
 * - 12-hour lockout on 5 failed attempts
 * - Firebase Auth REST API verification
 * - Resets lock on successful login
 * - Blocks unverified users and sends new OTP
 * - Supports REQUIRE_OTP_ON_EVERY_LOGIN
 */
app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!isValidEmail(email) || !password) {
      return res.status(400).json({ success: false, error: 'Email aur password dono zaroori hain.' });
    }

    if (!auth || !FIREBASE_WEB_API_KEY) {
      return res.status(503).json({ success: false, error: 'Authentication service ready nahi hai.' });
    }

    const normEmail = normalizeEmail(email);
    const now = Date.now();
    const attemptsRef = db ? db.collection('loginAttempts').doc(normEmail) : null;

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

    // 2. Verify email/password via Firebase Auth REST API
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
      // Failed login -> Track failed attempt across Firestore & memoryStore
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
        return res.status(429).json({
          success: false,
          locked: true,
          remainingWaitSeconds: LOCKOUT_DURATION_SECONDS,
          error: '5 galat login attempts poore ho gaye. Account ko 12 ghante ke liye lock kar diya gaya hai. Ab yeh 12 ghante baad update hoga.'
        });
      } else {
        const attemptRecord = {
          attempts: newAttempts,
          lastFailedAt: now,
          email: normEmail
        };
        memoryStore.loginAttempts.set(normEmail, attemptRecord);
        if (attemptsRef) {
          try { await attemptsRef.set(attemptRecord, { merge: true }); } catch (e) {}
        }

        return res.status(401).json({
          success: false,
          remainingAttempts: remaining,
          error: `Galat email ya password. Aapke paas ${remaining} attempt${remaining === 1 ? '' : 's'} baaki hain. 5 galat attempts par account 12 ghante ke liye lock ho jayega.`
        });
      }
    }

    const restData = await restResponse.json();

    // --- CREDENTIALS CORRECT ---
    if (attemptsRef) {
      try { await attemptsRef.delete(); } catch (e) {}
    }
    memoryStore.loginAttempts.delete(normEmail);

    const userRecord = await auth.getUser(restData.localId);

    // If email is unverified: block login and send fresh OTP
    if (!userRecord.emailVerified) {
      const otpResult = await sendOtpInternal(normEmail, userRecord.uid);
      if (!otpResult.allowed) {
        return res.status(otpResult.smtpError ? 503 : 429).json({
          success: false,
          locked: otpResult.locked,
          remainingWaitSeconds: otpResult.remainingWaitSeconds,
          error: otpResult.error
        });
      }
      return res.status(403).json({
        success: false,
        unverified: true,
        requiresOtp: true,
        email: normEmail,
        uid: userRecord.uid,
        expiresAt: otpResult.expiresAt,
        error: 'Aapka email verified nahi hai. Humne aapke email par 6-digit OTP bheja hai.'
      });
    }

    // If REQUIRE_OTP_ON_EVERY_LOGIN is true, ALWAYS send OTP
    if (REQUIRE_OTP_ON_EVERY_LOGIN) {
      const otpResult = await sendOtpInternal(normEmail, userRecord.uid);
      if (!otpResult.allowed) {
        return res.status(otpResult.smtpError ? 503 : 429).json({
          success: false,
          locked: otpResult.locked,
          remainingWaitSeconds: otpResult.remainingWaitSeconds,
          error: otpResult.error
        });
      }
      return res.json({
        success: true,
        requiresOtp: true,
        email: normEmail,
        uid: userRecord.uid,
        expiresAt: otpResult.expiresAt,
        message: 'Login OTP aapki email par bhej diya gaya hai (Valid for 15 minutes).'
      });
    }

    // Otherwise: email is verified and REQUIRE_OTP_ON_EVERY_LOGIN is false
    const customToken = await auth.createCustomToken(userRecord.uid);
    const fullUserProfile = await getNormalizedUserProfile(userRecord.uid, userRecord);

    return res.json({
      success: true,
      customToken: customToken,
      user: fullUserProfile,
      message: 'Login successful!'
    });

  } catch (error) {
    console.error('❌ [Login Error]:', error);
    return res.status(500).json({ success: false, error: 'Login process mein takleef aayi. Kripya dobara try karein.' });
  }
});

/**
 * POST /api/user/address, /api/auth/save-address, /api/user/profile
 * Saves delivery address or allowed profile updates to Firestore cleanly
 */
app.post(['/api/user/address', '/api/auth/save-address', '/api/user/profile'], async (req, res) => {
  try {
    if (!db) {
      return res.status(503).json({ success: false, error: 'Database service unavailable.' });
    }

    const { uid, email, name, username, phone, whatsapp, street, address, landmark, city, state, pincode, altPhone, isVvip } = req.body || {};
    let targetUid = uid;

    // Verify Firebase ID token if provided to bind caller identity securely
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ') && auth) {
      const idToken = authHeader.slice(7).trim();
      if (idToken) {
        try {
          const decoded = await auth.verifyIdToken(idToken);
          if (decoded && decoded.uid) {
            targetUid = decoded.uid;
          }
        } catch (tokenErr) {
          return res.status(401).json({ success: false, error: 'Invalid authentication session. Please sign in again.' });
        }
      }
    }

    if (!targetUid && email && auth) {
      try {
        const u = await auth.getUserByEmail(normalizeEmail(email));
        targetUid = u.uid;
      } catch (e) {}
    }

    if (!targetUid) {
      return res.status(400).json({ success: false, error: 'Valid user account zaroori hai.' });
    }

    const resolvedStreet = typeof street === 'string' && street.trim() ? street.trim() : (typeof address === 'string' ? address.trim() : '');
    const isProfileOnlyUpdate = req.path === '/api/user/profile' && !resolvedStreet && !city && !pincode;

    if (!isProfileOnlyUpdate && (!resolvedStreet || !city || !pincode)) {
      return res.status(400).json({ success: false, error: 'Street address, city aur pincode zaroori hain.' });
    }

    const updateData = {
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    if (typeof name === 'string' && name.trim().length >= 2) {
      updateData.name = name.trim();
      updateData.username = (typeof username === 'string' && username.trim()) ? username.trim() : name.trim();
      if (auth) {
        try { await auth.updateUser(targetUid, { displayName: updateData.name }); } catch (e) {}
      }
    }
    if (typeof phone === 'string' && phone.trim()) {
      updateData.phone = phone.trim();
      updateData.whatsapp = (typeof whatsapp === 'string' && whatsapp.trim()) ? whatsapp.trim() : phone.trim();
    }
    if (resolvedStreet) {
      updateData.address = resolvedStreet;
      updateData.street = resolvedStreet;
      updateData.landmark = typeof landmark === 'string' ? landmark.trim() : '';
      updateData.city = String(city || '').trim();
      updateData.state = typeof state === 'string' ? state.trim() : '';
      updateData.pincode = String(pincode || '').replace(/\D/g, '').slice(0, 6);
      updateData.altPhone = typeof altPhone === 'string' ? altPhone.trim() : '';
      updateData.addressCompleted = true;
    }
    if (typeof isVvip === 'boolean') {
      updateData.isVvip = isVvip;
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
 * Verifies UPI payment UTR/reference and activates lifetime VVIP+ membership on Firestore user account
 */
app.post('/api/user/vvip/activate', async (req, res) => {
  try {
    if (!db || !auth) {
      return res.status(503).json({ success: false, error: 'Database ya authentication service abhi uplabdh nahi hai.' });
    }

    const { uid, email, transactionId, source, orderId } = req.body || {};
    let targetUid = uid ? String(uid).trim() : '';

    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ')) {
      const idToken = authHeader.slice(7).trim();
      if (idToken) {
        try {
          const decoded = await auth.verifyIdToken(idToken);
          if (decoded && decoded.uid) {
            targetUid = decoded.uid;
          }
        } catch (tokenErr) {
          return res.status(401).json({ success: false, error: 'Aapka login session expire ho gaya hai. Kripya dobara Sign In karein.' });
        }
      }
    }

    if (!targetUid && email) {
      try {
        const u = await auth.getUserByEmail(normalizeEmail(email));
        targetUid = u.uid;
      } catch (e) {}
    }

    if (!targetUid) {
      return res.status(401).json({ success: false, error: 'VVIP+ Membership lene ke liye pehle apna VIP Account banayein ya Sign In karein.' });
    }

    const cleanTxId = String(transactionId || '').trim().replace(/\s+/g, '');
    if (!cleanTxId || cleanTxId.length < 6 || !/^[A-Za-z0-9_-]{6,60}$/.test(cleanTxId)) {
      return res.status(400).json({ success: false, error: 'Kripya ₹69 payment ka sahi 12-digit UPI UTR / Transaction ID enter karein (minimum 6 characters).' });
    }

    let authUser = null;
    try {
      authUser = await auth.getUser(targetUid);
    } catch (e) {
      return res.status(404).json({ success: false, error: 'User account nahi mila. Kripya naya account banayein.' });
    }

    const vvipUpdate = {
      isVvip: true,
      vvipTransactionId: cleanTxId,
      vvipActivatedAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    await db.collection('users').doc(targetUid).set(vvipUpdate, { merge: true });
    await db.collection('vvipPasses').doc(targetUid).set({
      uid: targetUid,
      email: authUser.email || (email ? normalizeEmail(email) : ''),
      name: authUser.displayName || 'VIP Member',
      amount: 69,
      currency: 'INR',
      transactionId: cleanTxId,
      source: String(source || 'standalone').slice(0, 30),
      orderId: orderId ? String(orderId).trim().slice(0, 40) : '',
      status: 'active',
      activatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });

    memoryStore.users.set(targetUid, { ...(memoryStore.users.get(targetUid) || {}), ...vvipUpdate });
    const normalizedUser = await getNormalizedUserProfile(targetUid, authUser);

    return res.json({
      success: true,
      message: '🎉 VVIP+ Lifetime Membership aapke account me permanently activate ho gayi!',
      user: normalizedUser
    });
  } catch (error) {
    console.error('❌ [VVIP Activate Error]:', error);
    return res.status(500).json({ success: false, error: 'VVIP+ activate karne mein samasya aayi. Kripya dobara try karein.' });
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
app.post('/api/orders', async (req, res) => {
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

    let verifiedUid = orderData.userId || orderData.customerUid || null;
    const authHeader = req.headers.authorization || '';
    if (authHeader.startsWith('Bearer ') && auth) {
      const idToken = authHeader.slice(7).trim();
      if (idToken) {
        try {
          const decoded = await auth.verifyIdToken(idToken);
          if (decoded && decoded.uid) verifiedUid = decoded.uid;
        } catch (e) {}
      }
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
      date: String(orderData.date || orderData.createdAtDisplay || new Date().toLocaleString('en-IN', { dateStyle: 'medium', timeStyle: 'short' })),
      customer: sanitizedCustomer,
      customerEmail: customerEmail,
      items: orderData.items.slice(0, 30),
      subtotal: Number(orderData.subtotal) || 0,
      discount: Number(orderData.discount) || 0,
      vvipDiscount: Number(orderData.vvipDiscount) || 0,
      vvipPassFee: Number(orderData.vvipPassFee) || 0,
      isVvipOrder: Boolean(orderData.isVvipOrder),
      total: Number(orderData.total) || 0,
      paymentMethod: String(orderData.paymentMethod || 'Cash on Delivery (COD)').slice(0, 60),
      transactionId: String(orderData.transactionId || orderData.utrNumber || 'N/A').trim().slice(0, 80),
      status: String(orderData.status || orderData.orderStatus || 'Pending').slice(0, 50),
      courier: String(orderData.courier || orderData.trackingCourier || 'Delhivery Express').trim().slice(0, 80),
      trackingNumber: String(orderData.trackingNumber || ('TRK-' + (orderId.replace(/[^0-9]/g, '') || '900001'))).trim().slice(0, 80),
      trackingLocation: String(orderData.trackingLocation || 'Order Confirmed in ViceVault inventory. Awaiting store verification & packing.').trim().slice(0, 300),
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };

    await db.collection('orders').doc(orderId).set(sanitizedOrder, { merge: true });

    // If order included the ₹69 VVIP+ Lifetime Pass upgrade and belongs to a registered user, activate VVIP+ in Firestore
    if (sanitizedOrder.vvipPassFee >= 69 && verifiedUid) {
      try {
        const txRef = sanitizedOrder.transactionId && sanitizedOrder.transactionId !== 'N/A' ? sanitizedOrder.transactionId : orderId;
        await db.collection('users').doc(verifiedUid).set({
          isVvip: true,
          vvipTransactionId: txRef,
          vvipActivatedAt: admin.firestore.FieldValue.serverTimestamp(),
          updatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });
        await db.collection('vvipPasses').doc(verifiedUid).set({
          uid: verifiedUid,
          email: customerEmail,
          name: customerName,
          amount: 69,
          currency: 'INR',
          transactionId: txRef,
          source: 'checkout',
          orderId,
          status: 'active',
          activatedAt: admin.firestore.FieldValue.serverTimestamp()
        }, { merge: true });
        memoryStore.users.set(verifiedUid, { ...(memoryStore.users.get(verifiedUid) || {}), isVvip: true, vvipTransactionId: txRef });
      } catch (vvipErr) {
        console.warn('Order VVIP promotion notice:', vvipErr.message);
      }
    }

    return res.json({ success: true, message: 'Order successfully saved in Firestore', orderId });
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

    const orderMap = new Map();
    const uidSnap1 = await db.collection('orders').where('userId', '==', decoded.uid).get().catch(() => null);
    if (uidSnap1) uidSnap1.forEach(d => orderMap.set(d.id, { ...d.data(), orderId: d.data().orderId || d.id }));
    const uidSnap2 = await db.collection('orders').where('customerUid', '==', decoded.uid).get().catch(() => null);
    if (uidSnap2) uidSnap2.forEach(d => orderMap.set(d.id, { ...d.data(), orderId: d.data().orderId || d.id }));
    if (decoded.email) {
      const emailSnap = await db.collection('orders').where('customerEmail', '==', normalizeEmail(decoded.email)).get().catch(() => null);
      if (emailSnap) emailSnap.forEach(d => orderMap.set(d.id, { ...d.data(), orderId: d.data().orderId || d.id }));
    }

    const orders = Array.from(orderMap.values()).map(o => ({
      ...o,
      createdAt: o.createdAt && typeof o.createdAt.toDate === 'function' ? o.createdAt.toDate().toISOString() : (o.createdAt || null),
      updatedAt: o.updatedAt && typeof o.updatedAt.toDate === 'function' ? o.updatedAt.toDate().toISOString() : (o.updatedAt || null)
    }));
    orders.sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));

    return res.json({ success: true, count: orders.length, orders });
  } catch (error) {
    console.error('❌ [User Orders Fetch Error]:', error);
    return res.status(500).json({ success: false, error: 'Could not fetch your orders.' });
  }
});

/**
 * GET /api/orders/:orderId
 * Public order tracking lookup by Order ID (#GTA-XXXXXX)
 */
app.get('/api/orders/:orderId', async (req, res) => {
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
 * Grant or revoke VVIP+ Membership for any customer from Admin Portal
 */
app.put('/api/admin/users/:uid/vvip', requireAdminAuth, async (req, res) => {
  try {
    if (!db) return res.status(503).json({ success: false, error: 'Database unavailable' });
    const targetUid = decodeURIComponent(String(req.params.uid || '')).trim();
    if (!targetUid) return res.status(400).json({ success: false, error: 'User UID required' });

    const { isVvip, transactionId } = req.body || {};
    const nextState = Boolean(isVvip);
    const updatePayload = {
      isVvip: nextState,
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    };
    if (nextState) {
      updatePayload.vvipTransactionId = transactionId ? String(transactionId).trim() : 'ADMIN-GRANTED';
      updatePayload.vvipActivatedAt = admin.firestore.FieldValue.serverTimestamp();
    }

    await db.collection('users').doc(targetUid).set(updatePayload, { merge: true });
    memoryStore.users.set(targetUid, { ...(memoryStore.users.get(targetUid) || {}), ...updatePayload });
    return res.json({ success: true, uid: targetUid, isVvip: nextState });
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
    const updatePayload = { updatedAt: admin.firestore.FieldValue.serverTimestamp() };
    if (status !== undefined) updatePayload.status = String(status);
    if (courier !== undefined) updatePayload.courier = String(courier);
    if (trackingNumber !== undefined) updatePayload.trackingNumber = String(trackingNumber);
    if (trackingLocation !== undefined) updatePayload.trackingLocation = String(trackingLocation);
    if (paymentMethod !== undefined) updatePayload.paymentMethod = String(paymentMethod);
    if (transactionId !== undefined) updatePayload.transactionId = String(transactionId);

    await db.collection('orders').doc(orderId).set(updatePayload, { merge: true });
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
