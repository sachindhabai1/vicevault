/**
 * VICEVAULT Firebase Admin Credentials Loader
 * Loads Firebase Admin SDK service account strictly from disk path or environment variables.
 * Never embeds hardcoded private keys in source code.
 */

const fs = require('fs');
const path = require('path');

function getServiceAccount() {
  // 1. Try configured file path or default ./service-account.json
  const customPath = process.env.FIREBASE_SERVICE_ACCOUNT_PATH || './service-account.json';
  const resolved = path.isAbsolute(customPath)
    ? customPath
    : path.resolve(__dirname, customPath);

  if (fs.existsSync(resolved)) {
    try {
      return JSON.parse(fs.readFileSync(resolved, 'utf8'));
    } catch (err) {
      console.error(`[Firebase Admin] Failed to parse service account at ${resolved}:`, err.message);
      return null;
    }
  }

  // 2. Try FIREBASE_SERVICE_ACCOUNT (raw JSON or Base64)
  if (process.env.FIREBASE_SERVICE_ACCOUNT) {
    try {
      return JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT);
    } catch (_) {
      try {
        const decoded = Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT, 'base64').toString('utf8');
        return JSON.parse(decoded);
      } catch (err2) {
        console.error('[Firebase Admin] Failed to parse FIREBASE_SERVICE_ACCOUNT:', err2.message);
      }
    }
  }

  // 3. Try FIREBASE_SERVICE_ACCOUNT_BASE64
  if (process.env.FIREBASE_SERVICE_ACCOUNT_BASE64) {
    try {
      const decoded = Buffer.from(process.env.FIREBASE_SERVICE_ACCOUNT_BASE64, 'base64').toString('utf8');
      return JSON.parse(decoded);
    } catch (err) {
      console.error('[Firebase Admin] Failed to parse FIREBASE_SERVICE_ACCOUNT_BASE64:', err.message);
    }
  }

  return null;
}

module.exports = { getServiceAccount };
