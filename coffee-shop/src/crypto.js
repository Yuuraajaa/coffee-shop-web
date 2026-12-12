const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DATA_DIR = path.join(__dirname, '..', 'data');
const KEY_PATH = path.join(DATA_DIR, '.master.key');

function ensureMasterKey() {
  if (process.env.COFFEE_MASTER_KEY) {
    const raw = process.env.COFFEE_MASTER_KEY.trim();
    return crypto.createHash('sha256').update(raw).digest();
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(KEY_PATH)) {
    const hex = fs.readFileSync(KEY_PATH, 'utf8').trim();
    if (/^[0-9a-fA-F]{64}$/.test(hex)) {
      return Buffer.from(hex, 'hex');
    }
  }
  const key = crypto.randomBytes(32);
  fs.writeFileSync(KEY_PATH, key.toString('hex'), { mode: 0o600 });
  return key;
}

const MASTER_KEY = ensureMasterKey();

function deriveSubKey(purpose) {
  return crypto.createHmac('sha256', MASTER_KEY).update(`kopi-sentra:${purpose}`).digest();
}

const FIELD_KEY = deriveSubKey('field-encryption-v1');
const SESSION_KEY = deriveSubKey('session-signing-v1');
const BACKUP_KEY = deriveSubKey('backup-encryption-v1');
const BACKUP_HMAC_KEY = deriveSubKey('backup-hmac-v1');

function sha256(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

function hmacSha256(input, key = SESSION_KEY) {
  return crypto.createHmac('sha256', key).update(input).digest('hex');
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, originalHex] = parts;
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  const originalBuf = Buffer.from(originalHex, 'hex');
  if (derivedBuf.length !== originalBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, originalBuf);
}

function encryptText(plaintext, aad = 'pii', key = FIELD_KEY) {
  if (plaintext === null || plaintext === undefined || plaintext === '') return '';
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const encrypted = Buffer.concat([cipher.update(String(plaintext), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

function decryptText(payload, aad = 'pii', key = FIELD_KEY) {
  if (!payload || typeof payload !== 'string') return '';
  const parts = payload.split('.');
  if (parts.length !== 3) throw new Error('Invalid encrypted payload format');
  const iv = Buffer.from(parts[0], 'base64url');
  const tag = Buffer.from(parts[1], 'base64url');
  const ciphertext = Buffer.from(parts[2], 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(aad, 'utf8'));
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

function encryptBackupBuffer(buffer, metadataStr) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', BACKUP_KEY, iv);
  cipher.setAAD(Buffer.from(metadataStr, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(buffer), cipher.final()]);
  const tag = cipher.getAuthTag();
  const ciphertextB64 = ciphertext.toString('base64');
  const ivB64 = iv.toString('base64');
  const tagB64 = tag.toString('base64');
  const mac = hmacSha256(`${metadataStr}.${ivB64}.${tagB64}.${ciphertextB64}`, BACKUP_HMAC_KEY);
  return {
    iv: ivB64,
    tag: tagB64,
    ciphertext: ciphertextB64,
    hmac: mac
  };
}

function decryptBackupBuffer(envelope, metadataStr) {
  const expectedMac = hmacSha256(
    `${metadataStr}.${envelope.iv}.${envelope.tag}.${envelope.ciphertext}`,
    BACKUP_HMAC_KEY
  );
  const a = Buffer.from(expectedMac, 'hex');
  const b = Buffer.from(String(envelope.hmac || ''), 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new Error('Backup HMAC verification failed: possible tampering');
  }
  const iv = Buffer.from(envelope.iv, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', BACKUP_KEY, iv);
  decipher.setAAD(Buffer.from(metadataStr, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

function signSessionId(sessionId) {
  const sig = hmacSha256(sessionId, SESSION_KEY);
  return `${sessionId}.${sig}`;
}

function verifySignedSessionId(cookieVal) {
  if (!cookieVal || typeof cookieVal !== 'string') return null;
  const idx = cookieVal.lastIndexOf('.');
  if (idx <= 0) return null;
  const sessionId = cookieVal.slice(0, idx);
  const sig = cookieVal.slice(idx + 1);
  const expected = hmacSha256(sessionId, SESSION_KEY);
  const a = Buffer.from(sig, 'hex');
  const b = Buffer.from(expected, 'hex');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  return sessionId;
}

function maskSensitive(value) {
  if (!value) return '';
  const str = String(value);
  if (str.length <= 4) return '****';
  return `${str.slice(0, 3)}${'*'.repeat(Math.max(3, str.length - 6))}${str.slice(-3)}`;
}

function randomId(prefix = '') {
  const raw = crypto.randomBytes(12).toString('hex');
  return prefix ? `${prefix}_${raw}` : raw;
}

module.exports = {
  sha256,
  hmacSha256,
  hashPassword,
  verifyPassword,
  encryptText,
  decryptText,
  encryptBackupBuffer,
  decryptBackupBuffer,
  signSessionId,
  verifySignedSessionId,
  maskSensitive,
  randomId,
  DATA_DIR
};
