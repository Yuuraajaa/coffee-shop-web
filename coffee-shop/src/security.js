const crypto = require('node:crypto');
const { appendAuditLog } = require('./db');
const { randomId, sha256 } = require('./crypto');

const rateBuckets = new Map();
const loginFailTracker = new Map();
const checkoutVelocityTracker = new Map();
const sseSubscribers = new Set();

const SQLI_PATTERNS = [
  /(\bunion\b\s+\bselect\b)/i,
  /(\bselect\b.*\bfrom\b.*\bwhere\b)/i,
  /(\bdrop\b\s+\b(table|database)\b)/i,
  /(\binsert\b\s+\binto\b|\bdelete\b\s+\bfrom\b|\bupdate\b\s+\w+\s+\bset\b)/i,
  /(['"`]\s*(or|and)\s+['"`0-9]+\s*=\s*['"`0-9]+)/i,
  /(;\s*shutdown\b|;\s*exec\b|xp_cmdshell|sleep\s*\(\s*\d+\s*\))/i
];

const XSS_PATTERNS = [
  /<\s*script\b/i,
  /<\s*iframe\b/i,
  /javascript\s*:/i,
  /\bon(error|load|click|mouseover|focus)\s*=/i,
  /document\s*\.\s*(cookie|write)/i
];

const TRAVERSAL_PATTERNS = [
  /\.\.[\\/]/,
  /%2e%2e[\\/]|%2e%2e%2f|%2e%2e%5c/i,
  /\x00/
];

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

function getUserAgentHash(req) {
  const ua = req.headers['user-agent'] || 'unknown';
  return sha256(ua).slice(0, 24);
}

function inspectString(str) {
  if (typeof str !== 'string' || !str) return null;
  for (const pat of SQLI_PATTERNS) {
    if (pat.test(str)) {
      return { type: 'SQL_INJECTION_PROBE', severity: 'CRITICAL', snippet: str.slice(0, 120) };
    }
  }
  for (const pat of XSS_PATTERNS) {
    if (pat.test(str)) {
      return { type: 'XSS_PAYLOAD_PROBE', severity: 'HIGH', snippet: str.slice(0, 120) };
    }
  }
  for (const pat of TRAVERSAL_PATTERNS) {
    if (pat.test(str)) {
      return { type: 'PATH_TRAVERSAL_PROBE', severity: 'HIGH', snippet: str.slice(0, 120) };
    }
  }
  return null;
}

function inspectObjectForAttacks(obj, depth = 0) {
  if (depth > 6 || obj === null || obj === undefined) return null;
  if (typeof obj === 'string') return inspectString(obj);
  if (Array.isArray(obj)) {
    for (const item of obj) {
      const hit = inspectObjectForAttacks(item, depth + 1);
      if (hit) return hit;
    }
    return null;
  }
  if (typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      const keyHit = inspectString(k);
      if (keyHit) return keyHit;
      const valHit = inspectObjectForAttacks(v, depth + 1);
      if (valHit) return valHit;
    }
  }
  return null;
}

function checkRateLimit(key, limit = 120, windowMs = 60_000) {
  const now = Date.now();
  const bucket = rateBuckets.get(key) || [];
  const filtered = bucket.filter((ts) => now - ts < windowMs);
  filtered.push(now);
  rateBuckets.set(key, filtered);
  return {
    allowed: filtered.length <= limit,
    count: filtered.length,
    limit
  };
}

function recordLoginFailure(ip, username) {
  const now = Date.now();
  const key = `${ip}:${username}`;
  const list = (loginFailTracker.get(key) || []).filter((ts) => now - ts < 120_000);
  list.push(now);
  loginFailTracker.set(key, list);
  return list.length;
}

function clearLoginFailures(ip, username) {
  loginFailTracker.delete(`${ip}:${username}`);
}

function recordCheckoutAttempt(ip) {
  const now = Date.now();
  const list = (checkoutVelocityTracker.get(ip) || []).filter((ts) => now - ts < 60_000);
  list.push(now);
  checkoutVelocityTracker.set(ip, list);
  return list.length;
}

function isIpBlocked(db, ip) {
  const row = db.prepare('SELECT * FROM blocked_ips WHERE ip_address = ?').get(ip);
  if (!row) return null;
  if (new Date(row.expires_at).getTime() <= Date.now()) {
    db.prepare('DELETE FROM blocked_ips WHERE ip_address = ?').run(ip);
    return null;
  }
  return row;
}

function blockIp(db, ip, reason, blockedBy = 'AnomalyEngine', durationMinutes = 30) {
  const now = new Date();
  const expires = new Date(now.getTime() + durationMinutes * 60_000).toISOString();
  db.prepare(`
    INSERT INTO blocked_ips (ip_address, reason, blocked_by, expires_at, created_at)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(ip_address) DO UPDATE SET
      reason = excluded.reason,
      blocked_by = excluded.blocked_by,
      expires_at = excluded.expires_at
  `).run(ip, reason, blockedBy, expires, now.toISOString());
}

function registerSseSubscriber(subscriber) {
  sseSubscribers.add(subscriber);
}

function unregisterSseSubscriber(subscriber) {
  sseSubscribers.delete(subscriber);
}

function broadcastAlertToAdminsAndManagers(alertObj) {
  const payload = `event: security_alert\ndata: ${JSON.stringify(alertObj)}\n\n`;
  for (const sub of sseSubscribers) {
    if (sub.role === 'admin' || sub.role === 'manager') {
      try {
        sub.res.write(payload);
      } catch {
        sseSubscribers.delete(sub);
      }
    }
  }
}

function raiseSecurityAlert(
  db,
  {
    severity = 'HIGH',
    category,
    title,
    description,
    sourceIp = '127.0.0.1',
    actorUsername = 'anonymous',
    endpoint = '',
    payloadSnippet = ''
  }
) {
  const now = new Date().toISOString();
  const alertCode = `ALT-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;

  const info = db
    .prepare(`
      INSERT INTO security_alerts (
        alert_code, severity, category, title, description,
        source_ip, actor_username, endpoint, payload_snippet,
        notify_admin, notify_manager, ack_by_admin, ack_by_manager, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 0, 0, 'OPEN', ?)
    `)
    .run(
      alertCode,
      severity,
      category,
      title,
      description,
      sourceIp,
      actorUsername,
      endpoint,
      String(payloadSnippet || '').slice(0, 200),
      now
    );

  const alertId = Number(info.lastInsertRowid);

  const insertDispatch = db.prepare(`
    INSERT INTO alert_dispatches (alert_id, recipient_role, recipient_channel, recipient_target, status, created_at)
    VALUES (?, ?, ?, ?, 'DELIVERED', ?)
  `);
  insertDispatch.run(alertId, 'admin', 'SSE Live Push + Security Inbox', 'admin@kopisentra.id', now);
  insertDispatch.run(alertId, 'manager', 'SSE Live Push + Security Inbox', 'manager@kopisentra.id', now);

  appendAuditLog(db, {
    actorId: null,
    actorUsername,
    actorRole: 'security-engine',
    action: 'ANOMALY_ALERT_RAISED',
    resource: `alert:${alertCode}`,
    details: `[${severity}] ${category}: ${title} (Notified: Admin & Manager)`,
    ipAddress: sourceIp
  });

  const alertRow = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(alertId);
  broadcastAlertToAdminsAndManagers(alertRow);
  return alertRow;
}

function parseCookies(cookieHeader = '') {
  const result = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      const k = part.slice(0, idx).trim();
      const v = decodeURIComponent(part.slice(idx + 1).trim());
      result[k] = v;
    }
  }
  return result;
}

function createCsrfToken() {
  return randomId('csrf');
}

function resetSecurityTrackers() {
  rateBuckets.clear();
  loginFailTracker.clear();
  checkoutVelocityTracker.clear();
}

module.exports = {
  getClientIp,
  getUserAgentHash,
  inspectString,
  inspectObjectForAttacks,
  checkRateLimit,
  recordLoginFailure,
  clearLoginFailures,
  recordCheckoutAttempt,
  isIpBlocked,
  blockIp,
  registerSseSubscriber,
  unregisterSseSubscriber,
  raiseSecurityAlert,
  parseCookies,
  createCsrfToken,
  resetSecurityTrackers
};
