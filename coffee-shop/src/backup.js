const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { encryptBackupBuffer, decryptBackupBuffer, sha256 } = require('./crypto');
const { appendAuditLog } = require('./db');
const { raiseSecurityAlert } = require('./security');

function getBackupDir() {
  const dir = process.env.COFFEE_BACKUP_DIR || path.join(__dirname, '..', 'backups');
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function sanitizeBackupFilename(filename) {
  const base = path.basename(String(filename || ''));
  if (!/^[a-zA-Z0-9._-]+\.ksbak\.enc\.json$/.test(base)) {
    throw new Error('Nama file backup tidak valid');
  }
  return base;
}

function collectDatabaseSnapshot(db) {
  return {
    schemaVersion: 1,
    exportedAt: new Date().toISOString(),
    tables: {
      users: db.prepare('SELECT * FROM users ORDER BY id ASC').all(),
      menu_items: db.prepare('SELECT * FROM menu_items ORDER BY id ASC').all(),
      orders: db.prepare('SELECT * FROM orders ORDER BY id ASC').all(),
      audit_logs: db.prepare('SELECT * FROM audit_logs ORDER BY id ASC').all(),
      security_alerts: db.prepare('SELECT * FROM security_alerts ORDER BY id ASC').all(),
      alert_dispatches: db.prepare('SELECT * FROM alert_dispatches ORDER BY id ASC').all(),
      blocked_ips: db.prepare('SELECT * FROM blocked_ips').all()
    }
  };
}

function createEncryptedBackup(db, { triggerType = 'MANUAL', createdBy = 'system', ipAddress = '127.0.0.1' } = {}) {
  const backupDir = getBackupDir();
  const now = new Date();
  const stamp = now.toISOString().replace(/[:.]/g, '-');
  const filename = `kopisentra-${triggerType.toLowerCase()}-${stamp}.ksbak.enc.json`;
  const filePath = path.join(backupDir, filename);

  const snapshot = collectDatabaseSnapshot(db);
  const rawJson = Buffer.from(JSON.stringify(snapshot), 'utf8');
  const compressed = zlib.gzipSync(rawJson);

  const metadata = {
    format: 'KopiSentra-Encrypted-Backup-v1',
    cipher: 'AES-256-GCM + HMAC-SHA256 + GZIP',
    triggerType,
    createdBy,
    createdAt: now.toISOString(),
    plainBytes: rawJson.length,
    compressedBytes: compressed.length,
    plainSha256: sha256(rawJson)
  };
  const metadataStr = JSON.stringify(metadata);
  const encrypted = encryptBackupBuffer(compressed, metadataStr);

  const filePayload = JSON.stringify({
    metadata,
    metadataStr,
    envelope: encrypted
  }, null, 2);

  fs.writeFileSync(filePath, filePayload, { mode: 0o600 });
  const fileHash = sha256(Buffer.from(filePayload, 'utf8'));
  const sizeBytes = Buffer.byteLength(filePayload, 'utf8');

  db.prepare(`
    INSERT INTO backup_history (filename, sha256, size_bytes, trigger_type, created_by, verified_status, created_at)
    VALUES (?, ?, ?, ?, ?, 'VERIFIED', ?)
  `).run(filename, fileHash, sizeBytes, triggerType, createdBy, now.toISOString());

  appendAuditLog(db, {
    actorId: null,
    actorUsername: createdBy,
    actorRole: 'security-backup',
    action: 'BACKUP_CREATED',
    resource: `backup:${filename}`,
    details: `Backup terenkripsi AES-256-GCM dibuat (${triggerType}, ${sizeBytes} bytes, sha256=${fileHash.slice(0, 16)}...)`,
    ipAddress
  });

  return {
    filename,
    sha256: fileHash,
    sizeBytes,
    triggerType,
    createdBy,
    createdAt: now.toISOString(),
    counts: {
      users: snapshot.tables.users.length,
      menu_items: snapshot.tables.menu_items.length,
      orders: snapshot.tables.orders.length,
      audit_logs: snapshot.tables.audit_logs.length,
      security_alerts: snapshot.tables.security_alerts.length
    }
  };
}

function verifyBackupFile(db, filename, { actorUsername = 'system', ipAddress = '127.0.0.1' } = {}) {
  const safeName = sanitizeBackupFilename(filename);
  const filePath = path.join(getBackupDir(), safeName);
  if (!fs.existsSync(filePath)) {
    throw new Error('File backup tidak ditemukan');
  }
  const rawFile = fs.readFileSync(filePath, 'utf8');
  const currentSha256 = sha256(Buffer.from(rawFile, 'utf8'));
  const historyRow = db.prepare('SELECT * FROM backup_history WHERE filename = ?').get(safeName);

  try {
    const parsed = JSON.parse(rawFile);
    if (historyRow && historyRow.sha256 !== currentSha256) {
      throw new Error('Checksum SHA-256 file backup berubah (terdeteksi modifikasi eksternal)');
    }
    const decryptedCompressed = decryptBackupBuffer(parsed.envelope, parsed.metadataStr);
    const plainBuffer = zlib.gunzipSync(decryptedCompressed);
    const actualPlainSha = sha256(plainBuffer);
    if (actualPlainSha !== parsed.metadata.plainSha256) {
      throw new Error('Hash plaintext snapshot tidak cocok');
    }
    const snapshot = JSON.parse(plainBuffer.toString('utf8'));
    if (historyRow) {
      db.prepare("UPDATE backup_history SET verified_status = 'VERIFIED' WHERE filename = ?").run(safeName);
    }
    return {
      valid: true,
      filename: safeName,
      sha256: currentSha256,
      metadata: parsed.metadata,
      counts: {
        users: snapshot.tables.users.length,
        menu_items: snapshot.tables.menu_items.length,
        orders: snapshot.tables.orders.length,
        audit_logs: snapshot.tables.audit_logs.length,
        security_alerts: snapshot.tables.security_alerts.length
      },
      snapshot
    };
  } catch (err) {
    if (historyRow) {
      db.prepare("UPDATE backup_history SET verified_status = 'TAMPERED' WHERE filename = ?").run(safeName);
    }
    raiseSecurityAlert(db, {
      severity: 'CRITICAL',
      category: 'BACKUP_TAMPERING',
      title: 'Integritas Backup Gagal / Terindikasi Manipulasi',
      description: `Verifikasi backup ${safeName} gagal: ${err.message}`,
      sourceIp: ipAddress,
      actorUsername,
      endpoint: '/api/backups/verify',
      payloadSnippet: safeName
    });
    return {
      valid: false,
      filename: safeName,
      error: err.message
    };
  }
}

function restoreBackupFile(db, filename, { actorUsername = 'admin', actorRole = 'admin', ipAddress = '127.0.0.1' } = {}) {
  const verification = verifyBackupFile(db, filename, { actorUsername, ipAddress });
  if (!verification.valid) {
    throw new Error(`Restore dibatalkan karena backup tidak valid: ${verification.error}`);
  }

  const safety = createEncryptedBackup(db, {
    triggerType: 'PRE_RESTORE',
    createdBy: actorUsername,
    ipAddress
  });

  const t = verification.snapshot.tables;
  db.exec('PRAGMA foreign_keys = OFF;');
  db.exec('BEGIN IMMEDIATE;');
  try {
    db.exec('DELETE FROM alert_dispatches;');
    db.exec('DELETE FROM security_alerts;');
    db.exec('DELETE FROM audit_logs;');
    db.exec('DELETE FROM orders;');
    db.exec('DELETE FROM menu_items;');
    db.exec('DELETE FROM blocked_ips;');
    db.exec('DELETE FROM users;');

    const insUser = db.prepare(`
      INSERT INTO users (id, username, full_name, email_enc, phone_enc, role, password_hash, is_active, failed_attempts, locked_until, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const u of t.users) {
      insUser.run(u.id, u.username, u.full_name, u.email_enc, u.phone_enc, u.role, u.password_hash, u.is_active, u.failed_attempts, u.locked_until, u.created_at);
    }

    const insMenu = db.prepare(`
      INSERT INTO menu_items (id, sku, name, category, description, origin, roast_level, base_price, stock, image_key, customizable, is_active, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const m of t.menu_items) {
      insMenu.run(m.id, m.sku, m.name, m.category, m.description, m.origin, m.roast_level, m.base_price, m.stock, m.image_key, m.customizable, m.is_active, m.created_at, m.updated_at);
    }

    const insOrder = db.prepare(`
      INSERT INTO orders (id, order_code, user_id, customer_name, order_type, table_or_note, items_json, subtotal, tax, total, payment_method, payment_provider, payment_ref_enc, payment_ref_masked, cash_received, cash_change, payment_status, order_status, integrity_sig, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const o of t.orders) {
      insOrder.run(o.id, o.order_code, o.user_id, o.customer_name, o.order_type, o.table_or_note, o.items_json, o.subtotal, o.tax, o.total, o.payment_method, o.payment_provider, o.payment_ref_enc, o.payment_ref_masked, o.cash_received, o.cash_change, o.payment_status, o.order_status, o.integrity_sig, o.created_at);
    }

    const insAudit = db.prepare(`
      INSERT INTO audit_logs (id, actor_id, actor_username, actor_role, action, resource, details, ip_address, prev_hash, entry_hash, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const a of t.audit_logs) {
      insAudit.run(a.id, a.actor_id, a.actor_username, a.actor_role, a.action, a.resource, a.details, a.ip_address, a.prev_hash, a.entry_hash, a.created_at);
    }

    const insAlert = db.prepare(`
      INSERT INTO security_alerts (id, alert_code, severity, category, title, description, source_ip, actor_username, endpoint, payload_snippet, notify_admin, notify_manager, ack_by_admin, ack_by_manager, ack_admin_at, ack_manager_at, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const al of t.security_alerts) {
      insAlert.run(al.id, al.alert_code, al.severity, al.category, al.title, al.description, al.source_ip, al.actor_username, al.endpoint, al.payload_snippet, al.notify_admin, al.notify_manager, al.ack_by_admin, al.ack_by_manager, al.ack_admin_at, al.ack_manager_at, al.status, al.created_at);
    }

    const insDispatch = db.prepare(`
      INSERT INTO alert_dispatches (id, alert_id, recipient_role, recipient_channel, recipient_target, status, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `);
    for (const d of t.alert_dispatches || []) {
      insDispatch.run(d.id, d.alert_id, d.recipient_role, d.recipient_channel, d.recipient_target, d.status, d.created_at);
    }

    const insBlocked = db.prepare(`
      INSERT INTO blocked_ips (ip_address, reason, blocked_by, expires_at, created_at)
      VALUES (?, ?, ?, ?, ?)
    `);
    for (const b of t.blocked_ips || []) {
      insBlocked.run(b.ip_address, b.reason, b.blocked_by, b.expires_at, b.created_at);
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    db.exec('PRAGMA foreign_keys = ON;');
    throw err;
  }
  db.exec('PRAGMA foreign_keys = ON;');

  appendAuditLog(db, {
    actorId: null,
    actorUsername,
    actorRole,
    action: 'BACKUP_RESTORED',
    resource: `backup:${filename}`,
    details: `Database dipulihkan dari backup terenkripsi ${filename}. Safety snapshot: ${safety.filename}`,
    ipAddress
  });

  return {
    restoredFrom: filename,
    safetySnapshot: safety.filename,
    counts: verification.counts
  };
}

function listBackups(db) {
  const backupDir = getBackupDir();
  const rows = db.prepare('SELECT * FROM backup_history ORDER BY id DESC').all();
  return rows.map((r) => ({
    ...r,
    existsOnDisk: fs.existsSync(path.join(backupDir, r.filename))
  }));
}

function getEncryptedBackupContent(filename) {
  const safeName = sanitizeBackupFilename(filename);
  const filePath = path.join(getBackupDir(), safeName);
  if (!fs.existsSync(filePath)) {
    throw new Error('File backup tidak ditemukan');
  }
  return {
    filename: safeName,
    content: fs.readFileSync(filePath, 'utf8')
  };
}

module.exports = {
  getBackupDir,
  createEncryptedBackup,
  verifyBackupFile,
  restoreBackupFile,
  listBackups,
  getEncryptedBackupContent
};
