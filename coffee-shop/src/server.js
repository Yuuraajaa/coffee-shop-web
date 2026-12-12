const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');

const {
  hashPassword,
  verifyPassword,
  encryptText,
  signSessionId,
  verifySignedSessionId,
  maskSensitive,
  randomId
} = require('./crypto');
const { getDb, appendAuditLog, verifyAuditChain, signOrderIntegrity } = require('./db');
const {
  getClientIp,
  getUserAgentHash,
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
  createCsrfToken
} = require('./security');
const {
  createEncryptedBackup,
  verifyBackupFile,
  restoreBackupFile,
  listBackups,
  getEncryptedBackupContent
} = require('./backup');
const { CUSTOM_OPTIONS, EWALLET_PROVIDERS, computeCustomItemPrice } = require('./pricing');

const PUBLIC_DIR = path.join(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

function setSecurityHeaders(res, isApi = true) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
  );
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  }
}

function sendJson(res, statusCode, data) {
  setSecurityHeaders(res, true);
  const body = JSON.stringify(data);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body, 'utf8')
  });
  res.end(body);
}

function readJsonBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Payload terlalu besar'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Format JSON tidak valid'));
      }
    });
    req.on('error', reject);
  });
}

function getAuthenticatedSession(req, db) {
  const cookies = parseCookies(req.headers.cookie || '');
  const signed = cookies.ks_sid;
  if (!signed) return null;
  const sessionId = verifySignedSessionId(signed);
  if (!sessionId) return null;

  const row = db
    .prepare(`
      SELECT s.id AS session_id, s.csrf_token, s.ip_address, s.user_agent_hash, s.expires_at,
             u.id AS user_id, u.username, u.full_name, u.role, u.is_active
      FROM sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.id = ?
    `)
    .get(sessionId);

  if (!row) return null;
  if (new Date(row.expires_at).getTime() <= Date.now() || !row.is_active) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(sessionId);
    return null;
  }
  return row;
}

function requireRole(session, allowedRoles, db, req, res) {
  const ip = getClientIp(req);
  if (!session) {
    raiseSecurityAlert(db, {
      severity: 'HIGH',
      category: 'UNAUTHORIZED_ACCESS',
      title: 'Percobaan Akses Endpoint Terproteksi Tanpa Autentikasi',
      description: `Akses ditolak ke ${req.url} tanpa sesi login yang valid.`,
      sourceIp: ip,
      actorUsername: 'anonymous',
      endpoint: req.url
    });
    sendJson(res, 401, { error: 'Autentikasi diperlukan untuk mengakses fitur ini.' });
    return false;
  }
  if (!allowedRoles.includes(session.role)) {
    raiseSecurityAlert(db, {
      severity: 'HIGH',
      category: 'PRIVILEGE_ESCALATION',
      title: 'Percobaan Eskalasi Hak Akses (RBAC Violation)',
      description: `Akun '${session.username}' (${session.role}) mencoba mengakses ${req.url} yang membutuhkan peran: ${allowedRoles.join(', ')}.`,
      sourceIp: ip,
      actorUsername: session.username,
      endpoint: req.url
    });
    sendJson(res, 403, { error: 'Akses ditolak: peran Anda tidak memiliki izin untuk aksi ini.' });
    return false;
  }
  return true;
}

function verifyCsrfIfLoggedIn(req, session, db, res) {
  if (!session) return true;
  const method = req.method.toUpperCase();
  if (['GET', 'HEAD', 'OPTIONS'].includes(method)) return true;
  const token = req.headers['x-csrf-token'];
  if (!token || token !== session.csrf_token) {
    raiseSecurityAlert(db, {
      severity: 'HIGH',
      category: 'CSRF_VIOLATION',
      title: 'Token CSRF Tidak Valid atau Hilang',
      description: `Permintaan ${method} ${req.url} dari akun '${session.username}' gagal validasi CSRF.`,
      sourceIp: getClientIp(req),
      actorUsername: session.username,
      endpoint: req.url
    });
    sendJson(res, 403, { error: 'Validasi keamanan CSRF gagal. Silakan muat ulang halaman.' });
    return false;
  }
  return true;
}

function sanitizeMenuPayload(body, isUpdate = false) {
  const errors = [];
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  const sku = typeof body.sku === 'string' ? body.sku.trim().toUpperCase() : '';
  const category = typeof body.category === 'string' ? body.category.trim() : '';
  const description = typeof body.description === 'string' ? body.description.trim() : '';
  const origin = typeof body.origin === 'string' && body.origin.trim() ? body.origin.trim() : 'Indonesia Blend';
  const roastLevel = typeof body.roast_level === 'string' && body.roast_level.trim() ? body.roast_level.trim() : 'Medium Roast';
  const imageKey = typeof body.image_key === 'string' && body.image_key.trim() ? body.image_key.trim() : 'espresso';
  const basePrice = Number(body.base_price);
  const stock = Number(body.stock);
  const customizable = body.customizable === false || body.customizable === 0 ? 0 : 1;
  const isActive = body.is_active === false || body.is_active === 0 ? 0 : 1;

  if (!isUpdate || body.name !== undefined) {
    if (name.length < 2 || name.length > 80) errors.push('Nama item harus 2-80 karakter.');
  }
  if (!isUpdate || body.sku !== undefined) {
    if (!/^[A-Z0-9-]{3,24}$/.test(sku)) errors.push('SKU harus alfanumerik/strip 3-24 karakter.');
  }
  if (!isUpdate || body.category !== undefined) {
    if (category.length < 2 || category.length > 50) errors.push('Kategori wajib diisi.');
  }
  if (!isUpdate || body.description !== undefined) {
    if (description.length < 5 || description.length > 300) errors.push('Deskripsi harus 5-300 karakter.');
  }
  if (!isUpdate || body.base_price !== undefined) {
    if (!Number.isInteger(basePrice) || basePrice < 1000 || basePrice > 5000000) {
      errors.push('Harga dasar harus bilangan bulat antara Rp 1.000 - Rp 5.000.000.');
    }
  }
  if (!isUpdate || body.stock !== undefined) {
    if (!Number.isInteger(stock) || stock < 0 || stock > 100000) {
      errors.push('Stok harus bilangan bulat >= 0.');
    }
  }

  return {
    errors,
    data: {
      sku,
      name,
      category,
      description,
      origin,
      roast_level: roastLevel,
      base_price: basePrice,
      stock,
      image_key: imageKey,
      customizable,
      is_active: isActive
    }
  };
}

function serveStatic(req, res, pathname) {
  let cleanPath = pathname === '/' ? '/index.html' : pathname;
  try {
    cleanPath = decodeURIComponent(cleanPath);
  } catch {
    res.writeHead(400);
    res.end('Bad Request');
    return;
  }
  if (cleanPath.includes('..') || cleanPath.includes('\0')) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  const filePath = path.join(PUBLIC_DIR, cleanPath);
  if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404);
    res.end('Not Found');
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  setSecurityHeaders(res, false);
  res.writeHead(200, { 'Content-Type': mime });
  fs.createReadStream(filePath).pipe(res);
}

function createAppServer() {
  const db = getDb();

  const existingBackups = db.prepare('SELECT COUNT(*) AS cnt FROM backup_history').get().cnt;
  if (existingBackups === 0) {
    createEncryptedBackup(db, { triggerType: 'AUTO_INIT', createdBy: 'system', ipAddress: '127.0.0.1' });
  }

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url, 'http://localhost');
    const pathname = reqUrl.pathname;
    const method = req.method.toUpperCase();
    const ip = getClientIp(req);

    const blocked = isIpBlocked(db, ip);
    if (blocked && !pathname.startsWith('/styles.css') && !pathname.startsWith('/app.js')) {
      return sendJson(res, 403, {
        error: `IP Anda (${ip}) diblokir sementara karena aktivitas anomali: ${blocked.reason}`
      });
    }

    if (pathname.startsWith('/api/')) {
      const rl = checkRateLimit(`api:${ip}`, 180, 60_000);
      if (!rl.allowed) {
        if (rl.count === rl.limit + 1) {
          raiseSecurityAlert(db, {
            severity: 'HIGH',
            category: 'RATE_LIMIT_ABUSE',
            title: 'Lonjakan Traffic / Potensi DoS Terdeteksi',
            description: `IP ${ip} melebihi batas ${rl.limit} request/menit ke API.`,
            sourceIp: ip,
            endpoint: pathname
          });
        }
        return sendJson(res, 429, { error: 'Terlalu banyak permintaan. Coba beberapa saat lagi.' });
      }
    }

    const queryObj = Object.fromEntries(reqUrl.searchParams.entries());
    const queryAttack = inspectObjectForAttacks(queryObj);
    if (queryAttack) {
      const session = getAuthenticatedSession(req, db);
      raiseSecurityAlert(db, {
        severity: queryAttack.severity,
        category: queryAttack.type,
        title: `Serangan ${queryAttack.type.replace(/_/g, ' ')} Diblokir (Query)`,
        description: `Terdeteksi payload berbahaya pada query parameter menuju ${pathname}.`,
        sourceIp: ip,
        actorUsername: session ? session.username : 'anonymous',
        endpoint: pathname,
        payloadSnippet: queryAttack.snippet
      });
      return sendJson(res, 400, { error: 'Permintaan ditolak oleh sistem keamanan (karakter berbahaya terdeteksi).' });
    }

    if (!pathname.startsWith('/api/')) {
      return serveStatic(req, res, pathname);
    }

    const session = getAuthenticatedSession(req, db);

    try {
      if (method === 'GET' && pathname === '/api/security/alerts/stream') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        setSecurityHeaders(res, true);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream',
          'Cache-Control': 'no-cache, no-transform',
          Connection: 'keep-alive'
        });
        res.write(`event: connected\ndata: ${JSON.stringify({ role: session.role, username: session.username })}\n\n`);
        const sub = { res, role: session.role, username: session.username, userId: session.user_id };
        registerSseSubscriber(sub);
        const keepAlive = setInterval(() => {
          try {
            res.write(': ping\n\n');
          } catch {
            clearInterval(keepAlive);
          }
        }, 20_000);
        req.on('close', () => {
          clearInterval(keepAlive);
          unregisterSseSubscriber(sub);
        });
        return;
      }

      if (method === 'GET' && pathname === '/api/auth/me') {
        if (!session) {
          return sendJson(res, 200, { authenticated: false, user: null, csrfToken: null });
        }
        return sendJson(res, 200, {
          authenticated: true,
          user: {
            id: session.user_id,
            username: session.username,
            full_name: session.full_name,
            role: session.role
          },
          csrfToken: session.csrf_token
        });
      }

      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const atk = inspectObjectForAttacks(body);
        if (atk) {
          raiseSecurityAlert(db, {
            severity: atk.severity,
            category: atk.type,
            title: `Percobaan ${atk.type.replace(/_/g, ' ')} pada Form Login`,
            description: 'Payload injeksi terdeteksi saat percobaan login.',
            sourceIp: ip,
            actorUsername: String(body.username || 'anonymous').slice(0, 40),
            endpoint: pathname,
            payloadSnippet: atk.snippet
          });
          return sendJson(res, 400, { error: 'Input tidak valid dan telah dicatat oleh sistem keamanan.' });
        }

        const username = String(body.username || '').trim().toLowerCase();
        const password = String(body.password || '');
        if (!username || !password) {
          return sendJson(res, 400, { error: 'Username dan password wajib diisi.' });
        }

        const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username);
        if (user && user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
          raiseSecurityAlert(db, {
            severity: 'HIGH',
            category: 'LOCKED_ACCOUNT_PROBE',
            title: `Percobaan Login ke Akun Terkunci (${username})`,
            description: `Akun '${username}' masih dalam masa penguncian keamanan namun tetap dicoba diakses.`,
            sourceIp: ip,
            actorUsername: username,
            endpoint: pathname
          });
          return sendJson(res, 423, { error: 'Akun terkunci sementara karena percobaan gagal berulang.' });
        }

        if (!user || !user.is_active || !verifyPassword(password, user.password_hash)) {
          const fails = recordLoginFailure(ip, username);
          if (user) {
            const newFails = user.failed_attempts + 1;
            let lockUntil = null;
            if (newFails >= 4) {
              lockUntil = new Date(Date.now() + 5 * 60_000).toISOString();
            }
            db.prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?').run(newFails, lockUntil, user.id);
          }

          if (fails >= 4) {
            raiseSecurityAlert(db, {
              severity: 'CRITICAL',
              category: 'BRUTE_FORCE_LOGIN',
              title: `Serangan Brute Force Terdeteksi pada Akun '${username}'`,
              description: `${fails} kali gagal login beruntun dari IP ${ip} dalam 2 menit. Akun dikunci 5 menit.`,
              sourceIp: ip,
              actorUsername: username,
              endpoint: pathname,
              payloadSnippet: `failed_attempts=${fails}`
            });
          }
          return sendJson(res, 401, { error: 'Username atau password salah.' });
        }

        clearLoginFailures(ip, username);
        db.prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?').run(user.id);

        const sessionId = randomId('sess');
        const csrfToken = createCsrfToken();
        const expiresAt = new Date(Date.now() + 8 * 3600_000).toISOString();
        db.prepare(`
          INSERT INTO sessions (id, user_id, csrf_token, ip_address, user_agent_hash, expires_at, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(sessionId, user.id, csrfToken, ip, getUserAgentHash(req), expiresAt, new Date().toISOString());

        appendAuditLog(db, {
          actorId: user.id,
          actorUsername: user.username,
          actorRole: user.role,
          action: 'USER_LOGIN',
          resource: `user:${user.username}`,
          details: `Login berhasil sebagai ${user.role}.`,
          ipAddress: ip
        });

        const signed = signSessionId(sessionId);
        setSecurityHeaders(res, true);
        res.setHeader(
          'Set-Cookie',
          `ks_sid=${encodeURIComponent(signed)}; HttpOnly; Path=/; SameSite=Strict; Max-Age=28800`
        );
        return sendJson(res, 200, {
          authenticated: true,
          user: {
            id: user.id,
            username: user.username,
            full_name: user.full_name,
            role: user.role
          },
          csrfToken
        });
      }

      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const atk = inspectObjectForAttacks(body);
        if (atk) {
          raiseSecurityAlert(db, {
            severity: atk.severity,
            category: atk.type,
            title: 'Payload Berbahaya pada Registrasi Akun',
            description: 'Percobaan injeksi terdeteksi pada pendaftaran pelanggan.',
            sourceIp: ip,
            endpoint: pathname,
            payloadSnippet: atk.snippet
          });
          return sendJson(res, 400, { error: 'Input mengandung karakter terlarang.' });
        }

        const username = String(body.username || '').trim().toLowerCase();
        const fullName = String(body.full_name || '').trim();
        const email = String(body.email || '').trim();
        const phone = String(body.phone || '').trim();
        const password = String(body.password || '');

        if (!/^[a-z0-9_]{3,24}$/.test(username)) {
          return sendJson(res, 400, { error: 'Username harus 3-24 karakter (huruf kecil, angka, underscore).' });
        }
        if (fullName.length < 2 || password.length < 8) {
          return sendJson(res, 400, { error: 'Nama minimal 2 karakter dan password minimal 8 karakter.' });
        }
        const exists = db.prepare('SELECT id FROM users WHERE username = ?').get(username);
        if (exists) {
          return sendJson(res, 409, { error: 'Username sudah digunakan.' });
        }

        const now = new Date().toISOString();
        const info = db
          .prepare(`
            INSERT INTO users (username, full_name, email_enc, phone_enc, role, password_hash, is_active, created_at)
            VALUES (?, ?, ?, ?, 'customer', ?, 1, ?)
          `)
          .run(
            username,
            fullName,
            encryptText(email, 'user-email'),
            encryptText(phone, 'user-phone'),
            hashPassword(password),
            now
          );

        appendAuditLog(db, {
          actorId: Number(info.lastInsertRowid),
          actorUsername: username,
          actorRole: 'customer',
          action: 'USER_REGISTER',
          resource: `user:${username}`,
          details: 'Registrasi akun pelanggan baru dengan data PII terenkripsi AES-256-GCM.',
          ipAddress: ip
        });

        return sendJson(res, 201, { message: 'Registrasi berhasil! Silakan login.', username });
      }

      if (method === 'POST' && pathname === '/api/auth/logout') {
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        if (session) {
          db.prepare('DELETE FROM sessions WHERE id = ?').run(session.session_id);
          appendAuditLog(db, {
            actorId: session.user_id,
            actorUsername: session.username,
            actorRole: session.role,
            action: 'USER_LOGOUT',
            resource: `user:${session.username}`,
            details: 'Logout pengguna dan penghapusan sesi server.',
            ipAddress: ip
          });
        }
        setSecurityHeaders(res, true);
        res.setHeader('Set-Cookie', 'ks_sid=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0');
        return sendJson(res, 200, { ok: true });
      }

      if (method === 'GET' && pathname === '/api/custom-options') {
        return sendJson(res, 200, {
          options: CUSTOM_OPTIONS,
          ewalletProviders: EWALLET_PROVIDERS
        });
      }

      if (method === 'GET' && pathname === '/api/menu') {
        const includeInactive = reqUrl.searchParams.get('includeInactive') === '1';
        const isPriv = session && ['admin', 'manager', 'cashier'].includes(session.role);
        const category = (reqUrl.searchParams.get('category') || '').trim();
        const q = (reqUrl.searchParams.get('q') || '').trim().toLowerCase();

        let sql = 'SELECT * FROM menu_items WHERE 1=1';
        const params = [];
        if (!(includeInactive && isPriv)) {
          sql += ' AND is_active = 1';
        }
        if (category && category !== 'Semua') {
          sql += ' AND category = ?';
          params.push(category);
        }
        if (q) {
          sql += ' AND (LOWER(name) LIKE ? OR LOWER(description) LIKE ? OR LOWER(origin) LIKE ?)';
          params.push(`%${q}%`, `%${q}%`, `%${q}%`);
        }
        sql += ' ORDER BY id ASC';
        const items = db.prepare(sql).all(...params);
        return sendJson(res, 200, { items });
      }

      if (method === 'POST' && (pathname === '/api/orders/preview' || pathname === '/api/orders/checkout')) {
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const body = await readJsonBody(req);
        const atk = inspectObjectForAttacks(body);
        if (atk) {
          raiseSecurityAlert(db, {
            severity: atk.severity,
            category: atk.type,
            title: `Payload Berbahaya pada ${pathname}`,
            description: 'Percobaan injeksi XSS/SQLi melalui catatan pesanan atau nama pelanggan.',
            sourceIp: ip,
            actorUsername: session ? session.username : 'guest',
            endpoint: pathname,
            payloadSnippet: atk.snippet
          });
          return sendJson(res, 400, { error: 'Data pesanan mengandung karakter berbahaya dan diblokir.' });
        }

        const rawItems = Array.isArray(body.items) ? body.items : [];
        if (rawItems.length === 0) {
          return sendJson(res, 400, { error: 'Keranjang belanja masih kosong.' });
        }

        const validatedLines = [];
        let subtotal = 0;
        let totalQty = 0;
        const stockNeeded = new Map();

        for (const line of rawItems) {
          const itemId = Number(line.itemId);
          const qty = Number(line.quantity);
          if (!Number.isInteger(itemId) || !Number.isInteger(qty) || qty <= 0 || qty > 100) {
            raiseSecurityAlert(db, {
              severity: 'HIGH',
              category: 'PRICE_TAMPERING',
              title: 'Manipulasi Kuantitas / Item ID pada Keranjang',
              description: `Kuantitas tidak wajar (${line.quantity}) atau itemId (${line.itemId}) dikirim ke ${pathname}.`,
              sourceIp: ip,
              actorUsername: session ? session.username : 'guest',
              endpoint: pathname,
              payloadSnippet: JSON.stringify(line).slice(0, 150)
            });
            return sendJson(res, 400, { error: 'Kuantitas atau item keranjang tidak valid.' });
          }

          const dbItem = db.prepare('SELECT * FROM menu_items WHERE id = ? AND is_active = 1').get(itemId);
          if (!dbItem) {
            return sendJson(res, 404, { error: `Item menu #${itemId} tidak ditemukan atau nonaktif.` });
          }

          const { unitPrice, customizationSummary, normalizedCustom } = computeCustomItemPrice(
            dbItem.base_price,
            Boolean(dbItem.customizable),
            line.custom || {}
          );

          if (line.expectedUnitPrice !== undefined && Number(line.expectedUnitPrice) !== unitPrice) {
            raiseSecurityAlert(db, {
              severity: 'HIGH',
              category: 'PRICE_TAMPERING',
              title: 'Percobaan Manipulasi Harga Item Terdeteksi',
              description: `Klien mengirim expectedUnitPrice=${line.expectedUnitPrice}, sedangkan harga server valid adalah ${unitPrice} untuk ${dbItem.name}.`,
              sourceIp: ip,
              actorUsername: session ? session.username : 'guest',
              endpoint: pathname,
              payloadSnippet: `${dbItem.sku}: client=${line.expectedUnitPrice} vs server=${unitPrice}`
            });
            return sendJson(res, 400, { error: 'Integritas harga tidak cocok. Permintaan ditolak.' });
          }

          const prevNeed = stockNeeded.get(dbItem.id) || 0;
          stockNeeded.set(dbItem.id, prevNeed + qty);

          const lineTotal = unitPrice * qty;
          subtotal += lineTotal;
          totalQty += qty;

          validatedLines.push({
            itemId: dbItem.id,
            sku: dbItem.sku,
            name: dbItem.name,
            category: dbItem.category,
            basePrice: dbItem.base_price,
            unitPrice,
            quantity: qty,
            lineTotal,
            customizationSummary,
            custom: normalizedCustom
          });
        }

        for (const [id, needed] of stockNeeded.entries()) {
          const item = db.prepare('SELECT name, stock FROM menu_items WHERE id = ?').get(id);
          if (!item || item.stock < needed) {
            return sendJson(res, 409, {
              error: `Stok '${item ? item.name : id}' tidak mencukupi (tersedia ${item ? item.stock : 0}, diminta ${needed}).`
            });
          }
        }

        const tax = Math.round(subtotal * 0.11);
        const total = subtotal + tax;

        if (pathname === '/api/orders/preview') {
          return sendJson(res, 200, {
            items: validatedLines,
            subtotal,
            tax,
            total,
            totalQty
          });
        }

        const customerName = String(body.customerName || (session ? session.full_name : '')).trim();
        const orderType = ['Dine-In', 'Takeaway', 'Delivery'].includes(body.orderType) ? body.orderType : 'Dine-In';
        const tableOrNote = String(body.tableOrNote || '').trim().slice(0, 100);
        const paymentMethod = body.paymentMethod;

        if (customerName.length < 2 || customerName.length > 80) {
          return sendJson(res, 400, { error: 'Nama pemesan wajib diisi (minimal 2 karakter).' });
        }
        if (!['e-wallet', 'cash'].includes(paymentMethod)) {
          return sendJson(res, 400, { error: 'Metode pembayaran harus e-wallet atau cash.' });
        }

        let paymentProvider = 'CASH';
        let paymentRefEnc = '';
        let paymentRefMasked = '';
        let cashReceived = 0;
        let cashChange = 0;

        if (paymentMethod === 'e-wallet') {
          paymentProvider = String(body.paymentProvider || '').trim();
          if (!EWALLET_PROVIDERS.includes(paymentProvider)) {
            return sendJson(res, 400, { error: 'Provider E-Wallet tidak valid.' });
          }
          const rawAccount = String(body.ewalletAccount || '081200000000').trim();
          const txRef = `${paymentProvider.toUpperCase()}-${Date.now().toString(36).toUpperCase()}-${randomId('').slice(0, 6).toUpperCase()}`;
          paymentRefEnc = encryptText(`${rawAccount}|${txRef}`, 'payment-ref');
          paymentRefMasked = `${maskSensitive(rawAccount)} (${txRef})`;
        } else {
          cashReceived = Number(body.cashReceived);
          if (!Number.isFinite(cashReceived) || cashReceived < 0) {
            raiseSecurityAlert(db, {
              severity: 'HIGH',
              category: 'PRICE_TAMPERING',
              title: 'Nominal Tunai Negatif / Tidak Valid',
              description: `Percobaan checkout cash dengan nominal tidak valid (${body.cashReceived}).`,
              sourceIp: ip,
              actorUsername: session ? session.username : 'guest',
              endpoint: pathname
            });
            return sendJson(res, 400, { error: 'Nominal uang tunai tidak valid.' });
          }
          if (cashReceived < total) {
            return sendJson(res, 400, {
              error: `Uang tunai kurang. Total Rp ${total.toLocaleString('id-ID')}, diterima Rp ${cashReceived.toLocaleString('id-ID')}.`
            });
          }
          cashChange = cashReceived - total;
          paymentRefMasked = `TUNAI-POS-${Date.now().toString(36).toUpperCase()}`;
          paymentRefEnc = encryptText(paymentRefMasked, 'payment-ref');
        }

        const velocity = recordCheckoutAttempt(ip);
        if (velocity >= 5) {
          raiseSecurityAlert(db, {
            severity: 'HIGH',
            category: 'TRANSACTION_VELOCITY_ANOMALY',
            title: 'Anomali Frekuensi Transaksi Tinggi (Velocity Spike)',
            description: `Terdeteksi ${velocity} transaksi dalam 60 detik dari IP ${ip}. Periksa kemungkinan spam/bot.`,
            sourceIp: ip,
            actorUsername: session ? session.username : customerName,
            endpoint: pathname
          });
        }
        if (total >= 2_000_000 || totalQty >= 25) {
          raiseSecurityAlert(db, {
            severity: 'MEDIUM',
            category: 'HIGH_VALUE_ORDER_ANOMALY',
            title: 'Transaksi Nilai Besar / Kuantitas Tidak Biasa',
            description: `Order senilai Rp ${total.toLocaleString('id-ID')} (${totalQty} item) via ${paymentProvider} oleh ${customerName}.`,
            sourceIp: ip,
            actorUsername: session ? session.username : customerName,
            endpoint: pathname
          });
        }

        const now = new Date().toISOString();
        const orderCode = `KS-${new Date().toISOString().slice(2, 10).replace(/-/g, '')}-${randomId('').slice(0, 6).toUpperCase()}`;
        const itemsJson = JSON.stringify(validatedLines);
        const integritySig = signOrderIntegrity({
          order_code: orderCode,
          items_json: itemsJson,
          total,
          payment_method: paymentMethod,
          payment_provider: paymentProvider,
          created_at: now
        });

        let createdOrderId;
        db.exec('BEGIN IMMEDIATE;');
        try {
          const decStmt = db.prepare('UPDATE menu_items SET stock = stock - ?, updated_at = ? WHERE id = ? AND stock >= ?');
          for (const [id, needed] of stockNeeded.entries()) {
            const upd = decStmt.run(needed, now, id, needed);
            if (upd.changes === 0) {
              throw new Error(`Stok item #${id} habis saat transaksi diproses.`);
            }
          }

          const ins = db
            .prepare(`
              INSERT INTO orders (
                order_code, user_id, customer_name, order_type, table_or_note,
                items_json, subtotal, tax, total, payment_method, payment_provider,
                payment_ref_enc, payment_ref_masked, cash_received, cash_change,
                payment_status, order_status, integrity_sig, created_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PAID', 'PREPARING', ?, ?)
            `)
            .run(
              orderCode,
              session ? session.user_id : null,
              customerName,
              orderType,
              tableOrNote,
              itemsJson,
              subtotal,
              tax,
              total,
              paymentMethod,
              paymentProvider,
              paymentRefEnc,
              paymentRefMasked,
              cashReceived,
              cashChange,
              integritySig,
              now
            );
          createdOrderId = Number(ins.lastInsertRowid);
          db.exec('COMMIT;');
        } catch (err) {
          db.exec('ROLLBACK;');
          return sendJson(res, 409, { error: err.message });
        }

        appendAuditLog(db, {
          actorId: session ? session.user_id : null,
          actorUsername: session ? session.username : `guest:${customerName}`,
          actorRole: session ? session.role : 'guest',
          action: 'ORDER_CHECKOUT',
          resource: `order:${orderCode}`,
          details: `Checkout ${paymentMethod.toUpperCase()} (${paymentProvider}) total Rp ${total.toLocaleString('id-ID')}.`,
          ipAddress: ip
        });

        const orderRow = db.prepare('SELECT id, order_code, customer_name, order_type, table_or_note, items_json, subtotal, tax, total, payment_method, payment_provider, payment_ref_masked, cash_received, cash_change, payment_status, order_status, integrity_sig, created_at FROM orders WHERE id = ?').get(createdOrderId);
        return sendJson(res, 201, {
          order: {
            ...orderRow,
            items: validatedLines
          }
        });
      }

      if (method === 'GET' && pathname === '/api/orders') {
        if (session && ['admin', 'manager', 'cashier'].includes(session.role)) {
          const rows = db
            .prepare(`
              SELECT id, order_code, customer_name, order_type, table_or_note, items_json,
                     subtotal, tax, total, payment_method, payment_provider, payment_ref_masked,
                     cash_received, cash_change, payment_status, order_status, integrity_sig, created_at
              FROM orders ORDER BY id DESC LIMIT 60
            `)
            .all();
          return sendJson(res, 200, {
            orders: rows.map((r) => ({ ...r, items: JSON.parse(r.items_json) }))
          });
        }
        if (session) {
          const rows = db
            .prepare(`
              SELECT id, order_code, customer_name, order_type, table_or_note, items_json,
                     subtotal, tax, total, payment_method, payment_provider, payment_ref_masked,
                     cash_received, cash_change, payment_status, order_status, integrity_sig, created_at
              FROM orders WHERE user_id = ? ORDER BY id DESC LIMIT 30
            `)
            .all(session.user_id);
          return sendJson(res, 200, {
            orders: rows.map((r) => ({ ...r, items: JSON.parse(r.items_json) }))
          });
        }
        return sendJson(res, 200, { orders: [] });
      }

      const orderStatusMatch = pathname.match(/^\/api\/orders\/(\d+)\/status$/);
      if (method === 'PATCH' && orderStatusMatch) {
        if (!requireRole(session, ['admin', 'manager', 'cashier'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const orderId = Number(orderStatusMatch[1]);
        const body = await readJsonBody(req);
        if (!['PREPARING', 'READY', 'COMPLETED'].includes(body.order_status)) {
          return sendJson(res, 400, { error: 'Status pesanan tidak valid.' });
        }
        const upd = db.prepare('UPDATE orders SET order_status = ? WHERE id = ?').run(body.order_status, orderId);
        if (upd.changes === 0) return sendJson(res, 404, { error: 'Order tidak ditemukan.' });
        appendAuditLog(db, {
          actorId: session.user_id,
          actorUsername: session.username,
          actorRole: session.role,
          action: 'ORDER_STATUS_UPDATED',
          resource: `order:#${orderId}`,
          details: `Status diubah menjadi ${body.order_status}`,
          ipAddress: ip
        });
        return sendJson(res, 200, { ok: true, order_status: body.order_status });
      }

      if (method === 'POST' && pathname === '/api/admin/items') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const body = await readJsonBody(req);
        const atk = inspectObjectForAttacks(body);
        if (atk) {
          raiseSecurityAlert(db, {
            severity: atk.severity,
            category: atk.type,
            title: 'Payload Berbahaya pada Manage Item (Create)',
            description: 'Terdeteksi karakter injeksi saat membuat item menu.',
            sourceIp: ip,
            actorUsername: session.username,
            endpoint: pathname,
            payloadSnippet: atk.snippet
          });
          return sendJson(res, 400, { error: 'Input mengandung pola berbahaya.' });
        }

        const { errors, data } = sanitizeMenuPayload(body, false);
        if (errors.length > 0) return sendJson(res, 400, { error: errors.join(' ') });

        const dup = db.prepare('SELECT id FROM menu_items WHERE sku = ?').get(data.sku);
        if (dup) return sendJson(res, 409, { error: `SKU ${data.sku} sudah digunakan.` });

        const now = new Date().toISOString();
        const info = db
          .prepare(`
            INSERT INTO menu_items (
              sku, name, category, description, origin, roast_level,
              base_price, stock, image_key, customizable, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `)
          .run(
            data.sku,
            data.name,
            data.category,
            data.description,
            data.origin,
            data.roast_level,
            data.base_price,
            data.stock,
            data.image_key,
            data.customizable,
            data.is_active,
            now,
            now
          );

        appendAuditLog(db, {
          actorId: session.user_id,
          actorUsername: session.username,
          actorRole: session.role,
          action: 'MENU_ITEM_CREATED',
          resource: `item:${data.sku}`,
          details: `Menambahkan item '${data.name}' (Rp ${data.base_price}, stok ${data.stock}).`,
          ipAddress: ip
        });

        const item = db.prepare('SELECT * FROM menu_items WHERE id = ?').get(Number(info.lastInsertRowid));
        return sendJson(res, 201, { item });
      }

      const itemMatch = pathname.match(/^\/api\/admin\/items\/(\d+)$/);
      if (method === 'PUT' && itemMatch) {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const itemId = Number(itemMatch[1]);
        const existing = db.prepare('SELECT * FROM menu_items WHERE id = ?').get(itemId);
        if (!existing) return sendJson(res, 404, { error: 'Item menu tidak ditemukan.' });

        const body = await readJsonBody(req);
        const atk = inspectObjectForAttacks(body);
        if (atk) {
          raiseSecurityAlert(db, {
            severity: atk.severity,
            category: atk.type,
            title: 'Payload Berbahaya pada Manage Item (Update)',
            description: 'Terdeteksi karakter injeksi saat mengubah item menu.',
            sourceIp: ip,
            actorUsername: session.username,
            endpoint: pathname,
            payloadSnippet: atk.snippet
          });
          return sendJson(res, 400, { error: 'Input mengandung pola berbahaya.' });
        }

        const merged = {
          sku: body.sku !== undefined ? body.sku : existing.sku,
          name: body.name !== undefined ? body.name : existing.name,
          category: body.category !== undefined ? body.category : existing.category,
          description: body.description !== undefined ? body.description : existing.description,
          origin: body.origin !== undefined ? body.origin : existing.origin,
          roast_level: body.roast_level !== undefined ? body.roast_level : existing.roast_level,
          base_price: body.base_price !== undefined ? body.base_price : existing.base_price,
          stock: body.stock !== undefined ? body.stock : existing.stock,
          image_key: body.image_key !== undefined ? body.image_key : existing.image_key,
          customizable: body.customizable !== undefined ? body.customizable : existing.customizable,
          is_active: body.is_active !== undefined ? body.is_active : existing.is_active
        };

        const { errors, data } = sanitizeMenuPayload(merged, true);
        if (errors.length > 0) return sendJson(res, 400, { error: errors.join(' ') });

        if (data.base_price < existing.base_price * 0.5) {
          raiseSecurityAlert(db, {
            severity: 'HIGH',
            category: 'PRICE_DROP_ANOMALY',
            title: `Penurunan Harga Drastis (>50%) pada ${existing.name}`,
            description: `Oleh ${session.username}: harga diubah dari Rp ${existing.base_price.toLocaleString('id-ID')} menjadi Rp ${data.base_price.toLocaleString('id-ID')}.`,
            sourceIp: ip,
            actorUsername: session.username,
            endpoint: pathname
          });
        }
        if (existing.stock >= 20 && data.stock <= existing.stock * 0.2) {
          raiseSecurityAlert(db, {
            severity: 'MEDIUM',
            category: 'INVENTORY_WIPE_ANOMALY',
            title: `Pengurangan Stok Drastis (>80%) pada ${existing.name}`,
            description: `Oleh ${session.username}: stok berubah dari ${existing.stock} menjadi ${data.stock}.`,
            sourceIp: ip,
            actorUsername: session.username,
            endpoint: pathname
          });
        }

        const now = new Date().toISOString();
        db.prepare(`
          UPDATE menu_items
          SET sku = ?, name = ?, category = ?, description = ?, origin = ?, roast_level = ?,
              base_price = ?, stock = ?, image_key = ?, customizable = ?, is_active = ?, updated_at = ?
          WHERE id = ?
        `).run(
          data.sku,
          data.name,
          data.category,
          data.description,
          data.origin,
          data.roast_level,
          data.base_price,
          data.stock,
          data.image_key,
          data.customizable,
          data.is_active,
          now,
          itemId
        );

        appendAuditLog(db, {
          actorId: session.user_id,
          actorUsername: session.username,
          actorRole: session.role,
          action: 'MENU_ITEM_UPDATED',
          resource: `item:${data.sku}`,
          details: `Update '${data.name}': harga Rp ${data.base_price}, stok ${data.stock}, aktif=${data.is_active}.`,
          ipAddress: ip
        });

        const updated = db.prepare('SELECT * FROM menu_items WHERE id = ?').get(itemId);
        return sendJson(res, 200, { item: updated });
      }

      if (method === 'DELETE' && itemMatch) {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const itemId = Number(itemMatch[1]);
        const existing = db.prepare('SELECT * FROM menu_items WHERE id = ?').get(itemId);
        if (!existing) return sendJson(res, 404, { error: 'Item menu tidak ditemukan.' });

        db.prepare('DELETE FROM menu_items WHERE id = ?').run(itemId);

        if (existing.stock > 0) {
          raiseSecurityAlert(db, {
            severity: 'MEDIUM',
            category: 'ITEM_DELETED_WITH_STOCK',
            title: `Penghapusan Item Aktif Masih Berstok (${existing.name})`,
            description: `${session.username} menghapus item ${existing.sku} yang masih memiliki stok ${existing.stock}.`,
            sourceIp: ip,
            actorUsername: session.username,
            endpoint: pathname
          });
        }

        appendAuditLog(db, {
          actorId: session.user_id,
          actorUsername: session.username,
          actorRole: session.role,
          action: 'MENU_ITEM_DELETED',
          resource: `item:${existing.sku}`,
          details: `Menghapus item '${existing.name}'.`,
          ipAddress: ip
        });

        return sendJson(res, 200, { ok: true, deletedId: itemId });
      }

      if (method === 'GET' && pathname === '/api/security/overview') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        const openAlerts = db.prepare("SELECT COUNT(*) AS cnt FROM security_alerts WHERE status != 'RESOLVED'").get().cnt;
        const criticalAlerts = db.prepare("SELECT COUNT(*) AS cnt FROM security_alerts WHERE severity = 'CRITICAL' AND status != 'RESOLVED'").get().cnt;
        const blockedIps = db.prepare('SELECT * FROM blocked_ips ORDER BY created_at DESC').all();
        const auditStatus = verifyAuditChain(db);
        const backupsCount = db.prepare('SELECT COUNT(*) AS cnt FROM backup_history').get().cnt;
        const latestBackup = db.prepare('SELECT * FROM backup_history ORDER BY id DESC LIMIT 1').get();
        const orderCount = db.prepare('SELECT COUNT(*) AS cnt FROM orders').get().cnt;
        const revenueRow = db.prepare('SELECT COALESCE(SUM(total), 0) AS total_rev FROM orders').get();

        return sendJson(res, 200, {
          openAlerts,
          criticalAlerts,
          blockedIps,
          auditStatus,
          backupsCount,
          latestBackup,
          orderCount,
          totalRevenue: revenueRow.total_rev,
          encryptionStandard: 'AES-256-GCM + scrypt + HMAC-SHA256'
        });
      }

      if (method === 'GET' && pathname === '/api/security/alerts') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        const alerts = db.prepare('SELECT * FROM security_alerts ORDER BY id DESC LIMIT 100').all();
        const dispatches = db.prepare('SELECT * FROM alert_dispatches ORDER BY id DESC LIMIT 200').all();
        const dispatchMap = new Map();
        for (const d of dispatches) {
          if (!dispatchMap.has(d.alert_id)) dispatchMap.set(d.alert_id, []);
          dispatchMap.get(d.alert_id).push(d);
        }
        return sendJson(res, 200, {
          alerts: alerts.map((a) => ({
            ...a,
            dispatches: dispatchMap.get(a.id) || []
          }))
        });
      }

      const alertAckMatch = pathname.match(/^\/api\/security\/alerts\/(\d+)\/ack$/);
      if (method === 'POST' && alertAckMatch) {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const alertId = Number(alertAckMatch[1]);
        const body = await readJsonBody(req);
        const alert = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(alertId);
        if (!alert) return sendJson(res, 404, { error: 'Alert tidak ditemukan.' });

        const now = new Date().toISOString();
        const newStatus = ['INVESTIGATING', 'RESOLVED'].includes(body.status) ? body.status : 'RESOLVED';

        if (session.role === 'admin') {
          db.prepare('UPDATE security_alerts SET ack_by_admin = 1, ack_admin_at = ?, status = ? WHERE id = ?').run(now, newStatus, alertId);
        } else if (session.role === 'manager') {
          db.prepare('UPDATE security_alerts SET ack_by_manager = 1, ack_manager_at = ?, status = ? WHERE id = ?').run(now, newStatus, alertId);
        }

        appendAuditLog(db, {
          actorId: session.user_id,
          actorUsername: session.username,
          actorRole: session.role,
          action: 'ALERT_ACKNOWLEDGED',
          resource: `alert:${alert.alert_code}`,
          details: `Alert dikonfirmasi oleh ${session.role} (${session.username}) dengan status ${newStatus}.`,
          ipAddress: ip
        });

        const updated = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(alertId);
        return sendJson(res, 200, { alert: updated });
      }

      if (method === 'POST' && pathname === '/api/security/block-ip') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const body = await readJsonBody(req);
        const targetIp = String(body.ip_address || '').trim();
        const reason = String(body.reason || 'Diblokir oleh Admin/Manager akibat anomali').trim();
        if (!targetIp || targetIp === '127.0.0.1' || targetIp === '::1') {
          return sendJson(res, 400, { error: 'IP target tidak valid atau merupakan localhost.' });
        }
        blockIp(db, targetIp, reason, session.username, 60);
        appendAuditLog(db, {
          actorId: session.user_id,
          actorUsername: session.username,
          actorRole: session.role,
          action: 'IP_BLOCKED',
          resource: `ip:${targetIp}`,
          details: reason,
          ipAddress: ip
        });
        return sendJson(res, 200, { ok: true, ip_address: targetIp });
      }

      if (method === 'DELETE' && pathname === '/api/security/block-ip') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const targetIp = (reqUrl.searchParams.get('ip') || '').trim();
        db.prepare('DELETE FROM blocked_ips WHERE ip_address = ?').run(targetIp);
        appendAuditLog(db, {
          actorId: session.user_id,
          actorUsername: session.username,
          actorRole: session.role,
          action: 'IP_UNBLOCKED',
          resource: `ip:${targetIp}`,
          details: `Blokir IP ${targetIp} dibuka oleh ${session.username}.`,
          ipAddress: ip
        });
        return sendJson(res, 200, { ok: true });
      }

      if (method === 'GET' && pathname === '/api/security/audit-logs') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        const chainStatus = verifyAuditChain(db);
        const logs = db.prepare('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100').all();
        return sendJson(res, 200, { chainStatus, logs });
      }

      if (method === 'POST' && pathname === '/api/security/simulate-anomaly') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const body = await readJsonBody(req);
        const kind = body.kind || 'INTRUSION';
        const alert = raiseSecurityAlert(db, {
          severity: kind === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
          category: 'SIMULATED_ANOMALY_TEST',
          title: 'Uji Sistem Peringatan Dini Anomali (Admin & Manager)',
          description: `Simulasi deteksi anomali dipicu oleh ${session.username} (${session.role}) untuk memverifikasi alert real-time ke Admin dan Manager.`,
          sourceIp: ip,
          actorUsername: session.username,
          endpoint: pathname,
          payloadSnippet: `trigger=${kind}`
        });
        return sendJson(res, 201, { alert });
      }

      if (method === 'GET' && pathname === '/api/backups') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        return sendJson(res, 200, { backups: listBackups(db) });
      }

      if (method === 'POST' && pathname === '/api/backups') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const result = createEncryptedBackup(db, {
          triggerType: 'MANUAL',
          createdBy: session.username,
          ipAddress: ip
        });
        return sendJson(res, 201, { backup: result });
      }

      if (method === 'POST' && pathname === '/api/backups/verify') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const body = await readJsonBody(req);
        const result = verifyBackupFile(db, body.filename, {
          actorUsername: session.username,
          ipAddress: ip
        });
        return sendJson(res, result.valid ? 200 : 409, result);
      }

      if (method === 'POST' && pathname === '/api/backups/restore') {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        if (!verifyCsrfIfLoggedIn(req, session, db, res)) return;
        const body = await readJsonBody(req);
        const result = restoreBackupFile(db, body.filename, {
          actorUsername: session.username,
          actorRole: session.role,
          ipAddress: ip
        });
        return sendJson(res, 200, { ok: true, ...result });
      }

      const dlMatch = pathname.match(/^\/api\/backups\/download\/([^/]+)$/);
      if (method === 'GET' && dlMatch) {
        if (!requireRole(session, ['admin', 'manager'], db, req, res)) return;
        const { filename, content } = getEncryptedBackupContent(decodeURIComponent(dlMatch[1]));
        appendAuditLog(db, {
          actorId: session.user_id,
          actorUsername: session.username,
          actorRole: session.role,
          action: 'BACKUP_DOWNLOADED',
          resource: `backup:${filename}`,
          details: 'Download file backup terenkripsi AES-256-GCM.',
          ipAddress: ip
        });
        setSecurityHeaders(res, true);
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': `attachment; filename="${filename}"`
        });
        res.end(content);
        return;
      }

      return sendJson(res, 404, { error: 'Endpoint API tidak ditemukan.' });
    } catch (err) {
      return sendJson(res, 500, { error: err.message || 'Terjadi kesalahan internal server.' });
    }
  });

  const autoBackupTimer = setInterval(() => {
    try {
      createEncryptedBackup(db, { triggerType: 'SCHEDULED', createdBy: 'auto-scheduler', ipAddress: '127.0.0.1' });
    } catch {
      // ignore scheduler error on shutdown
    }
  }, 15 * 60_000);
  autoBackupTimer.unref();

  return server;
}

function startServer(port = Number(process.env.PORT || 3000), host = process.env.HOST || '0.0.0.0') {
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`Kopi Sentra server running at http://${host}:${server.address().port}`);
  });
  return server;
}

if (require.main === module) {
  startServer();
}

module.exports = { createAppServer, startServer };
