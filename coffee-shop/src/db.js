const { DatabaseSync } = require('node:sqlite');
const fs = require('node:fs');
const path = require('node:path');
const { hashPassword, encryptText, sha256, hmacSha256, DATA_DIR } = require('./crypto');

let dbInstance = null;

function getDbPath() {
  return process.env.COFFEE_DB_PATH || path.join(DATA_DIR, 'coffee_shop.db');
}

function getDb() {
  if (dbInstance) return dbInstance;
  const dbPath = getDbPath();
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  dbInstance = new DatabaseSync(dbPath);
  dbInstance.exec('PRAGMA journal_mode = WAL;');
  dbInstance.exec('PRAGMA foreign_keys = ON;');
  initSchema(dbInstance);
  seedDefaults(dbInstance);
  return dbInstance;
}

function closeDb() {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

function initSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      full_name TEXT NOT NULL,
      email_enc TEXT NOT NULL DEFAULT '',
      phone_enc TEXT NOT NULL DEFAULT '',
      role TEXT NOT NULL CHECK(role IN ('admin','manager','cashier','customer')),
      password_hash TEXT NOT NULL,
      is_active INTEGER NOT NULL DEFAULT 1,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until TEXT,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      csrf_token TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      user_agent_hash TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS menu_items (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      sku TEXT UNIQUE NOT NULL,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      description TEXT NOT NULL,
      origin TEXT NOT NULL DEFAULT 'Indonesia Blend',
      roast_level TEXT NOT NULL DEFAULT 'Medium Roast',
      base_price INTEGER NOT NULL CHECK(base_price >= 0),
      stock INTEGER NOT NULL DEFAULT 0 CHECK(stock >= 0),
      image_key TEXT NOT NULL DEFAULT 'espresso',
      customizable INTEGER NOT NULL DEFAULT 1,
      is_active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS orders (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_code TEXT UNIQUE NOT NULL,
      user_id INTEGER,
      customer_name TEXT NOT NULL,
      order_type TEXT NOT NULL CHECK(order_type IN ('Dine-In','Takeaway','Delivery')),
      table_or_note TEXT NOT NULL DEFAULT '',
      items_json TEXT NOT NULL,
      subtotal INTEGER NOT NULL,
      tax INTEGER NOT NULL,
      total INTEGER NOT NULL,
      payment_method TEXT NOT NULL CHECK(payment_method IN ('e-wallet','cash')),
      payment_provider TEXT NOT NULL,
      payment_ref_enc TEXT NOT NULL DEFAULT '',
      payment_ref_masked TEXT NOT NULL DEFAULT '',
      cash_received INTEGER NOT NULL DEFAULT 0,
      cash_change INTEGER NOT NULL DEFAULT 0,
      payment_status TEXT NOT NULL DEFAULT 'PAID',
      order_status TEXT NOT NULL DEFAULT 'PREPARING',
      integrity_sig TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_id INTEGER,
      actor_username TEXT NOT NULL,
      actor_role TEXT NOT NULL,
      action TEXT NOT NULL,
      resource TEXT NOT NULL,
      details TEXT NOT NULL,
      ip_address TEXT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS security_alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_code TEXT UNIQUE NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('LOW','MEDIUM','HIGH','CRITICAL')),
      category TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT NOT NULL,
      source_ip TEXT NOT NULL,
      actor_username TEXT NOT NULL DEFAULT 'anonymous',
      endpoint TEXT NOT NULL DEFAULT '',
      payload_snippet TEXT NOT NULL DEFAULT '',
      notify_admin INTEGER NOT NULL DEFAULT 1,
      notify_manager INTEGER NOT NULL DEFAULT 1,
      ack_by_admin INTEGER NOT NULL DEFAULT 0,
      ack_by_manager INTEGER NOT NULL DEFAULT 0,
      ack_admin_at TEXT,
      ack_manager_at TEXT,
      status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN','INVESTIGATING','RESOLVED')),
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS alert_dispatches (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      alert_id INTEGER NOT NULL,
      recipient_role TEXT NOT NULL CHECK(recipient_role IN ('admin','manager')),
      recipient_channel TEXT NOT NULL,
      recipient_target TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'DELIVERED',
      created_at TEXT NOT NULL,
      FOREIGN KEY (alert_id) REFERENCES security_alerts(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS blocked_ips (
      ip_address TEXT PRIMARY KEY,
      reason TEXT NOT NULL,
      blocked_by TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS backup_history (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      filename TEXT UNIQUE NOT NULL,
      sha256 TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      trigger_type TEXT NOT NULL,
      created_by TEXT NOT NULL,
      verified_status TEXT NOT NULL DEFAULT 'VERIFIED',
      created_at TEXT NOT NULL
    );
  `);
}

function seedDefaults(db) {
  const userCount = db.prepare('SELECT COUNT(*) AS cnt FROM users').get().cnt;
  const now = new Date().toISOString();

  if (userCount === 0) {
    const insertUser = db.prepare(`
      INSERT INTO users (username, full_name, email_enc, phone_enc, role, password_hash, is_active, created_at)
      VALUES (?, ?, ?, ?, ?, ?, 1, ?)
    `);
    insertUser.run(
      'admin',
      'Raka Pratama (System Admin)',
      encryptText('admin@kopisentra.id', 'user-email'),
      encryptText('081190011001', 'user-phone'),
      'admin',
      hashPassword('Admin@Kopi2026!'),
      now
    );
    insertUser.run(
      'manager',
      'Nadia Kusuma (Store Manager)',
      encryptText('manager@kopisentra.id', 'user-email'),
      encryptText('081280022002', 'user-phone'),
      'manager',
      hashPassword('Manager@Kopi2026!'),
      now
    );
    insertUser.run(
      'kasir',
      'Bima Wijaya (Head Barista & Kasir)',
      encryptText('kasir@kopisentra.id', 'user-email'),
      encryptText('081370033003', 'user-phone'),
      'cashier',
      hashPassword('Kasir@Kopi2026!'),
      now
    );
    insertUser.run(
      'pelanggan',
      'Sinta Maharani',
      encryptText('sinta@mail.id', 'user-email'),
      encryptText('081560044004', 'user-phone'),
      'customer',
      hashPassword('KopiEnak123!'),
      now
    );
  }

  const itemCount = db.prepare('SELECT COUNT(*) AS cnt FROM menu_items').get().cnt;
  if (itemCount === 0) {
    const items = [
      {
        sku: 'KS-ESP-01',
        name: 'Aren Nusantara Latte',
        category: 'Espresso & Latte',
        description: 'Double ristretto Arabika Gayo berpadu gula aren organik dan susu silky pilihan.',
        origin: 'Aceh Gayo, Sumatera',
        roast_level: 'Medium-Dark',
        base_price: 28000,
        stock: 48,
        image_key: 'aren-latte',
        customizable: 1
      },
      {
        sku: 'KS-ESP-02',
        name: 'Velvet Flat White',
        category: 'Espresso & Latte',
        description: 'Espresso seimbang dengan microfoam halus beraroma cokelat dan hazelnut panggang.',
        origin: 'Toraja Sapan, Sulawesi',
        roast_level: 'Medium',
        base_price: 30000,
        stock: 36,
        image_key: 'flat-white',
        customizable: 1
      },
      {
        sku: 'KS-ESP-03',
        name: 'Caramel Macchiato Reserve',
        category: 'Espresso & Latte',
        description: 'Espresso single-origin dengan vanilla bean Madagascar dan saus karamel bakar.',
        origin: 'Bali Kintamani',
        roast_level: 'Medium',
        base_price: 34000,
        stock: 32,
        image_key: 'caramel-macchiato',
        customizable: 1
      },
      {
        sku: 'KS-MNL-01',
        name: 'V60 Flores Bajawa',
        category: 'Manual Brew',
        description: 'Seduhan pour-over jernih dengan catatan rasa dark berry, kakao, dan citrus segar.',
        origin: 'Flores Bajawa, NTT',
        roast_level: 'Light-Medium',
        base_price: 32000,
        stock: 25,
        image_key: 'v60-pour',
        customizable: 1
      },
      {
        sku: 'KS-MNL-02',
        name: 'Japanese Iced V60 Ciwidey',
        category: 'Manual Brew',
        description: 'Ekstraksi langsung di atas es batu menjaga aroma floral melati dan peach yang cerah.',
        origin: 'Ciwidey, Jawa Barat',
        roast_level: 'Light',
        base_price: 34000,
        stock: 22,
        image_key: 'iced-pour',
        customizable: 1
      },
      {
        sku: 'KS-CLD-01',
        name: 'Nitro Cold Brew Citrus',
        category: 'Signature Cold',
        description: 'Cold brew 18 jam berinfusi nitrogen lembut dengan sentuhan kulit jeruk bali segar.',
        origin: 'Ijen Raung, Jawa Timur',
        roast_level: 'Medium-Light',
        base_price: 36000,
        stock: 28,
        image_key: 'cold-brew',
        customizable: 1
      },
      {
        sku: 'KS-CLD-02',
        name: 'Sea Salt Espresso Tonic',
        category: 'Signature Cold',
        description: 'Kesegaran tonic water premium dengan shot espresso dingin dan sea salt cream foam.',
        origin: 'Mandailing, Sumatera',
        roast_level: 'Medium',
        base_price: 35000,
        stock: 30,
        image_key: 'espresso-tonic',
        customizable: 1
      },
      {
        sku: 'KS-NNC-01',
        name: 'Uji Ceremonial Matcha Latte',
        category: 'Non-Coffee & Matcha',
        description: 'Matcha grade seremonial dari Uji Kyoto dikocok dengan whisk bambu dan susu creamy.',
        origin: 'Uji, Kyoto (Import)',
        roast_level: 'Ceremonial',
        base_price: 35000,
        stock: 40,
        image_key: 'matcha-latte',
        customizable: 1
      },
      {
        sku: 'KS-NNC-02',
        name: 'Single Origin Dark Chocolate',
        category: 'Non-Coffee & Matcha',
        description: 'Kakao 72% dari perkebunan Pidie Jaya bertekstur pekat, hangat, dan tidak terlalu manis.',
        origin: 'Pidie Jaya, Aceh',
        roast_level: '72% Cacao',
        base_price: 31000,
        stock: 35,
        image_key: 'dark-choco',
        customizable: 1
      },
      {
        sku: 'KS-PST-01',
        name: 'Butter Croissant Artisan',
        category: 'Artisan Pastry',
        description: 'Pastry berlapis renyah menggunakan French cultured butter panggang segar setiap pagi.',
        origin: 'In-House Bakery',
        roast_level: 'Fresh Baked',
        base_price: 24000,
        stock: 24,
        image_key: 'croissant',
        customizable: 0
      },
      {
        sku: 'KS-PST-02',
        name: 'Burnt Basque Cheesecake',
        category: 'Artisan Pastry',
        description: 'Cheesecake panggang karamel di luar dengan bagian tengah lumer yang lembut.',
        origin: 'In-House Bakery',
        roast_level: 'Fresh Baked',
        base_price: 38000,
        stock: 16,
        image_key: 'cheesecake',
        customizable: 0
      },
      {
        sku: 'KS-PST-03',
        name: 'Almond Espresso Kouign-Amann',
        category: 'Artisan Pastry',
        description: 'Kue karamel renyah beraroma espresso dengan taburan irisan almond panggang.',
        origin: 'In-House Bakery',
        roast_level: 'Fresh Baked',
        base_price: 29000,
        stock: 18,
        image_key: 'kouign-amann',
        customizable: 0
      }
    ];

    const insertItem = db.prepare(`
      INSERT INTO menu_items (
        sku, name, category, description, origin, roast_level,
        base_price, stock, image_key, customizable, is_active, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
    `);
    for (const it of items) {
      insertItem.run(
        it.sku,
        it.name,
        it.category,
        it.description,
        it.origin,
        it.roast_level,
        it.base_price,
        it.stock,
        it.image_key,
        it.customizable,
        now,
        now
      );
    }

    appendAuditLog(db, {
      actorId: 1,
      actorUsername: 'system',
      actorRole: 'admin',
      action: 'SYSTEM_INIT',
      resource: 'database',
      details: 'Inisialisasi skema Coffee Shop, kunci enkripsi AES-256-GCM, dan menu awal.',
      ipAddress: '127.0.0.1'
    });
  }
}

function appendAuditLog(db, { actorId = null, actorUsername = 'anonymous', actorRole = 'guest', action, resource, details, ipAddress = '127.0.0.1' }) {
  const last = db.prepare('SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1').get();
  const prevHash = last ? last.entry_hash : 'GENESIS_00000000000000000000000000000000';
  const createdAt = new Date().toISOString();
  const payload = JSON.stringify({
    actorId,
    actorUsername,
    actorRole,
    action,
    resource,
    details,
    ipAddress,
    prevHash,
    createdAt
  });
  const entryHash = sha256(payload);
  db.prepare(`
    INSERT INTO audit_logs (actor_id, actor_username, actor_role, action, resource, details, ip_address, prev_hash, entry_hash, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(actorId, actorUsername, actorRole, action, resource, details, ipAddress, prevHash, entryHash, createdAt);
  return entryHash;
}

function verifyAuditChain(db) {
  const rows = db.prepare('SELECT * FROM audit_logs ORDER BY id ASC').all();
  let expectedPrev = 'GENESIS_00000000000000000000000000000000';
  for (const row of rows) {
    if (row.prev_hash !== expectedPrev) {
      return { valid: false, brokenAtId: row.id, reason: 'Chain prev_hash mismatch', totalEntries: rows.length };
    }
    const payload = JSON.stringify({
      actorId: row.actor_id,
      actorUsername: row.actor_username,
      actorRole: row.actor_role,
      action: row.action,
      resource: row.resource,
      details: row.details,
      ipAddress: row.ip_address,
      prevHash: row.prev_hash,
      createdAt: row.created_at
    });
    const recomputed = sha256(payload);
    if (recomputed !== row.entry_hash) {
      return { valid: false, brokenAtId: row.id, reason: 'Entry hash mismatch (tampered log)', totalEntries: rows.length };
    }
    expectedPrev = row.entry_hash;
  }
  return { valid: true, brokenAtId: null, reason: 'All audit entries verified', totalEntries: rows.length };
}

function signOrderIntegrity(order) {
  return hmacSha256(
    JSON.stringify({
      order_code: order.order_code,
      items_json: order.items_json,
      total: order.total,
      payment_method: order.payment_method,
      payment_provider: order.payment_provider,
      created_at: order.created_at
    })
  );
}

module.exports = {
  getDb,
  closeDb,
  appendAuditLog,
  verifyAuditChain,
  signOrderIntegrity
};
