const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'flow-coffee-test-'));
process.env.COFFEE_DB_PATH = path.join(tmpDir, 'test.db');
process.env.COFFEE_BACKUP_DIR = path.join(tmpDir, 'backups');
process.env.COFFEE_MASTER_KEY = 'test-master-key-flow-coffee-2026-secure';

const { createAppServer } = require('../src/server');
const { closeDb } = require('../src/db');
const { resetSecurityTrackers } = require('../src/security');

let server;
let baseUrl;

async function req(pathname, { method = 'GET', body, cookie, csrfToken, headers = {} } = {}) {
  const h = { ...headers };
  if (body !== undefined) h['Content-Type'] = 'application/json';
  if (cookie) h['Cookie'] = cookie;
  if (csrfToken) h['X-CSRF-Token'] = csrfToken;

  const res = await fetch(`${baseUrl}${pathname}`, {
    method,
    headers: h,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  const setCookie = res.headers.get('set-cookie');
  return { status: res.status, json, setCookie };
}

async function loginAs(username, password) {
  const r = await req('/api/auth/login', {
    method: 'POST',
    body: { username, password }
  });
  assert.equal(r.status, 200);
  const cookie = r.setCookie.split(';')[0];
  return { cookie, csrfToken: r.json.csrfToken, user: r.json.user };
}

test.before(async () => {
  resetSecurityTrackers();
  server = createAppServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(async () => {
  await new Promise((resolve) => server.close(resolve));
  closeDb();
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

test('1. Menu listing, custom item pricing, E-Wallet & Cash checkout', async () => {
  const menuRes = await req('/api/menu');
  assert.equal(menuRes.status, 200);
  assert.ok(menuRes.json.items.length >= 10);

  const item = menuRes.json.items.find((i) => i.sku === 'KS-ESP-01');
  assert.ok(item);

  const preview = await req('/api/orders/preview', {
    method: 'POST',
    body: {
      items: [
        {
          itemId: item.id,
          quantity: 2,
          custom: {
            size: 'large',
            temperature: 'iced',
            shot: 'double',
            milk: 'oat',
            sweetness: '50',
            iceLevel: 'less',
            toppings: ['brown_sugar_boba'],
            note: 'Less ice please'
          }
        }
      ]
    }
  });
  assert.equal(preview.status, 200);
  assert.equal(preview.json.items[0].unitPrice, 55000);
  assert.equal(preview.json.subtotal, 110000);
  assert.equal(preview.json.tax, Math.round(110000 * 0.11));

  const ewOrder = await req('/api/orders/checkout', {
    method: 'POST',
    body: {
      customerName: 'Andi Ewallet',
      orderType: 'Takeaway',
      items: [
        {
          itemId: item.id,
          quantity: 1,
          expectedUnitPrice: 55000,
          custom: {
            size: 'large',
            temperature: 'iced',
            shot: 'double',
            milk: 'oat',
            sweetness: '50',
            iceLevel: 'less',
            toppings: ['brown_sugar_boba']
          }
        }
      ],
      paymentMethod: 'e-wallet',
      paymentProvider: 'GoPay',
      ewalletAccount: '081298765432'
    }
  });
  assert.equal(ewOrder.status, 201);
  assert.equal(ewOrder.json.order.payment_method, 'e-wallet');
  assert.equal(ewOrder.json.order.payment_provider, 'GoPay');
  assert.ok(ewOrder.json.order.payment_ref_masked.includes('***'));
  assert.ok(!ewOrder.json.order.payment_ref_masked.includes('081298765432'));

  const cashOrder = await req('/api/orders/checkout', {
    method: 'POST',
    body: {
      customerName: 'Budi Tunai',
      orderType: 'Dine-In',
      tableOrNote: 'Meja 3',
      items: [{ itemId: item.id, quantity: 1, custom: { size: 'regular', temperature: 'hot', shot: 'single', milk: 'fresh', sweetness: '75' } }],
      paymentMethod: 'cash',
      cashReceived: 50000
    }
  });
  assert.equal(cashOrder.status, 201);
  assert.equal(cashOrder.json.order.payment_method, 'cash');
  assert.equal(cashOrder.json.order.cash_received, 50000);
  assert.equal(cashOrder.json.order.cash_change, 50000 - cashOrder.json.order.total);
});

test('2. Manage Item CRUD & RBAC enforcement', async () => {
  const customer = await loginAs('pelanggan', 'KopiEnak123!');
  const forbidden = await req('/api/admin/items', {
    method: 'POST',
    cookie: customer.cookie,
    csrfToken: customer.csrfToken,
    body: {
      sku: 'HACK-01',
      name: 'Illegal Item',
      category: 'Manual Brew',
      description: 'Should fail RBAC',
      base_price: 10000,
      stock: 10
    }
  });
  assert.equal(forbidden.status, 403);

  const admin = await loginAs('admin', 'Admin@Kopi2026!');
  const created = await req('/api/admin/items', {
    method: 'POST',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken,
    body: {
      sku: 'KS-TEST-99',
      name: 'Kopi Tubruk Luwak',
      category: 'Manual Brew',
      description: 'Seduhan klasik dengan aroma rempah Nusantara.',
      base_price: 45000,
      stock: 15
    }
  });
  assert.equal(created.status, 201);
  const itemId = created.json.item.id;

  const updated = await req(`/api/admin/items/${itemId}`, {
    method: 'PUT',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken,
    body: { stock: 25, base_price: 46000 }
  });
  assert.equal(updated.status, 200);
  assert.equal(updated.json.item.stock, 25);

  const deleted = await req(`/api/admin/items/${itemId}`, {
    method: 'DELETE',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken
  });
  assert.equal(deleted.status, 200);
});

test('3. Anomaly detection alerts both Admin & Manager (SQLi, Price Tampering, Brute Force)', async () => {
  const sqli = await req("/api/menu?q=' OR 1=1 --");
  assert.equal(sqli.status, 400);

  const menuRes = await req('/api/menu');
  const item = menuRes.json.items[0];
  const tamper = await req('/api/orders/checkout', {
    method: 'POST',
    body: {
      customerName: 'Tamper User',
      orderType: 'Takeaway',
      items: [{ itemId: item.id, quantity: 1, expectedUnitPrice: 100 }],
      paymentMethod: 'cash',
      cashReceived: 1000
    }
  });
  assert.equal(tamper.status, 400);

  for (let i = 0; i < 4; i++) {
    const fail = await req('/api/auth/login', {
      method: 'POST',
      body: { username: 'kasir', password: 'WrongPassword!' }
    });
    assert.equal(fail.status, 401);
  }
  const locked = await req('/api/auth/login', {
    method: 'POST',
    body: { username: 'kasir', password: 'Kasir@Kopi2026!' }
  });
  assert.equal(locked.status, 423);

  const admin = await loginAs('admin', 'Admin@Kopi2026!');
  const manager = await loginAs('manager', 'Manager@Kopi2026!');

  const adminAlerts = await req('/api/security/alerts', { cookie: admin.cookie });
  assert.equal(adminAlerts.status, 200);
  const categories = adminAlerts.json.alerts.map((a) => a.category);
  assert.ok(categories.includes('SQL_INJECTION_PROBE'));
  assert.ok(categories.includes('PRICE_TAMPERING'));
  assert.ok(categories.includes('BRUTE_FORCE_LOGIN'));

  const firstAlert = adminAlerts.json.alerts[0];
  const dispatchRoles = firstAlert.dispatches.map((d) => d.recipient_role).sort();
  assert.deepEqual(dispatchRoles, ['admin', 'manager']);

  const ackAdmin = await req(`/api/security/alerts/${firstAlert.id}/ack`, {
    method: 'POST',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken,
    body: { status: 'INVESTIGATING' }
  });
  assert.equal(ackAdmin.json.alert.ack_by_admin, 1);

  const ackMgr = await req(`/api/security/alerts/${firstAlert.id}/ack`, {
    method: 'POST',
    cookie: manager.cookie,
    csrfToken: manager.csrfToken,
    body: { status: 'RESOLVED' }
  });
  assert.equal(ackMgr.json.alert.ack_by_manager, 1);
  assert.equal(ackMgr.json.alert.status, 'RESOLVED');

  const auditRes = await req('/api/security/audit-logs', { cookie: admin.cookie });
  assert.equal(auditRes.status, 200);
  assert.equal(auditRes.json.chainStatus.valid, true);
});

test('4. Encrypted Backup (AES-256-GCM), Integrity Check, Tamper Alert & Restore', async () => {
  const admin = await loginAs('admin', 'Admin@Kopi2026!');

  const created = await req('/api/admin/items', {
    method: 'POST',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken,
    body: {
      sku: 'KS-BAK-01',
      name: 'Backup Signature Espresso',
      category: 'Espresso & Latte',
      description: 'Item khusus untuk uji backup & restore terenkripsi.',
      base_price: 33000,
      stock: 20
    }
  });
  assert.equal(created.status, 201);
  const createdId = created.json.item.id;

  const bak = await req('/api/backups', {
    method: 'POST',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken,
    body: {}
  });
  assert.equal(bak.status, 201);
  const filename = bak.json.backup.filename;

  const dl = await req(`/api/backups/download/${encodeURIComponent(filename)}`, { cookie: admin.cookie });
  assert.equal(dl.status, 200);
  const rawContent = JSON.stringify(dl.json);
  assert.ok(!rawContent.includes('Backup Signature Espresso'), 'Encrypted backup must not expose plaintext menu names');
  assert.ok(dl.json.envelope.ciphertext && dl.json.envelope.hmac);

  const verifyOk = await req('/api/backups/verify', {
    method: 'POST',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken,
    body: { filename }
  });
  assert.equal(verifyOk.status, 200);
  assert.equal(verifyOk.json.valid, true);

  await req(`/api/admin/items/${createdId}`, {
    method: 'DELETE',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken
  });
  const menuAfterDelete = await req('/api/menu');
  assert.ok(!menuAfterDelete.json.items.some((i) => i.sku === 'KS-BAK-01'));

  const restored = await req('/api/backups/restore', {
    method: 'POST',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken,
    body: { filename }
  });
  assert.equal(restored.status, 200);
  assert.equal(restored.json.ok, true);

  const menuAfterRestore = await req('/api/menu');
  assert.ok(menuAfterRestore.json.items.some((i) => i.sku === 'KS-BAK-01'));

  const backupFilePath = path.join(process.env.COFFEE_BACKUP_DIR, filename);
  const tamperedObj = JSON.parse(fs.readFileSync(backupFilePath, 'utf8'));
  tamperedObj.envelope.ciphertext = 'AAAA' + tamperedObj.envelope.ciphertext.slice(4);
  fs.writeFileSync(backupFilePath, JSON.stringify(tamperedObj));

  const verifyTamper = await req('/api/backups/verify', {
    method: 'POST',
    cookie: admin.cookie,
    csrfToken: admin.csrfToken,
    body: { filename }
  });
  assert.equal(verifyTamper.status, 409);
  assert.equal(verifyTamper.json.valid, false);

  const alertsAfterTamper = await req('/api/security/alerts', { cookie: admin.cookie });
  assert.ok(alertsAfterTamper.json.alerts.some((a) => a.category === 'BACKUP_TAMPERING' && a.severity === 'CRITICAL'));
});
