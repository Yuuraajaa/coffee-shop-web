const state = {
  user: null,
  csrfToken: null,
  menu: [],
  manageItems: [],
  customOptions: null,
  ewalletProviders: [],
  selectedCategory: 'Semua',
  searchQuery: '',
  cart: loadCartFromStorage(),
  customModal: {
    item: null,
    qty: 1,
    size: 'regular',
    temperature: 'iced',
    shot: 'single',
    milk: 'fresh',
    sweetness: '75',
    iceLevel: 'normal',
    toppings: [],
    note: ''
  },
  paymentMethod: 'e-wallet',
  selectedEwallet: 'QRIS',
  eventSource: null
};

const DEMO_CREDENTIALS = {
  admin: 'Admin@Kopi2026!',
  manager: 'Manager@Kopi2026!',
  kasir: 'Kasir@Kopi2026!',
  pelanggan: 'KopiEnak123!'
};

function loadCartFromStorage() {
  try {
    const raw = localStorage.getItem('Flow_Coffee_cart_v1');
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function saveCartToStorage() {
  localStorage.setItem('Flow_Coffee_cart_v1', JSON.stringify(state.cart));
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatRp(num) {
  return `Rp ${Number(num || 0).toLocaleString('id-ID')}`;
}

function showToast(message, type = 'info') {
  const stack = document.getElementById('toastStack');
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 4800);
}

// ===== INTERACTIVE ANIMATION HELPERS =====
function triggerCartBounce() {
  const btn = document.getElementById('openCartBtn');
  btn.classList.remove('bouncing');
  void btn.offsetWidth;
  btn.classList.add('bouncing');
}

function flyToCartAnimation(sourceEl) {
  if (!sourceEl || window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    triggerCartBounce();
    return;
  }
  const cartBtn = document.getElementById('openCartBtn');
  const fx = document.getElementById('fxLayer');
  const srcRect = sourceEl.getBoundingClientRect();
  const dstRect = cartBtn.getBoundingClientRect();

  const dot = document.createElement('div');
  dot.className = 'fly-dot';
  dot.textContent = '☕';
  const startX = srcRect.left + srcRect.width / 2 - 12;
  const startY = srcRect.top + srcRect.height / 2 - 12;
  const dx = dstRect.left + dstRect.width / 2 - 12 - startX;
  const dy = dstRect.top + dstRect.height / 2 - 12 - startY;

  dot.style.left = `${startX}px`;
  dot.style.top = `${startY}px`;
  fx.appendChild(dot);

  requestAnimationFrame(() => {
    dot.style.transform = `translate(${dx}px, ${dy}px) scale(0.45)`;
    dot.style.opacity = '0.25';
  });

  setTimeout(() => {
    dot.remove();
    triggerCartBounce();
  }, 620);
}

function burstOrderConfetti() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const fx = document.getElementById('fxLayer');
  const colors = ['#b96d3b', '#f6cda9', '#3d6347', '#d97706', '#231712'];
  const cx = window.innerWidth / 2;
  const cy = window.innerHeight / 2;
  for (let i = 0; i < 28; i++) {
    const piece = document.createElement('span');
    piece.className = 'confetti-piece';
    const angle = (Math.PI * 2 * i) / 28 + (Math.random() - 0.5) * 0.3;
    const dist = 100 + Math.random() * 190;
    piece.style.left = `${cx}px`;
    piece.style.top = `${cy}px`;
    piece.style.background = colors[i % colors.length];
    piece.style.setProperty('--tx', `${Math.cos(angle) * dist}px`);
    piece.style.setProperty('--ty', `${Math.sin(angle) * dist + 70}px`);
    piece.style.setProperty('--rot', `${Math.round(Math.random() * 540 - 270)}deg`);
    fx.appendChild(piece);
    setTimeout(() => piece.remove(), 1200);
  }
}

function flashCustomPrice() {
  const el = document.getElementById('customTotalPrice');
  el.classList.remove('price-flash');
  void el.offsetWidth;
  el.classList.add('price-flash');
}

async function apiFetch(url, options = {}) {
  const headers = { ...(options.headers || {}) };
  if (options.body && !(options.body instanceof FormData)) {
    headers['Content-Type'] = 'application/json';
  }
  if (state.csrfToken && options.method && !['GET', 'HEAD'].includes(options.method.toUpperCase())) {
    headers['X-CSRF-Token'] = state.csrfToken;
  }
  const resp = await fetch(url, {
    credentials: 'same-origin',
    ...options,
    headers
  });
  const contentType = resp.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await resp.json() : await resp.text();
  if (!resp.ok) {
    throw new Error((data && data.error) || `Permintaan gagal (${resp.status})`);
  }
  return data;
}

function getDrinkIllustrationSvg(imageKey) {
  const icons = {
    'aren-latte': `<svg width="96" height="96" viewBox="0 0 96 96"><path class="svg-steam" d="M38 18 C34 11 42 7 38 2" stroke="#b96d3b" stroke-width="2.5" fill="none" stroke-linecap="round"/><path class="svg-steam delay" d="M56 18 C60 11 52 7 56 2" stroke="#b96d3b" stroke-width="2.5" fill="none" stroke-linecap="round"/><rect x="26" y="24" width="44" height="56" rx="10" fill="#d9a87e" stroke="#3d281f" stroke-width="3"/><path d="M28 52 H68 V70 Q68 78 60 78 H36 Q28 78 28 70 Z" fill="#6f3e21"/><path d="M28 30 H68 V44 H28 Z" fill="#fff7ed"/><circle cx="48" cy="36" r="4" fill="#b96d3b"/></svg>`,
    'flat-white': `<svg width="96" height="96" viewBox="0 0 96 96"><path class="svg-steam" d="M36 22 C32 15 40 10 36 4" stroke="#b96d3b" stroke-width="2.5" fill="none" stroke-linecap="round"/><path class="svg-steam delay" d="M52 20 C56 13 48 8 52 3" stroke="#b96d3b" stroke-width="2.5" fill="none" stroke-linecap="round"/><path d="M22 34 H68 V58 C68 72 56 78 45 78 C34 78 22 72 22 58 Z" fill="#fffaf3" stroke="#3d281f" stroke-width="3"/><path d="M68 40 C78 40 78 56 68 56" fill="none" stroke="#3d281f" stroke-width="3"/><ellipse cx="45" cy="34" rx="23" ry="6" fill="#c98552" stroke="#3d281f" stroke-width="2.5"/><path d="M40 34 Q45 29 50 34" fill="none" stroke="#fff" stroke-width="2"/></svg>`,
    'caramel-macchiato': `<svg width="96" height="96" viewBox="0 0 96 96"><path class="svg-steam" d="M48 16 C44 10 52 6 48 2" stroke="#d97706" stroke-width="2.5" fill="none" stroke-linecap="round"/><rect x="28" y="22" width="40" height="58" rx="8" fill="#f7e3cc" stroke="#3d281f" stroke-width="3"/><path d="M30 48 H66 V72 H30 Z" fill="#8b4d27"/><path d="M32 28 Q48 36 64 28" stroke="#d97706" stroke-width="4" fill="none"/></svg>`,
    'v60-pour': `<svg width="96" height="96" viewBox="0 0 96 96"><polygon points="24,24 72,24 54,50 42,50" fill="#fef3c7" stroke="#3d281f" stroke-width="3"/><rect x="30" y="50" width="36" height="28" rx="8" fill="#5c2d16" stroke="#3d281f" stroke-width="3"/><path class="svg-bubble" d="M48 10 V22" stroke="#b96d3b" stroke-width="3.5" stroke-linecap="round"/></svg>`,
    'iced-pour': `<svg width="96" height="96" viewBox="0 0 96 96"><polygon points="28,22 68,22 62,78 34,78" fill="#e8c39e" stroke="#3d281f" stroke-width="3"/><rect class="svg-float" x="36" y="30" width="12" height="12" rx="2" fill="#e0f2fe" stroke="#7dd3fc"/><rect class="svg-float" x="50" y="38" width="12" height="12" rx="2" fill="#e0f2fe" stroke="#7dd3fc"/><circle class="svg-bubble" cx="42" cy="64" r="2.5" fill="#fff7ed"/></svg>`,
    'cold-brew': `<svg width="96" height="96" viewBox="0 0 96 96"><g class="svg-float"><rect x="32" y="28" width="32" height="52" rx="8" fill="#3a1f14" stroke="#231712" stroke-width="3"/><rect x="38" y="16" width="20" height="12" rx="3" fill="#b96d3b" stroke="#231712" stroke-width="2.5"/><rect x="38" y="42" width="20" height="16" rx="3" fill="#f5e6d3"/></g></svg>`,
    'espresso-tonic': `<svg width="96" height="96" viewBox="0 0 96 96"><polygon points="28,24 68,24 62,78 34,78" fill="#fef9c3" stroke="#3d281f" stroke-width="3"/><path d="M30 42 H66 L62 76 H34 Z" fill="#4b2919"/><circle class="svg-bubble" cx="42" cy="36" r="3" fill="#fff"/><circle class="svg-bubble delay" cx="54" cy="34" r="2.5" fill="#fff"/><circle class="svg-bubble" cx="48" cy="54" r="2" fill="#fde68a"/></svg>`,
    'matcha-latte': `<svg width="96" height="96" viewBox="0 0 96 96"><g class="svg-float"><rect x="26" y="24" width="44" height="54" rx="10" fill="#7aa66a" stroke="#274029" stroke-width="3"/><rect x="28" y="26" width="40" height="16" rx="4" fill="#f3f7ef"/><circle cx="48" cy="56" r="9" fill="#517d44"/></g></svg>`,
    'dark-choco': `<svg width="96" height="96" viewBox="0 0 96 96"><path class="svg-steam" d="M40 22 C36 15 44 10 40 4" stroke="#6b3b26" stroke-width="2.5" fill="none" stroke-linecap="round"/><path d="M24 34 H68 V58 C68 72 56 78 46 78 C36 78 24 72 24 58 Z" fill="#452517" stroke="#231712" stroke-width="3"/><path d="M68 40 C78 40 78 54 68 54" fill="none" stroke="#231712" stroke-width="3"/><ellipse cx="46" cy="34" rx="22" ry="6" fill="#6b3b26" stroke="#231712" stroke-width="2.5"/></svg>`,
    croissant: `<svg width="96" height="96" viewBox="0 0 96 96"><g class="svg-float"><path d="M18 58 C22 36 38 28 48 28 C58 28 74 36 78 58 C68 66 28 66 18 58 Z" fill="#d98b43" stroke="#5b3413" stroke-width="3"/><path d="M36 32 L32 58 M48 28 V60 M60 32 L64 58" stroke="#8f511c" stroke-width="2.5"/></g></svg>`,
    cheesecake: `<svg width="96" height="96" viewBox="0 0 96 96"><g class="svg-float"><polygon points="22,64 74,64 74,40 28,28" fill="#f7d58b" stroke="#5b3413" stroke-width="3"/><path d="M28,28 L74,40 L74,46 L22,36 Z" fill="#6d3816"/></g></svg>`,
    'kouign-amann': `<svg width="96" height="96" viewBox="0 0 96 96"><g class="svg-float"><circle cx="48" cy="50" r="24" fill="#cf7f38" stroke="#5b3413" stroke-width="3"/><path d="M48 34 C58 34 62 46 54 54 C46 62 34 54 38 44 C42 36 52 40 50 48" fill="none" stroke="#7c3e12" stroke-width="3"/></g></svg>`
  };
  return icons[imageKey] || icons['flat-white'];
}

function generateQrisSvg(provider, total) {
  const seed = `${provider}-${total}`;
  let cells = '';
  for (let r = 0; r < 9; r++) {
    for (let c = 0; c < 9; c++) {
      const corner = (r < 3 && c < 3) || (r < 3 && c > 5) || (r > 5 && c < 3);
      const hashBit = (seed.charCodeAt((r * 9 + c) % seed.length) + r * 7 + c * 13) % 2 === 0;
      if (corner || hashBit) {
        cells += `<rect x="${c * 6 + 3}" y="${r * 6 + 3}" width="5" height="5" fill="#231712" />`;
      }
    }
  }
  return `<svg viewBox="0 0 60 60" width="60" height="60">${cells}</svg>`;
}

// ===== AUTH & SESSION =====
async function refreshSession() {
  const res = await apiFetch('/api/auth/me');
  state.user = res.authenticated ? res.user : null;
  state.csrfToken = res.csrfToken || null;
  updateAuthUi();
  connectSecuritySse();
}

function updateAuthUi() {
  const authBtn = document.getElementById('openAuthBtn');
  const userPill = document.getElementById('userPill');
  const navManage = document.getElementById('navManageBtn');
  const navSecurity = document.getElementById('navSecurityBtn');

  if (state.user) {
    authBtn.classList.add('hidden');
    userPill.classList.remove('hidden');
    document.getElementById('userDisplayName').textContent = state.user.full_name;
    document.getElementById('userRoleTag').textContent = state.user.role;
    const isAdminOrMgr = ['admin', 'manager'].includes(state.user.role);
    navManage.classList.toggle('hidden', !isAdminOrMgr);
    navSecurity.classList.toggle('hidden', !isAdminOrMgr);
    if (!document.getElementById('checkoutCustomerName').value) {
      document.getElementById('checkoutCustomerName').value = state.user.full_name;
    }
  } else {
    authBtn.classList.remove('hidden');
    userPill.classList.add('hidden');
    navManage.classList.add('hidden');
    navSecurity.classList.add('hidden');
  }
}

function connectSecuritySse() {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
  const ssePill = document.getElementById('sseStatusPill');
  if (!state.user || !['admin', 'manager'].includes(state.user.role)) {
    if (ssePill) ssePill.innerHTML = '<span class="radar-dot"></span> SSE Standby';
    return;
  }
  const es = new EventSource('/api/security/alerts/stream');
  state.eventSource = es;

  es.addEventListener('connected', () => {
    if (ssePill) ssePill.innerHTML = `<span class="radar-dot"></span> Live (${escapeHtml(state.user.role.toUpperCase())})`;
    loadSecurityConsole();
  });

  es.addEventListener('security_alert', (evt) => {
    try {
      const alert = JSON.parse(evt.data);
      showToast(`🚨 [${alert.severity}] ${alert.title} (Notified Admin & Manager)`, 'alert');
      loadSecurityConsole();
    } catch {
      // ignore parse error
    }
  });

  es.onerror = () => {
    if (ssePill) ssePill.innerHTML = '<span class="radar-dot"></span> Reconnecting...';
  };
}

// ===== MENU & CUSTOM ITEM =====
async function loadMenu() {
  const params = new URLSearchParams();
  if (state.selectedCategory && state.selectedCategory !== 'Semua') {
    params.set('category', state.selectedCategory);
  }
  if (state.searchQuery.trim()) {
    params.set('q', state.searchQuery.trim());
  }
  const data = await apiFetch(`/api/menu?${params.toString()}`);
  state.menu = data.items;
  renderCategoryPills();
  renderMenuGrid();
}

function renderCategoryPills() {
  const categories = ['Semua', 'Espresso & Latte', 'Manual Brew', 'Signature Cold', 'Non-Coffee & Matcha', 'Artisan Pastry'];
  const bar = document.getElementById('categoryFilterBar');
  bar.innerHTML = categories
    .map(
      (cat) =>
        `<button type="button" class="cat-pill ${state.selectedCategory === cat ? 'active' : ''}" data-cat="${escapeHtml(cat)}">${escapeHtml(cat)}</button>`
    )
    .join('');
}

function renderMenuGrid() {
  const grid = document.getElementById('menuGrid');
  if (state.menu.length === 0) {
    grid.innerHTML = `<div class="card">Menu tidak ditemukan. Coba kata kunci lain.</div>`;
    return;
  }
  grid.innerHTML = state.menu
    .map((item, idx) => {
      const outOfStock = item.stock <= 0;
      const lowStock = item.stock > 0 && item.stock <= 10;
      return `
        <article class="menu-card" style="--card-idx:${idx}">
          <div class="menu-art">
            ${getDrinkIllustrationSvg(item.image_key)}
            <span class="stock-badge ${outOfStock ? 'out' : lowStock ? 'low' : ''}">
              ${outOfStock ? 'Habis' : lowStock ? `Sisa ${item.stock}!` : `Stok: ${item.stock}`}
            </span>
            <span class="origin-badge">${escapeHtml(item.origin)}</span>
          </div>
          <div class="menu-body">
            <span class="menu-cat">${escapeHtml(item.category)} • ${escapeHtml(item.roast_level)}</span>
            <h3>${escapeHtml(item.name)}</h3>
            <p class="menu-desc">${escapeHtml(item.description)}</p>
            <div class="menu-price-row">
              <span class="menu-price">${formatRp(item.base_price)}</span>
              <span class="small muted">${item.customizable ? 'Bisa Custom' : 'Original'}</span>
            </div>
            <div class="menu-actions">
              <button type="button" class="btn-secondary btn-sm" data-action="quick-add" data-id="${item.id}" ${outOfStock ? 'disabled' : ''}>
                + Keranjang
              </button>
              <button type="button" class="btn-primary btn-sm" data-action="custom-add" data-id="${item.id}" ${outOfStock ? 'disabled' : ''}>
                ${item.customizable ? '✨ Custom Item' : 'Pesan'}
              </button>
            </div>
          </div>
        </article>
      `;
    })
    .join('');
}

function openCustomModal(itemId) {
  const item = state.menu.find((m) => m.id === itemId);
  if (!item) return;
  state.customModal = {
    item,
    qty: 1,
    size: 'regular',
    temperature: 'iced',
    shot: 'single',
    milk: 'fresh',
    sweetness: '75',
    iceLevel: 'normal',
    toppings: [],
    note: ''
  };
  document.getElementById('customModalCategory').textContent = item.category;
  document.getElementById('customModalTitle').textContent = item.name;
  document.getElementById('customQtyVal').textContent = '1';
  renderCustomModalBody();
  updateCustomModalPrice(false);
  document.getElementById('customModal').classList.remove('hidden');
}

function computeClientCustomUnitPrice() {
  const cm = state.customModal;
  const item = cm.item;
  if (!item || !item.customizable || !state.customOptions) return item ? item.base_price : 0;
  const opt = state.customOptions;
  const size = opt.sizes.find((x) => x.id === cm.size) || opt.sizes[0];
  const temp = opt.temperatures.find((x) => x.id === cm.temperature) || opt.temperatures[0];
  const shot = opt.shots.find((x) => x.id === cm.shot) || opt.shots[0];
  const milk = opt.milks.find((x) => x.id === cm.milk) || opt.milks[0];
  const toppingDelta = cm.toppings.reduce((sum, tid) => {
    const t = opt.toppings.find((x) => x.id === tid);
    return sum + (t ? t.delta : 0);
  }, 0);
  return item.base_price + size.delta + temp.delta + shot.delta + milk.delta + toppingDelta;
}

function renderCustomModalBody() {
  const cm = state.customModal;
  const body = document.getElementById('customModalBody');
  if (!cm.item.customizable) {
    body.innerHTML = `
      <p>${escapeHtml(cm.item.description)}</p>
      <label class="mt-12">Catatan Barista / Bakery
        <input type="text" id="customNoteInput" placeholder="Contoh: Hangatkan sebentar / potong 2 bagian" value="${escapeHtml(cm.note)}" />
      </label>
    `;
    return;
  }

  const opt = state.customOptions;
  const renderRadioGroup = (title, field, list) => `
    <div class="custom-group">
      <div class="custom-group-title">${escapeHtml(title)}</div>
      <div class="option-grid">
        ${list
      .map(
        (o) => `
          <button type="button" class="option-tile ${cm[field] === o.id ? 'selected' : ''}" data-cfield="${field}" data-cval="${escapeHtml(o.id)}">
            <strong>${escapeHtml(o.label)}</strong>
            <span>${o.delta ? `+${formatRp(o.delta)}` : 'Termasuk'}</span>
          </button>`
      )
      .join('')}
      </div>
    </div>
  `;

  body.innerHTML = `
    ${renderRadioGroup('1. Ukuran Gelas (Size)', 'size', opt.sizes)}
    ${renderRadioGroup('2. Suhu Penyajian (Temperature)', 'temperature', opt.temperatures)}
    ${renderRadioGroup('3. Espresso Shot', 'shot', opt.shots)}
    ${renderRadioGroup('4. Pilihan Susu (Milk)', 'milk', opt.milks)}
    ${renderRadioGroup('5. Tingkat Kemanisan (Sugar)', 'sweetness', opt.sweetness)}
    ${cm.temperature !== 'hot' ? renderRadioGroup('6. Level Es (Ice Level)', 'iceLevel', opt.iceLevels) : ''}
    <div class="custom-group">
      <div class="custom-group-title">7. Topping Tambahan (Boleh pilih lebih dari satu)</div>
      <div class="option-grid">
        ${opt.toppings
      .map(
        (t) => `
          <button type="button" class="option-tile ${cm.toppings.includes(t.id) ? 'selected' : ''}" data-topping="${escapeHtml(t.id)}">
            <strong>${escapeHtml(t.label)}</strong>
            <span>+${formatRp(t.delta)}</span>
          </button>`
      )
      .join('')}
      </div>
    </div>
    <label>Catatan Barista (Opsional)
      <input type="text" id="customNoteInput" maxlength="120" placeholder="Contoh: Extra foam, jangan terlalu pahit" value="${escapeHtml(cm.note)}" />
    </label>
  `;
}

function updateCustomModalPrice(animate = true) {
  const unit = computeClientCustomUnitPrice();
  const total = unit * state.customModal.qty;
  document.getElementById('customTotalPrice').textContent = formatRp(total);
  if (animate) flashCustomPrice();
}

function buildCustomSummaryText(item, custom) {
  if (!item.customizable || !state.customOptions) {
    return custom?.note ? `Standard • Catatan: ${custom.note}` : 'Standard (Original)';
  }
  const opt = state.customOptions;
  const s = opt.sizes.find((x) => x.id === custom.size)?.label || 'Regular';
  const t = opt.temperatures.find((x) => x.id === custom.temperature)?.label || 'Iced';
  const sh = opt.shots.find((x) => x.id === custom.shot)?.label || 'Single';
  const m = opt.milks.find((x) => x.id === custom.milk)?.label || 'Fresh Milk';
  const tops = (custom.toppings || [])
    .map((tid) => opt.toppings.find((x) => x.id === tid)?.label)
    .filter(Boolean);
  const arr = [s, t, sh, m, `Gula ${custom.sweetness}%`];
  if (custom.temperature !== 'hot') arr.push(`Es: ${custom.iceLevel}`);
  if (tops.length) arr.push(`Topping: ${tops.join(', ')}`);
  if (custom.note) arr.push(`Catatan: ${custom.note}`);
  return arr.join(' • ');
}

function addItemToCart(item, qty, customObj, unitPrice, sourceEl = null) {
  const cartKey = JSON.stringify({ id: item.id, custom: customObj || null });
  const existing = state.cart.find((c) => c.cartKey === cartKey);
  if (existing) {
    existing.quantity += qty;
  } else {
    state.cart.push({
      cartKey,
      itemId: item.id,
      name: item.name,
      unitPrice,
      quantity: qty,
      custom: customObj || null,
      summary: buildCustomSummaryText(item, customObj)
    });
  }
  saveCartToStorage();
  renderCart();
  flyToCartAnimation(sourceEl);
  showToast(`"${item.name}" dimasukkan ke keranjang.`, 'success');
}

// ===== CART & CHECKOUT (E-WALLET & CASH) =====
function getCartTotals() {
  const subtotal = state.cart.reduce((sum, c) => sum + c.unitPrice * c.quantity, 0);
  const tax = Math.round(subtotal * 0.11);
  const total = subtotal + tax;
  return { subtotal, tax, total };
}

function renderCart() {
  const totalCount = state.cart.reduce((s, c) => s + c.quantity, 0);
  document.getElementById('cartCountBadge').textContent = String(totalCount);

  const container = document.getElementById('cartItemsContainer');
  const checkoutBox = document.getElementById('checkoutSection');

  if (state.cart.length === 0) {
    container.innerHTML = `<div class="card"><p class="muted">Keranjang masih kosong. Pilih kopi favoritmu terlebih dahulu.</p></div>`;
    checkoutBox.classList.add('hidden');
    return;
  }

  checkoutBox.classList.remove('hidden');
  container.innerHTML = state.cart
    .map(
      (c, idx) => `
      <div class="cart-item">
        <div class="cart-item-top">
          <strong>${escapeHtml(c.name)}</strong>
          <button type="button" class="btn-ghost-sm" style="background:#fee4e2;color:#b42318" data-cart-remove="${idx}">Hapus</button>
        </div>
        <div class="cart-item-meta">${escapeHtml(c.summary)}</div>
        <div class="cart-item-bottom">
          <div class="qty-stepper">
            <button type="button" data-cart-dec="${idx}">−</button>
            <span>${c.quantity}</span>
            <button type="button" data-cart-inc="${idx}">+</button>
          </div>
          <strong>${formatRp(c.unitPrice * c.quantity)}</strong>
        </div>
      </div>
    `
    )
    .join('');

  const { subtotal, tax, total } = getCartTotals();
  document.getElementById('cartSubtotal').textContent = formatRp(subtotal);
  document.getElementById('cartTax').textContent = formatRp(tax);
  document.getElementById('cartGrandTotal').textContent = formatRp(total);

  renderPaymentPanels(total);
}

function renderPaymentPanels(total) {
  const ewGrid = document.getElementById('ewalletProviderGrid');
  ewGrid.innerHTML = (state.ewalletProviders || ['QRIS', 'GoPay', 'OVO', 'DANA', 'ShopeePay'])
    .map(
      (p) =>
        `<button type="button" class="ewallet-chip ${state.selectedEwallet === p ? 'selected' : ''}" data-ew="${escapeHtml(p)}">${escapeHtml(p)}</button>`
    )
    .join('');

  document.getElementById('qrisSelectedLabel').textContent = `${state.selectedEwallet} • Total ${formatRp(total)}`;
  document.getElementById('qrisSvgBox').innerHTML = generateQrisSvg(state.selectedEwallet, total);

  const quickRow = document.getElementById('quickCashButtons');
  const presets = [total, Math.ceil(total / 50000) * 50000, 100000, 200000].filter((v, i, a) => v >= total && a.indexOf(v) === i);
  quickRow.innerHTML = presets
    .map((val, idx) => `<button type="button" class="btn-chip" data-cash-preset="${val}">${idx === 0 ? 'Uang Pas' : formatRp(val)}</button>`)
    .join('');

  const cashInput = document.getElementById('cashReceivedInput');
  if (!cashInput.value || Number(cashInput.value) < total) {
    cashInput.value = String(total);
  }
  updateCashChangeDisplay(false);
}

function updateCashChangeDisplay(animate = true) {
  const { total } = getCartTotals();
  const cashVal = Number(document.getElementById('cashReceivedInput').value || 0);
  const diff = cashVal - total;
  const box = document.getElementById('cashChangeDisplay');
  const wrap = document.getElementById('cashChangeBox');
  if (diff < 0) {
    box.textContent = `Kurang ${formatRp(Math.abs(diff))}`;
  } else {
    box.textContent = formatRp(diff);
  }
  if (animate && wrap) {
    wrap.classList.remove('pop');
    void wrap.offsetWidth;
    wrap.classList.add('pop');
  }
}

async function submitCheckout() {
  if (state.cart.length === 0) return;
  const customerName = document.getElementById('checkoutCustomerName').value.trim();
  const orderType = document.getElementById('checkoutOrderType').value;
  const tableOrNote = document.getElementById('checkoutTableNote').value.trim();
  const payload = {
    customerName,
    orderType,
    tableOrNote,
    items: state.cart.map((c) => ({
      itemId: c.itemId,
      quantity: c.quantity,
      expectedUnitPrice: c.unitPrice,
      custom: c.custom
    })),
    paymentMethod: state.paymentMethod
  };

  if (state.paymentMethod === 'e-wallet') {
    payload.paymentProvider = state.selectedEwallet;
    payload.ewalletAccount = document.getElementById('ewalletAccountInput').value.trim() || '081200000000';
  } else {
    payload.cashReceived = Number(document.getElementById('cashReceivedInput').value || 0);
  }

  try {
    const res = await apiFetch('/api/orders/checkout', {
      method: 'POST',
      body: JSON.stringify(payload)
    });
    state.cart = [];
    saveCartToStorage();
    renderCart();
    document.getElementById('cartDrawer').classList.add('hidden');
    burstOrderConfetti();
    showReceiptModal(res.order);
    showToast(`Pesanan ${res.order.order_code} berhasil dibayar!`, 'success');
    loadMenu();
    loadOrders();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

function showReceiptModal(order) {
  const body = document.getElementById('receiptModalBody');
  const itemsHtml = (order.items || [])
    .map(
      (it) => `
      <div style="border-bottom:1px dashed #e3d6c6;padding:6px 0">
        <div style="display:flex;justify-content:space-between">
          <strong>${escapeHtml(it.name)} × ${it.quantity}</strong>
          <strong>${formatRp(it.lineTotal)}</strong>
        </div>
        <div class="small muted">${escapeHtml(it.customizationSummary)}</div>
      </div>`
    )
    .join('');

  body.innerHTML = `
    <div style="text-align:center;margin-bottom:12px">
      <strong style="font-size:1.1rem">KOPI SENTRA ROASTERY</strong>
      <div class="small muted">Kode Order: ${escapeHtml(order.order_code)} • ${escapeHtml(new Date(order.created_at).toLocaleString('id-ID'))}</div>
      <div class="small">Pemesan: <strong>${escapeHtml(order.customer_name)}</strong> (${escapeHtml(order.order_type)})</div>
    </div>
    ${itemsHtml}
    <div class="totals-summary mt-12">
      <div class="row"><span>Subtotal</span><span>${formatRp(order.subtotal)}</span></div>
      <div class="row"><span>PPN 11%</span><span>${formatRp(order.tax)}</span></div>
      <div class="row grand"><span>Total</span><strong>${formatRp(order.total)}</strong></div>
      <div class="row mt-8"><span>Metode Bayar</span><strong>${escapeHtml(order.payment_method.toUpperCase())} (${escapeHtml(order.payment_provider)})</strong></div>
      ${order.payment_method === 'cash'
      ? `<div class="row"><span>Tunai Diterima</span><span>${formatRp(order.cash_received)}</span></div>
             <div class="row"><span>Kembalian</span><strong>${formatRp(order.cash_change)}</strong></div>`
      : `<div class="row"><span>Ref Terenkripsi</span><span>${escapeHtml(order.payment_ref_masked)}</span></div>`
    }
    </div>
    <p class="small muted mt-8">HMAC Integrity: <code>${escapeHtml((order.integrity_sig || '').slice(0, 24))}...</code></p>
  `;
  document.getElementById('receiptModal').classList.remove('hidden');
}

// ===== ORDERS TAB =====
async function loadOrders() {
  const list = document.getElementById('ordersList');
  try {
    const data = await apiFetch('/api/orders');
    if (!data.orders.length) {
      list.innerHTML = `<div class="card"><p class="muted">Belum ada pesanan yang tercatat untuk sesi/akun ini.</p></div>`;
      return;
    }
    const canManageStatus = state.user && ['admin', 'manager', 'cashier'].includes(state.user.role);
    list.innerHTML = data.orders
      .map(
        (o) => `
        <article class="order-card">
          <div class="order-head">
            <div>
              <strong>${escapeHtml(o.order_code)}</strong>
              <div class="small muted">${escapeHtml(o.customer_name)} • ${escapeHtml(o.order_type)}</div>
            </div>
            <span class="pill ${o.order_status === 'COMPLETED' ? 'pill-live' : 'pill-warning'}">${escapeHtml(o.order_status)}</span>
          </div>
          <div class="small">
            ${(o.items || []).map((i) => `<div>• ${escapeHtml(i.name)} ×${i.quantity}</div>`).join('')}
          </div>
          <div class="mt-8" style="display:flex;justify-content:space-between;align-items:center">
            <strong>${formatRp(o.total)}</strong>
            <span class="pill pill-accent">${escapeHtml(o.payment_provider)}</span>
          </div>
          <div class="btn-row mt-12">
            <button type="button" class="btn-secondary btn-sm" data-view-receipt='${escapeHtml(JSON.stringify(o))}'>Lihat Struk</button>
            ${canManageStatus && o.order_status !== 'COMPLETED'
            ? `<button type="button" class="btn-primary btn-sm" data-next-status="${o.id}" data-status="${o.order_status === 'PREPARING' ? 'READY' : 'COMPLETED'}">
                    Tandai ${o.order_status === 'PREPARING' ? 'READY' : 'COMPLETED'}
                  </button>`
            : ''
          }
          </div>
        </article>
      `
      )
      .join('');
  } catch (err) {
    list.innerHTML = `<div class="card">${escapeHtml(err.message)}</div>`;
  }
}

// ===== MANAGE ITEM (ADMIN & MANAGER) =====
async function loadManageItems() {
  if (!state.user || !['admin', 'manager'].includes(state.user.role)) return;
  const data = await apiFetch('/api/menu?includeInactive=1');
  state.manageItems = data.items;
  const tbody = document.getElementById('manageItemsTbody');
  tbody.innerHTML = data.items
    .map(
      (it) => `
      <tr>
        <td><code>${escapeHtml(it.sku)}</code></td>
        <td><strong>${escapeHtml(it.name)}</strong><div class="small muted">${escapeHtml(it.origin)}</div></td>
        <td>${escapeHtml(it.category)}</td>
        <td>${formatRp(it.base_price)}</td>
        <td><strong>${it.stock}</strong></td>
        <td>${it.customizable ? 'Ya' : 'Tidak'}</td>
        <td><span class="pill ${it.is_active ? 'pill-live' : 'pill-danger'}">${it.is_active ? 'Aktif' : 'Nonaktif'}</span></td>
        <td>
          <div class="btn-row">
            <button type="button" class="btn-secondary btn-sm" data-edit-item="${it.id}">Edit</button>
            <button type="button" class="btn-secondary btn-sm" data-restock-item="${it.id}">+10 Stok</button>
            <button type="button" class="btn-danger btn-sm" data-delete-item="${it.id}">Hapus</button>
          </div>
        </td>
      </tr>
    `
    )
    .join('');
}

function openItemFormModal(item = null) {
  document.getElementById('itemFormTitle').textContent = item ? `Edit Item: ${item.name}` : 'Tambah Item Baru';
  document.getElementById('itemFormId').value = item ? item.id : '';
  document.getElementById('itemSku').value = item ? item.sku : '';
  document.getElementById('itemName').value = item ? item.name : '';
  document.getElementById('itemCategory').value = item ? item.category : 'Espresso & Latte';
  document.getElementById('itemImageKey').value = item ? item.image_key : 'aren-latte';
  document.getElementById('itemOrigin').value = item ? item.origin : 'Aceh Gayo';
  document.getElementById('itemRoast').value = item ? item.roast_level : 'Medium Roast';
  document.getElementById('itemPrice').value = item ? item.base_price : 30000;
  document.getElementById('itemStock').value = item ? item.stock : 25;
  document.getElementById('itemDescription').value = item ? item.description : '';
  document.getElementById('itemCustomizable').checked = item ? Boolean(item.customizable) : true;
  document.getElementById('itemIsActive').checked = item ? Boolean(item.is_active) : true;
  document.getElementById('itemFormModal').classList.remove('hidden');
}

// ===== SECURITY CONSOLE, ANOMALY ALERTS & BACKUPS =====
async function loadSecurityConsole() {
  if (!state.user || !['admin', 'manager'].includes(state.user.role)) return;
  try {
    const [overview, alertsData, backupsData, auditData] = await Promise.all([
      apiFetch('/api/security/overview'),
      apiFetch('/api/security/alerts'),
      apiFetch('/api/backups'),
      apiFetch('/api/security/audit-logs')
    ]);

    const badge = document.getElementById('securityAlertBadge');
    badge.textContent = String(overview.openAlerts);
    badge.classList.toggle('hidden', overview.openAlerts === 0);

    document.getElementById('securityKpiGrid').innerHTML = `
      <div class="kpi-card"><span>Alert Anomali Terbuka</span><strong style="color:${overview.openAlerts > 0 ? '#b42318' : '#3d6347'}">${overview.openAlerts}</strong></div>
      <div class="kpi-card"><span>Integritas Audit Chain</span><strong style="color:${overview.auditStatus.valid ? '#3d6347' : '#b42318'}">${overview.auditStatus.valid ? 'VERIFIED' : 'TAMPERED'}</strong></div>
      <div class="kpi-card"><span>Backup Terenkripsi</span><strong>${overview.backupsCount} File</strong></div>
      <div class="kpi-card"><span>Total Penjualan Terverifikasi</span><strong>${formatRp(overview.totalRevenue)}</strong></div>
    `;

    const alertsFeed = document.getElementById('alertsFeed');
    if (alertsData.alerts.length === 0) {
      alertsFeed.innerHTML = `<div class="muted small">Belum ada anomali terdeteksi. Sistem aman.</div>`;
    } else {
      alertsFeed.innerHTML = alertsData.alerts
        .map(
          (al) => `
          <div class="alert-card ${escapeHtml(al.severity)} ${escapeHtml(al.status)}">
            <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
              <strong>[${escapeHtml(al.severity)}] ${escapeHtml(al.title)}</strong>
              <span class="pill ${al.status === 'RESOLVED' ? 'pill-live' : 'pill-danger'}">${escapeHtml(al.status)}</span>
            </div>
            <div class="small mt-8">${escapeHtml(al.description)}</div>
            <div class="small muted mt-8">
              IP: <code>${escapeHtml(al.source_ip)}</code> • Aktor: <code>${escapeHtml(al.actor_username)}</code> • ${escapeHtml(new Date(al.created_at).toLocaleString('id-ID'))}
            </div>
            ${al.payload_snippet ? `<div class="small muted">Snippet: <code>${escapeHtml(al.payload_snippet)}</code></div>` : ''}
            <div class="small mt-8">
              Notifikasi: <strong>Admin (${al.ack_by_admin ? '✅ Ack' : '🔔 Sent'})</strong> •
              <strong>Manager (${al.ack_by_manager ? '✅ Ack' : '🔔 Sent'})</strong>
            </div>
            <div class="btn-row mt-8">
              ${al.status !== 'RESOLVED'
              ? `<button type="button" class="btn-primary btn-sm" data-ack-alert="${al.id}">Konfirmasi &amp; Selesaikan</button>`
              : ''
            }
              ${al.source_ip && al.source_ip !== '127.0.0.1' && al.source_ip !== '::1'
              ? `<button type="button" class="btn-danger btn-sm" data-block-ip="${escapeHtml(al.source_ip)}">Blokir IP</button>`
              : ''
            }
            </div>
          </div>
        `
        )
        .join('');
    }

    const backupList = document.getElementById('backupList');
    backupList.innerHTML = backupsData.backups
      .map(
        (b) => `
        <div class="backup-item">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px">
            <strong>${escapeHtml(b.filename)}</strong>
            <span class="pill ${b.verified_status === 'VERIFIED' ? 'pill-live' : 'pill-danger'}">${escapeHtml(b.verified_status)}</span>
          </div>
          <div class="small muted">Trigger: ${escapeHtml(b.trigger_type)} • ${(b.size_bytes / 1024).toFixed(1)} KB • Oleh: ${escapeHtml(b.created_by)}</div>
          <div class="small muted">SHA-256: <code>${escapeHtml(b.sha256.slice(0, 24))}...</code></div>
          <div class="btn-row mt-8">
            <button type="button" class="btn-secondary btn-sm" data-verify-backup="${escapeHtml(b.filename)}">Verifikasi Integritas</button>
            <a class="btn-secondary btn-sm" style="text-decoration:none" href="/api/backups/download/${encodeURIComponent(b.filename)}">Download (.enc)</a>
            <button type="button" class="btn-warning btn-sm" data-restore-backup="${escapeHtml(b.filename)}">Restore</button>
          </div>
        </div>
      `
      )
      .join('');

    const blockedList = document.getElementById('blockedIpsList');
    blockedList.innerHTML = overview.blockedIps.length
      ? overview.blockedIps
        .map(
          (b) => `
          <div class="audit-item" style="display:flex;justify-content:space-between;align-items:center">
            <div><strong>${escapeHtml(b.ip_address)}</strong><div class="small muted">${escapeHtml(b.reason)}</div></div>
            <button type="button" class="btn-secondary btn-sm" data-unblock-ip="${escapeHtml(b.ip_address)}">Unblock</button>
          </div>`
        )
        .join('')
      : `<div class="small muted">Tidak ada IP yang sedang diblokir.</div>`;

    const auditPill = document.getElementById('auditChainStatusPill');
    auditPill.textContent = auditData.chainStatus.valid
      ? `✅ Chain Valid (${auditData.chainStatus.totalEntries} log)`
      : `⚠️ Chain Broken #${auditData.chainStatus.brokenAtId}`;
    auditPill.className = `pill ${auditData.chainStatus.valid ? 'pill-live' : 'pill-danger'}`;

    document.getElementById('auditLogList').innerHTML = auditData.logs
      .map(
        (l) => `
        <div class="audit-item">
          <div><strong>${escapeHtml(l.action)}</strong> • <span class="muted">${escapeHtml(l.resource)}</span></div>
          <div class="small">${escapeHtml(l.details)}</div>
          <div class="small muted">${escapeHtml(l.actor_username)} (${escapeHtml(l.actor_role)}) • IP ${escapeHtml(l.ip_address)} • Hash: <code>${escapeHtml(l.entry_hash.slice(0, 14))}...</code></div>
        </div>`
      )
      .join('');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// ===== EVENT WIRING =====
function switchTab(tabName) {
  document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === tabName));
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === `tab-${tabName}`));
  if (tabName === 'orders') loadOrders();
  if (tabName === 'manage') loadManageItems();
  if (tabName === 'security') loadSecurityConsole();
}

document.addEventListener('DOMContentLoaded', async () => {
  try {
    const optData = await apiFetch('/api/custom-options');
    state.customOptions = optData.options;
    state.ewalletProviders = optData.ewalletProviders;
  } catch (err) {
    showToast(err.message, 'error');
  }

  await refreshSession();
  await loadMenu();
  renderCart();

  document.getElementById('mainNav').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (btn) switchTab(btn.dataset.tab);
  });

  document.querySelectorAll('[data-close]').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.getElementById(btn.dataset.close).classList.add('hidden');
    });
  });

  document.getElementById('menuSearchInput').addEventListener('input', (e) => {
    state.searchQuery = e.target.value;
    loadMenu();
  });
  document.getElementById('categoryFilterBar').addEventListener('click', (e) => {
    const pill = e.target.closest('.cat-pill');
    if (!pill) return;
    state.selectedCategory = pill.dataset.cat;
    loadMenu();
  });

  document.getElementById('menuGrid').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const id = Number(btn.dataset.id);
    const item = state.menu.find((m) => m.id === id);
    if (!item) return;

    if (btn.dataset.action === 'quick-add') {
      const defCustom = item.customizable
        ? { size: 'regular', temperature: 'iced', shot: 'single', milk: 'fresh', sweetness: '75', iceLevel: 'normal', toppings: [], note: '' }
        : null;
      const unitPrice = item.customizable ? item.base_price + 2000 : item.base_price;
      addItemToCart(item, 1, defCustom, unitPrice, btn);
    } else {
      openCustomModal(id);
    }
  });

  document.getElementById('customModalBody').addEventListener('click', (e) => {
    const optBtn = e.target.closest('[data-cfield]');
    if (optBtn) {
      state.customModal[optBtn.dataset.cfield] = optBtn.dataset.cval;
      renderCustomModalBody();
      updateCustomModalPrice(true);
      return;
    }
    const topBtn = e.target.closest('[data-topping]');
    if (topBtn) {
      const tid = topBtn.dataset.topping;
      const list = state.customModal.toppings;
      const idx = list.indexOf(tid);
      if (idx >= 0) list.splice(idx, 1);
      else list.push(tid);
      renderCustomModalBody();
      updateCustomModalPrice(true);
    }
  });
  document.getElementById('customModalBody').addEventListener('input', (e) => {
    if (e.target.id === 'customNoteInput') {
      state.customModal.note = e.target.value;
    }
  });
  document.getElementById('customQtyMinus').addEventListener('click', () => {
    if (state.customModal.qty > 1) {
      state.customModal.qty -= 1;
      document.getElementById('customQtyVal').textContent = String(state.customModal.qty);
      updateCustomModalPrice(true);
    }
  });
  document.getElementById('customQtyPlus').addEventListener('click', () => {
    if (state.customModal.qty < 50) {
      state.customModal.qty += 1;
      document.getElementById('customQtyVal').textContent = String(state.customModal.qty);
      updateCustomModalPrice(true);
    }
  });
  document.getElementById('addCustomToCartBtn').addEventListener('click', (e) => {
    const cm = state.customModal;
    const unitPrice = computeClientCustomUnitPrice();
    const customObj = cm.item.customizable
      ? {
        size: cm.size,
        temperature: cm.temperature,
        shot: cm.shot,
        milk: cm.milk,
        sweetness: cm.sweetness,
        iceLevel: cm.iceLevel,
        toppings: [...cm.toppings],
        note: cm.note.trim()
      }
      : { note: cm.note.trim() };
    addItemToCart(cm.item, cm.qty, customObj, unitPrice, e.currentTarget);
    document.getElementById('customModal').classList.add('hidden');
  });

  document.getElementById('openCartBtn').addEventListener('click', () => {
    renderCart();
    document.getElementById('cartDrawer').classList.remove('hidden');
  });
  document.getElementById('cartItemsContainer').addEventListener('click', (e) => {
    const rem = e.target.closest('[data-cart-remove]');
    if (rem) {
      state.cart.splice(Number(rem.dataset.cartRemove), 1);
      saveCartToStorage();
      renderCart();
      return;
    }
    const inc = e.target.closest('[data-cart-inc]');
    if (inc) {
      state.cart[Number(inc.dataset.cartInc)].quantity += 1;
      saveCartToStorage();
      renderCart();
      return;
    }
    const dec = e.target.closest('[data-cart-dec]');
    if (dec) {
      const idx = Number(dec.dataset.cartDec);
      if (state.cart[idx].quantity > 1) state.cart[idx].quantity -= 1;
      else state.cart.splice(idx, 1);
      saveCartToStorage();
      renderCart();
    }
  });

  document.querySelectorAll('.pay-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.paymentMethod = btn.dataset.pay;
      document.querySelectorAll('.pay-tab').forEach((b) => b.classList.toggle('active', b === btn));
      document.getElementById('payEwalletPanel').classList.toggle('hidden', state.paymentMethod !== 'e-wallet');
      document.getElementById('payCashPanel').classList.toggle('hidden', state.paymentMethod !== 'cash');
    });
  });
  document.getElementById('ewalletProviderGrid').addEventListener('click', (e) => {
    const chip = e.target.closest('[data-ew]');
    if (!chip) return;
    state.selectedEwallet = chip.dataset.ew;
    renderPaymentPanels(getCartTotals().total);
  });
  document.getElementById('quickCashButtons').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-cash-preset]');
    if (!btn) return;
    document.getElementById('cashReceivedInput').value = btn.dataset.cashPreset;
    updateCashChangeDisplay(true);
  });
  document.getElementById('cashReceivedInput').addEventListener('input', () => updateCashChangeDisplay(true));
  document.getElementById('submitCheckoutBtn').addEventListener('click', submitCheckout);
  document.getElementById('printReceiptBtn').addEventListener('click', () => window.print());

  document.getElementById('refreshOrdersBtn').addEventListener('click', loadOrders);
  document.getElementById('ordersList').addEventListener('click', async (e) => {
    const recBtn = e.target.closest('[data-view-receipt]');
    if (recBtn) {
      showReceiptModal(JSON.parse(recBtn.dataset.viewReceipt));
      return;
    }
    const stBtn = e.target.closest('[data-next-status]');
    if (stBtn) {
      try {
        await apiFetch(`/api/orders/${stBtn.dataset.nextStatus}/status`, {
          method: 'PATCH',
          body: JSON.stringify({ order_status: stBtn.dataset.status })
        });
        showToast('Status pesanan diperbarui.', 'success');
        loadOrders();
      } catch (err) {
        showToast(err.message, 'error');
      }
    }
  });

  document.getElementById('openAuthBtn').addEventListener('click', () => {
    document.getElementById('authModal').classList.remove('hidden');
  });
  document.querySelectorAll('.auth-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.auth-tab').forEach((b) => b.classList.toggle('active', b === btn));
      const isLogin = btn.dataset.auth === 'login';
      document.getElementById('loginForm').classList.toggle('hidden', !isLogin);
      document.getElementById('registerForm').classList.toggle('hidden', isLogin);
    });
  });
  document.querySelectorAll('[data-demo]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const u = btn.dataset.demo;
      document.getElementById('loginUsername').value = u;
      document.getElementById('loginPassword').value = DEMO_CREDENTIALS[u];
    });
  });
  document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          username: document.getElementById('loginUsername').value,
          password: document.getElementById('loginPassword').value
        })
      });
      await refreshSession();
      document.getElementById('authModal').classList.add('hidden');
      showToast(`Selamat datang, ${state.user.full_name}!`, 'success');
      loadOrders();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('registerForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          username: document.getElementById('regUsername').value,
          full_name: document.getElementById('regFullName').value,
          email: document.getElementById('regEmail').value,
          phone: document.getElementById('regPhone').value,
          password: document.getElementById('regPassword').value
        })
      });
      showToast('Registrasi berhasil! Silakan login dengan akun baru.', 'success');
      document.querySelector('[data-auth="login"]').click();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('logoutBtn').addEventListener('click', async () => {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST', body: '{}' });
      await refreshSession();
      switchTab('menu');
      showToast('Berhasil keluar.', 'info');
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('openNewItemBtn').addEventListener('click', () => openItemFormModal(null));
  document.getElementById('itemForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('itemFormId').value;
    const payload = {
      sku: document.getElementById('itemSku').value,
      name: document.getElementById('itemName').value,
      category: document.getElementById('itemCategory').value,
      image_key: document.getElementById('itemImageKey').value,
      origin: document.getElementById('itemOrigin').value,
      roast_level: document.getElementById('itemRoast').value,
      base_price: Number(document.getElementById('itemPrice').value),
      stock: Number(document.getElementById('itemStock').value),
      description: document.getElementById('itemDescription').value,
      customizable: document.getElementById('itemCustomizable').checked,
      is_active: document.getElementById('itemIsActive').checked
    };
    try {
      if (id) {
        await apiFetch(`/api/admin/items/${id}`, { method: 'PUT', body: JSON.stringify(payload) });
        showToast('Item berhasil diperbarui.', 'success');
      } else {
        await apiFetch('/api/admin/items', { method: 'POST', body: JSON.stringify(payload) });
        showToast('Item baru berhasil ditambahkan.', 'success');
      }
      document.getElementById('itemFormModal').classList.add('hidden');
      loadManageItems();
      loadMenu();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('manageItemsTbody').addEventListener('click', async (e) => {
    const editBtn = e.target.closest('[data-edit-item]');
    if (editBtn) {
      const item = state.manageItems.find((i) => i.id === Number(editBtn.dataset.editItem));
      if (item) openItemFormModal(item);
      return;
    }
    const restockBtn = e.target.closest('[data-restock-item]');
    if (restockBtn) {
      const item = state.manageItems.find((i) => i.id === Number(restockBtn.dataset.restockItem));
      if (!item) return;
      await apiFetch(`/api/admin/items/${item.id}`, {
        method: 'PUT',
        body: JSON.stringify({ stock: item.stock + 10 })
      });
      showToast(`Stok ${item.name} ditambah +10.`, 'success');
      loadManageItems();
      loadMenu();
      return;
    }
    const delBtn = e.target.closest('[data-delete-item]');
    if (delBtn) {
      const id = Number(delBtn.dataset.deleteItem);
      if (!confirm('Hapus item menu ini secara permanen?')) return;
      try {
        await apiFetch(`/api/admin/items/${id}`, { method: 'DELETE' });
        showToast('Item menu dihapus.', 'info');
        loadManageItems();
        loadMenu();
      } catch (err) {
        showToast(err.message, 'error');
      }
    }
  });

  document.getElementById('refreshSecurityBtn').addEventListener('click', loadSecurityConsole);
  document.getElementById('simulateAnomalyBtn').addEventListener('click', async () => {
    try {
      await apiFetch('/api/security/simulate-anomaly', {
        method: 'POST',
        body: JSON.stringify({ kind: 'CRITICAL' })
      });
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('createBackupBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/backups', { method: 'POST', body: '{}' });
      showToast(`Backup terenkripsi dibuat: ${res.backup.filename}`, 'success');
      loadSecurityConsole();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('alertsFeed').addEventListener('click', async (e) => {
    const ackBtn = e.target.closest('[data-ack-alert]');
    if (ackBtn) {
      await apiFetch(`/api/security/alerts/${ackBtn.dataset.ackAlert}/ack`, {
        method: 'POST',
        body: JSON.stringify({ status: 'RESOLVED' })
      });
      showToast('Alert ditandai selesai.', 'success');
      loadSecurityConsole();
      return;
    }
    const blkBtn = e.target.closest('[data-block-ip]');
    if (blkBtn) {
      try {
        await apiFetch('/api/security/block-ip', {
          method: 'POST',
          body: JSON.stringify({ ip_address: blkBtn.dataset.blockIp, reason: 'Anomali keamanan terdeteksi' })
        });
        showToast(`IP ${blkBtn.dataset.blockIp} diblokir.`, 'success');
        loadSecurityConsole();
      } catch (err) {
        showToast(err.message, 'error');
      }
    }
  });
  document.getElementById('backupList').addEventListener('click', async (e) => {
    const verBtn = e.target.closest('[data-verify-backup]');
    if (verBtn) {
      try {
        const res = await apiFetch('/api/backups/verify', {
          method: 'POST',
          body: JSON.stringify({ filename: verBtn.dataset.verifyBackup })
        });
        showToast(`Backup valid (${res.counts.orders} order, ${res.counts.menu_items} item).`, 'success');
        loadSecurityConsole();
      } catch (err) {
        showToast(err.message, 'error');
        loadSecurityConsole();
      }
      return;
    }
    const rstBtn = e.target.closest('[data-restore-backup]');
    if (rstBtn) {
      const fname = rstBtn.dataset.restoreBackup;
      if (!confirm(`Restore database dari backup ${fname}? Safety snapshot akan dibuat otomatis sebelum restore.`)) return;
      try {
        await apiFetch('/api/backups/restore', {
          method: 'POST',
          body: JSON.stringify({ filename: fname })
        });
        showToast('Database berhasil di-restore dari backup terenkripsi!', 'success');
        loadSecurityConsole();
        loadMenu();
      } catch (err) {
        showToast(err.message, 'error');
      }
    }
  });
  document.getElementById('blockIpForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await apiFetch('/api/security/block-ip', {
        method: 'POST',
        body: JSON.stringify({
          ip_address: document.getElementById('blockIpInput').value,
          reason: document.getElementById('blockReasonInput').value
        })
      });
      e.target.reset();
      showToast('IP berhasil diblokir.', 'success');
      loadSecurityConsole();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });
  document.getElementById('blockedIpsList').addEventListener('click', async (e) => {
    const unb = e.target.closest('[data-unblock-ip]');
    if (!unb) return;
    await apiFetch(`/api/security/block-ip?ip=${encodeURIComponent(unb.dataset.unblockIp)}`, { method: 'DELETE' });
    showToast('IP dibuka blokirnya.', 'info');
    loadSecurityConsole();
  });
});
