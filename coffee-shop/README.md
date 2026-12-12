# Flow Coffee — Artisan Coffee Shop & Secure POS

Website Coffee Shop lengkap dengan fitur **Manage Item**, **Custom Item**, **Keranjang Belanja**, pembayaran **E-Wallet** & **Cash**, sistem **Keamanan Berlapis**, **Backup Terenkripsi AES-256-GCM**, **Deteksi Anomali Real-Time** ke **Admin** dan **Manager**, serta variasi animasi UI interaktif.

## Fitur Utama

1. **Menu & Animasi Interaktif**: Katalog kopi Nusantara, Manual Brew, Signature Cold, Non-Coffee/Matcha, dan Artisan Pastry dengan animasi kartu bertahap, ilustrasi SVG hidup (uap kopi panas, gelembung soda/es, shimmer hover), serta efek fly-to-cart.
2. **Custom Item**: Atur ukuran (`Regular`/`Large`/`Jumbo`), suhu (`Hot`/`Iced`/`Ice Blended`), espresso shot (`Single`/`Double`/`Ristretto`/`Decaf`), pilihan susu (`Fresh`/`Oat`/`Soy`/`Almond`/`Black`), level gula (`0%-100%`), level es, multi-topping, dan catatan barista dengan animasi kalkulasi harga otomatis.
3. **Keranjang & Checkout**:
   - **E-Wallet**: QRIS, GoPay, OVO, DANA, ShopeePay (QR dinamis dengan animasi laser scan dan nomor akun terenkripsi AES-256-GCM + masked).
   - **Cash (Tunai)**: Tombol nominal cepat (Uang Pas, Rp 50.000, Rp 100.000, Rp 200.000), validasi kecukupan tunai, hitung kembalian otomatis, dan konfeti konfirmasi saat transaksi selesai.
   - Struk digital dengan tanda tangan integritas `HMAC-SHA256`.
4. **Manage Item (Admin & Manager)**: Tambah, edit, restock cepat (+10), aktif/nonaktif, dan hapus item menu.
5. **Keamanan Berlapis & Backup Terenkripsi**:
   - Password hashing `scrypt` + salt & `timingSafeEqual`, session cookie `HttpOnly` + `SameSite=Strict`, proteksi `X-CSRF-Token`.
   - Enkripsi `AES-256-GCM` untuk data sensitif dan backup vault (`gzip` + `AES-256-GCM` + `HMAC-SHA256`).
   - Audit Log berbasis **SHA-256 Hash-Chain** anti-manipulasi.
6. **Deteksi Anomali & Alert ke Admin maupun Manager**:
   - Notifikasi real-time **SSE** & inbox persisten untuk **Admin** dan **Manager** saat terjadi Brute Force, SQLi/XSS, RBAC violation, manipulasi harga, velocity spike, penurunan harga/stok drastis, atau manipulasi backup.

## Cara Menjalankan

```powershell
cd d:\PM\coffee-shop
node src/server.js
```

Buka browser ke `http://127.0.0.1:3000`.

## Akun Demo

| Peran | Username | Password |
|---|---|---|
| **Admin** | `admin` | `Admin@Kopi2026!` |
| **Manager** | `manager` | `Manager@Kopi2026!` |
| **Kasir** | `kasir` | `Kasir@Kopi2026!` |
| **Pelanggan** | `pelanggan` | `KopiEnak123!` |

## Menjalankan Uji Otomatis

```powershell
cd d:\PM\coffee-shop
node --test tests/app.test.js
```
