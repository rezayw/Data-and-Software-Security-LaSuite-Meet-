# 🔐 LaSuite Meet — OAuth2 `scope:email` Misuse  
Short, visual, and easier to read.

## 🎯 Goal  
Mencegah dan mendeteksi penyalahgunaan **OAuth2 `scope=email`**, termasuk akses email user tanpa izin atau tanpa kebutuhan fungsional.

---

# 🩹 Patches for Hardening (`patches/`)

## 🔧 Scope `email` Enforcement
- 🔒 Validasi **server-side** bahwa `scope=email` hanya boleh diberikan kepada client yang diizinkan.  
- 🎯 Gunakan **whitelist** untuk aplikasi yang memang membutuhkan email.  
- 🚫 Tolak token request jika user tidak memberikan konsen eksplisit untuk akses email.  
- 🧩 Buat mapping: *role/user → kebutuhan email → allowed scopes*.  
- 🧪 Hindari default-grant: email tidak boleh diberikan tanpa request eksplisit.

## 🛡 Sensitive Data Handling
- 🔏 Enkripsi email dalam database atau storage internal.  
- ✂️ Hindari penulisan email ke logs atau debug output.  
- 📦 Nonaktifkan endpoint lama yang masih mengembalikan email secara otomatis.  
- 🚧 Minimalkan exposure: gunakan masking email untuk tampilan tertentu (opsional).

---

# 🕵️ Security Testing (`security-testing/`)

## 🎯 Pentesting `scope=email` Misuse
- 🔍 Enumerasi apakah aplikasi bisa meminta `scope=email` walau tidak terdaftar untuk itu.  
- 🧪 Modifikasi parameter `scope` pada proses login/consent (scope injection/inflation).  
- 🛑 Uji apakah API **menolak** akses email jika token tidak memiliki `scope=email`.  
- 🧨 Coba akses endpoint profil/email dengan token minimal permissions.  
- 🔁 Tes apakah refresh token dapat digunakan untuk mendapatkan scope baru (scope escalation).  
- 📂 Verifikasi bahwa email tidak muncul di endpoint lain (IDOR/BAC).

---

# 📊 Monitoring

## 👀 Observability & Alerts
- 🧭 Log setiap permintaan `scope=email` beserta client_id dan user_id.  
- 🚨 Buat alert jika terjadi anomali:  
  - Banyak permintaan `scope=email` dari satu aplikasi  
  - Permintaan di luar jam normal  
  - Aplikasi yang sebelumnya tidak pernah meminta email  
- 📈 Audit pemanggilan endpoint email secara berkala untuk mendeteksi scraping.

---
