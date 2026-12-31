# FileManager-RUST

Android File Manager (Android 7.0+) dengan inti Rust: kelola file, temukan dan buka file terenkripsi.

## Mengunduh APK

Setiap push menjalankan workflow **Build APK** di GitHub Actions.

1. Buka tab **Actions**, pilih hasil build terbaru yang bercentang hijau.
2. Unduh **FileManager-apk** di bagian Artifacts (perlu login GitHub), lalu ekstrak.
3. Pasang `FileManager.apk`, izinkan instalasi dan akses semua file.

Tiap build memakai kunci tanda tangan baru. Hapus versi lama sebelum memasang versi baru
(file Anda tidak ikut terhapus).

## Membuat APK di komputer Linux
Pasang Rust, JDK 17+, Android SDK dan NDK, set `ANDROID_HOME`, lalu jalankan `bash build.sh`.

## Cara pakai
- Ketuk: buka folder atau lihat file (gambar, teks, atau hex).
- Tekan lama: ganti nama, salin, pindahkan, info, hapus, enkripsi.
- **🔒 Terenkripsi**: cari semua file terenkripsi di folder ini dan subfoldernya.

## File terenkripsi
| Jenis | Terdeteksi | Bisa dibuka |
|---|---|---|
| `.rfm` (buatan aplikasi ini) | ya | ya |
| OpenSSL AES-256-CBC PBKDF2 | ya | ya |
| age, PGP, ZIP/PDF/Office berpassword, LUKS, KeePass | ya | belum |
| `.enc`, `.aes`, `.axx`, `.hc`, `.vc` | dari ekstensi | belum |

Membuat file OpenSSL yang bisa dibuka aplikasi:

    openssl enc -aes-256-cbc -pbkdf2 -salt -in rahasia.txt -out rahasia.enc

## Keamanan dan batasan
- `.rfm`: ChaCha20-Poly1305, kunci dari PBKDF2-SHA256 600.000 iterasi. Kode kriptografinya ditulis
  sendiri (lolos test vector resmi) tetapi **belum diaudit**; jangan jadikan satu-satunya pelindung
  data yang sangat penting.
- Lupa password = data tidak bisa dipulihkan.
- Hasil dekripsi hanya ditampilkan dari memori, tidak ditulis ke penyimpanan.
- Format OpenSSL tidak punya pemeriksaan keutuhan: password salah sesekali bisa menampilkan data acak.
- Enkripsi/dekripsi maksimal 32 MB per file. Hapus bersifat permanen (tanpa tempat sampah).
- Belum ada "buka dengan aplikasi lain".

## Struktur
- `src/` Rust: operasi file, deteksi, kriptografi, jembatan JNI (tanpa crate luar)
- `java/` tampilan Android saja
