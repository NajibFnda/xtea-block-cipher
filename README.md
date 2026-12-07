# XTEA Block Cipher Studio

Aplikasi web interaktif untuk mempelajari dan menguji algoritma kriptografi **XTEA-64/128** (*eXtended Tiny Encryption Algorithm*, Needham & Wheeler, 1997) yang diimplementasikan dari nol menggunakan Vanilla JavaScript tanpa pustaka kriptografi eksternal ataupun Web Crypto API untuk proses cipher.

Dibuat oleh **Muhammad Najib Finanda (`A11.2024.15668`)** untuk **Mata Kuliah Kriptografi**.

## Spesifikasi Algoritma

Implementasi inti berada di `xtea.js` dengan parameter berikut:

| Parameter | Nilai |
| --- | --- |
| Algoritma | XTEA-64/128 (jaringan Feistel ARX) |
| Ukuran blok | 64-bit (8 byte), diproses sebagai dua `uint32` Big-Endian (`v0` dan `v1`) |
| Ukuran kunci | 128-bit (16 byte), dipecah menjadi empat sub-kunci `uint32` (`K0`, `K1`, `K2`, `K3`) |
| Jumlah putaran | 32 siklus (64 putaran Feistel) |
| Konstanta `DELTA` | `0x9E3779B9` |
| Padding | PKCS#7 (kelipatan 8 byte) dengan validasi ketat untuk ECB & CBC; tanpa padding (0 byte) untuk mode stream CFB & OFB |
| Mode operasi | ECB (*Electronic Codebook*), CBC (*Cipher Block Chaining*), CFB (*Cipher Feedback* 8-bit & 64-bit), dan OFB (*Output Feedback* 8-bit & 64-bit) dengan IV 64-bit / 16 karakter Hex |

## Fitur yang Tersedia

- Normalisasi kunci 128-bit secara langsung dari input UTF-8 atau Hex (otomatis di-pad `0x00` jika kurang dari 16 byte dan dipotong jika berlebih), dilengkapi tampilan 16 byte hasil normalisasi dan empat sub-kunci `K0..K3`.
- Enkripsi dan dekripsi teks UTF-8 dengan keluaran Hex atau Base64, tombol tukar output ke input untuk uji *round-trip*, salin ke clipboard, dan contoh pola berulang (`UDINUS26` x 3) untuk membandingkan ECB terhadap CBC, CFB, dan OFB secara langsung.
- Enkripsi dan dekripsi file biner maupun teks pada level byte (`.txt`, `.png`, `.jpg`, `.pdf`, `.enc`, dan lainnya) yang diproses lokal di browser, lengkap dengan checksum CRC-32 untuk memverifikasi kesamaan byte *round-trip* serta tombol unduh hasil.
- Block Inspector yang menampilkan setiap blok 8 byte terpisah menjadi paruh 32-bit (`v0 | v1`), representasi ASCII, sorotan byte padding PKCS#7, penandaan blok parsial tanpa padding beserta tooltip keystream untuk CFB/OFB, deteksi otomatis pola blok ciphertext identik pada mode ECB, dan paginasi 32 blok per halaman untuk file berukuran besar.
- Dukungan mode terang dan mode gelap tersimpan di `localStorage`, navigasi keyboard (`Tab`, panah pada tab dan pemilih mode), serta tata letak responsif hingga layar ponsel.

## Struktur Berkas

| Berkas | Fungsi |
| --- | --- |
| `index.html` | Struktur antarmuka web, kontrol konfigurasi kunci/mode, workspace teks & file, dan Block Inspector |
| `style.css` | Token warna mode terang/gelap dan tata letak responsif desktop, tablet, dan mobile |
| `app.js` | Kontroler antarmuka yang menghubungkan input pengguna dengan `XTEAEngine`, CRC-32, dan render Block Inspector |
| `xtea.js` | Mesin kriptografi XTEA murni (konversi UTF-8/Hex/Base64, normalisasi kunci, PKCS#7, ECB/CBC/CFB/OFB, dan analisis pola blok) |

## Cara Menjalankan

Aplikasi ini tidak membutuhkan proses build atau instalasi paket.

1. Klon repositori:
   ```bash
   git clone https://github.com/NajibFnda/xtea-block-cipher.git
   cd xtea-block-cipher
   ```
2. Buka `index.html` langsung di browser, atau jalankan server statis lokal:
   ```bash
   python3 -m http.server 8000
   ```
   Lalu buka `http://localhost:8000`.

## Catatan Kriptografi

Aplikasi ini ditujukan untuk pembelajaran dan inspeksi cara kerja *block cipher*. Pada mode ECB, blok plaintext 8 byte yang identik selalu menghasilkan blok ciphertext yang sama sehingga pola struktur data asli tetap terlihat. Mode CBC menyamarkan pengulangan tersebut dengan melakukan operasi XOR pada setiap blok plaintext menggunakan IV 64-bit dan blok ciphertext sebelumnya. Mode CFB dan OFB mengoperasikan *block cipher* layaknya *stream cipher* tanpa padding (mendukung segmen umpan balik 8-bit maupun 64-bit): CFB mengumpan balik ciphertext ke antrian 64-bit, sedangkan OFB mengumpan balik output keystream sehingga kesalahan 1-bit tidak menjalar ke blok berikutnya. Untuk kebutuhan produksi modern, gunakan algoritma berblok 128-bit terstandarisasi seperti AES-GCM.
