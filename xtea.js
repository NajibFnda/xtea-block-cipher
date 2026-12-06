/**
 * XTEA Block Cipher Engine (Pure Vanilla JavaScript — From Scratch)
 * =================================================================
 * Algoritma : XTEA (eXtended Tiny Encryption Algorithm, Needham & Wheeler 1997)
 * Blok      : 64-bit (8 byte) diproses sebagai dua uint32 Big-Endian (DataView)
 * Kunci     : 128-bit (16 byte) dibagi menjadi empat sub-kunci uint32 Big-Endian
 * Putaran   : 32 siklus (64 Feistel rounds), DELTA = 0x9E3779B9
 * Padding   : PKCS#7 (kelipatan 8 byte) dengan validasi unpadding ketat
 * Mode      : ECB (Electronic Codebook) & CBC (Cipher Block Chaining, IV 64-bit)
 *
 * Implementasi murni tanpa library kriptografi eksternal ataupun Web Crypto API
 * untuk proses enkripsi/dekripsi.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.XTEAEngine = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const BLOCK_SIZE = 8;        // 64-bit
  const KEY_SIZE = 16;         // 128-bit
  const DEFAULT_ROUNDS = 32;   // 32 siklus = 64 Feistel rounds
  const DELTA = 0x9E3779B9;    // floor((sqrt(5) - 1) * 2^31)

  const textEncoder = new TextEncoder();
  const textDecoderStrict = new TextDecoder('utf-8', { fatal: true });

  // =========================================================================
  // 1. Utilitas Konversi Data (UTF-8, Hex, Base64, Random)
  // =========================================================================

  /**
   * Mengonversi string UTF-8 ke Uint8Array.
   * @param {string} str
   * @returns {Uint8Array}
   */
  function utf8ToBytes(str) {
    return textEncoder.encode(String(str));
  }

  /**
   * Mengonversi Uint8Array ke string UTF-8 dengan validasi ketat.
   * @param {Uint8Array} bytes
   * @returns {string}
   */
  function bytesToUtf8(bytes) {
    try {
      return textDecoderStrict.decode(bytes);
    } catch (_err) {
      throw new Error(
        'Hasil dekripsi bukan teks UTF-8 yang valid. Pastikan Kunci, IV (pada mode CBC), dan Mode Operasi sama persis dengan saat enkripsi.'
      );
    }
  }

  /**
   * Mengonversi Uint8Array menjadi string Heksadesimal huruf kapital.
   * @param {Uint8Array} bytes
   * @param {string} [separator='']
   * @returns {string}
   */
  function bytesToHex(bytes, separator = '') {
    const parts = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      parts[i] = bytes[i].toString(16).padStart(2, '0').toUpperCase();
    }
    return parts.join(separator);
  }

  /**
   * Mengonversi string Heksadesimal menjadi Uint8Array dengan validasi ketat.
   * @param {string} hexStr
   * @param {string} [label='Hex']
   * @returns {Uint8Array}
   */
  function hexToBytes(hexStr, label = 'Hex') {
    const cleaned = String(hexStr || '').replace(/\s+/g, '');
    if (cleaned.length === 0) {
      return new Uint8Array(0);
    }
    if (cleaned.length % 2 !== 0) {
      throw new Error(
        `Format ${label} tidak valid: jumlah karakter heksadesimal harus genap (ditemukan ${cleaned.length} karakter).`
      );
    }
    if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
      throw new Error(
        `Format ${label} tidak valid: hanya karakter 0-9 dan A-F yang diperbolehkan.`
      );
    }
    const bytes = new Uint8Array(cleaned.length / 2);
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
    }
    return bytes;
  }

  /**
   * Mengonversi Uint8Array ke Base64 secara aman untuk ukuran data besar.
   * @param {Uint8Array} bytes
   * @returns {string}
   */
  function bytesToBase64(bytes) {
    const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    let result = '';
    const len = bytes.length;
    for (let i = 0; i < len; i += 3) {
      const b0 = bytes[i];
      const hasB1 = i + 1 < len;
      const hasB2 = i + 2 < len;
      const b1 = hasB1 ? bytes[i + 1] : 0;
      const b2 = hasB2 ? bytes[i + 2] : 0;

      const triplet = (b0 << 16) | (b1 << 8) | b2;
      result += alphabet[(triplet >>> 18) & 0x3f];
      result += alphabet[(triplet >>> 12) & 0x3f];
      result += hasB1 ? alphabet[(triplet >>> 6) & 0x3f] : '=';
      result += hasB2 ? alphabet[triplet & 0x3f] : '=';
    }
    return result;
  }

  /**
   * Mengonversi string Base64 ke Uint8Array dengan validasi ketat (pure JS).
   * @param {string} base64Str
   * @returns {Uint8Array}
   */
  function base64ToBytes(base64Str) {
    const cleaned = String(base64Str || '').replace(/\s+/g, '');
    if (cleaned.length === 0) {
      return new Uint8Array(0);
    }
    if (cleaned.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(cleaned)) {
      throw new Error(
        'Format Base64 tidak valid. Pastikan ciphertext tidak terpotong dan sesuai format Base64.'
      );
    }

    const lookup = new Int16Array(128).fill(-1);
    const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    for (let i = 0; i < alphabet.length; i++) {
      lookup[alphabet.charCodeAt(i)] = i;
    }

    let padChars = 0;
    if (cleaned.endsWith('==')) padChars = 2;
    else if (cleaned.endsWith('=')) padChars = 1;

    const outputLen = (cleaned.length / 4) * 3 - padChars;
    const output = new Uint8Array(outputLen);
    let outIdx = 0;

    for (let i = 0; i < cleaned.length; i += 4) {
      const c0 = lookup[cleaned.charCodeAt(i)];
      const c1 = lookup[cleaned.charCodeAt(i + 1)];
      const c2 = cleaned[i + 2] === '=' ? 0 : lookup[cleaned.charCodeAt(i + 2)];
      const c3 = cleaned[i + 3] === '=' ? 0 : lookup[cleaned.charCodeAt(i + 3)];

      if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
        throw new Error('Karakter Base64 tidak valid ditemukan pada ciphertext.');
      }

      const triplet = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
      if (outIdx < outputLen) output[outIdx++] = (triplet >>> 16) & 0xff;
      if (outIdx < outputLen) output[outIdx++] = (triplet >>> 8) & 0xff;
      if (outIdx < outputLen) output[outIdx++] = triplet & 0xff;
    }

    return output;
  }

  /**
   * Menghasilkan byte acak kriptografis (CSPRNG) untuk Key/IV generator.
   * @param {number} length
   * @returns {Uint8Array}
   */
  function getRandomBytes(length) {
    const out = new Uint8Array(length);
    if (
      typeof globalThis !== 'undefined' &&
      globalThis.crypto &&
      typeof globalThis.crypto.getRandomValues === 'function'
    ) {
      globalThis.crypto.getRandomValues(out);
    } else {
      for (let i = 0; i < length; i++) {
        out[i] = Math.floor(Math.random() * 256);
      }
    }
    return out;
  }

  /**
   * Menghasilkan kunci acak 128-bit (16 karakter ASCII aman atau 32 karakter Hex).
   * @param {'utf8'|'hex'} [format='utf8']
   * @returns {string}
   */
  function generateRandomKey(format = 'utf8') {
    if (format === 'hex') {
      return bytesToHex(getRandomBytes(KEY_SIZE));
    }
    const charset =
      'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*-_';
    const randomBytes = getRandomBytes(KEY_SIZE);
    let key = '';
    for (let i = 0; i < KEY_SIZE; i++) {
      key += charset[randomBytes[i] % charset.length];
    }
    return key;
  }

  /**
   * Menghasilkan IV acak 64-bit (8 byte / 16 karakter Hex).
   * @returns {string}
   */
  function generateRandomIV() {
    return bytesToHex(getRandomBytes(BLOCK_SIZE));
  }

  // =========================================================================
  // 2. Normalisasi Kunci 128-bit & Validasi IV 64-bit
  // =========================================================================

  /**
   * Menormalisasi kunci menjadi tepat 16 byte (128-bit):
   * - Jika < 16 byte: di-pad dengan byte 0x00 di sebelah kanan.
   * - Jika > 16 byte: dipotong menjadi 16 byte pertama.
   * - Dipecah menjadi 4 sub-kunci uint32 Big-Endian menggunakan DataView.
   *
   * @param {string|Uint8Array} keyInput
   * @param {'utf8'|'hex'} [format='utf8']
   * @returns {{
   *   keyBytes: Uint8Array,
   *   subkeys: Uint32Array,
   *   originalLength: number,
   *   status: 'empty'|'padded'|'exact'|'truncated',
   *   paddedBytes: number,
   *   truncatedBytes: number,
   *   keyHex: string,
   *   subkeysHex: string[]
   * }}
   */
  function normalizeKey(keyInput, format = 'utf8') {
    let rawBytes;
    if (keyInput instanceof Uint8Array) {
      rawBytes = keyInput;
    } else if (format === 'hex') {
      rawBytes = hexToBytes(keyInput, 'Kunci Hex');
    } else {
      rawBytes = utf8ToBytes(keyInput || '');
    }

    const originalLength = rawBytes.length;
    const keyBytes = new Uint8Array(KEY_SIZE); // otomatis terisi 0x00
    const copyLen = Math.min(originalLength, KEY_SIZE);
    for (let i = 0; i < copyLen; i++) {
      keyBytes[i] = rawBytes[i];
    }

    let status = 'exact';
    let paddedBytes = 0;
    let truncatedBytes = 0;
    if (originalLength === 0) {
      status = 'empty';
      paddedBytes = KEY_SIZE;
    } else if (originalLength < KEY_SIZE) {
      status = 'padded';
      paddedBytes = KEY_SIZE - originalLength;
    } else if (originalLength > KEY_SIZE) {
      status = 'truncated';
      truncatedBytes = originalLength - KEY_SIZE;
    }

    // Ekstrak 4 sub-kunci uint32 Big-Endian menggunakan DataView
    const view = new DataView(
      keyBytes.buffer,
      keyBytes.byteOffset,
      keyBytes.byteLength
    );
    const subkeys = new Uint32Array(4);
    const subkeysHex = new Array(4);
    for (let i = 0; i < 4; i++) {
      subkeys[i] = view.getUint32(i * 4, false) >>> 0;
      subkeysHex[i] = '0x' + subkeys[i].toString(16).padStart(8, '0').toUpperCase();
    }

    return {
      keyBytes,
      subkeys,
      originalLength,
      status,
      paddedBytes,
      truncatedBytes,
      keyHex: bytesToHex(keyBytes, ' '),
      subkeysHex,
    };
  }

  /**
   * Memvalidasi dan mengonversi IV 64-bit (8 byte / 16 karakter Hex).
   * @param {string|Uint8Array} ivInput
   * @returns {Uint8Array}
   */
  function parseIV(ivInput) {
    if (ivInput instanceof Uint8Array) {
      if (ivInput.length !== BLOCK_SIZE) {
        throw new Error(
          `IV harus tepat 8 byte (64-bit), diterima ${ivInput.length} byte.`
        );
      }
      return ivInput.slice();
    }

    const cleaned = String(ivInput || '').replace(/\s+/g, '');
    if (cleaned.length === 0) {
      throw new Error(
        'Mode CBC memerlukan IV 64-bit (16 karakter Heksadesimal). Masukkan IV atau klik "Generate Random IV".'
      );
    }
    if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
      throw new Error(
        'IV tidak valid: hanya karakter Heksadesimal (0-9, A-F) yang diperbolehkan.'
      );
    }
    if (cleaned.length !== 16) {
      throw new Error(
        `IV pada mode CBC harus tepat 16 karakter Hex (8 byte / 64-bit), saat ini ${cleaned.length} karakter.`
      );
    }
    return hexToBytes(cleaned, 'IV');
  }

  // =========================================================================
  // 3. Inti Algoritma XTEA (Blok 64-bit, 32 Siklus / 64 Feistel Rounds)
  // =========================================================================

  /**
   * Mengenkripsi satu blok 8 byte (64-bit) menggunakan XTEA.
   * Menggunakan DataView Big-Endian dan operasi unsigned 32-bit (>>> 0).
   *
   * @param {Uint8Array} block8 - Array 8 byte
   * @param {Uint32Array} subkeys - 4 sub-kunci uint32
   * @param {number} [rounds=32] - Jumlah siklus (32 siklus = 64 Feistel rounds)
   * @returns {Uint8Array}
   */
  function encryptBlock(block8, subkeys, rounds = DEFAULT_ROUNDS) {
    const inView = new DataView(block8.buffer, block8.byteOffset, BLOCK_SIZE);
    let v0 = inView.getUint32(0, false) >>> 0;
    let v1 = inView.getUint32(4, false) >>> 0;
    let sum = 0;

    for (let i = 0; i < rounds; i++) {
      // Feistel round ganjil: update v0
      const f1 = ((((v1 << 4) ^ (v1 >>> 5)) >>> 0) + v1) >>> 0;
      const k1 = (sum + subkeys[sum & 3]) >>> 0;
      v0 = (v0 + ((f1 ^ k1) >>> 0)) >>> 0;

      // Tambahkan konstanta penjadwalan kunci DELTA
      sum = (sum + DELTA) >>> 0;

      // Feistel round genap: update v1
      const f2 = ((((v0 << 4) ^ (v0 >>> 5)) >>> 0) + v0) >>> 0;
      const k2 = (sum + subkeys[(sum >>> 11) & 3]) >>> 0;
      v1 = (v1 + ((f2 ^ k2) >>> 0)) >>> 0;
    }

    const out = new Uint8Array(BLOCK_SIZE);
    const outView = new DataView(out.buffer);
    outView.setUint32(0, v0 >>> 0, false);
    outView.setUint32(4, v1 >>> 0, false);
    return out;
  }

  /**
   * Mendekripsi satu blok 8 byte (64-bit) menggunakan XTEA.
   * Menggunakan DataView Big-Endian dan operasi unsigned 32-bit (>>> 0).
   *
   * @param {Uint8Array} block8 - Array 8 byte
   * @param {Uint32Array} subkeys - 4 sub-kunci uint32
   * @param {number} [rounds=32] - Jumlah siklus (32 siklus = 64 Feistel rounds)
   * @returns {Uint8Array}
   */
  function decryptBlock(block8, subkeys, rounds = DEFAULT_ROUNDS) {
    const inView = new DataView(block8.buffer, block8.byteOffset, BLOCK_SIZE);
    let v0 = inView.getUint32(0, false) >>> 0;
    let v1 = inView.getUint32(4, false) >>> 0;
    let sum = Math.imul(DELTA, rounds) >>> 0;

    for (let i = 0; i < rounds; i++) {
      // Kebalikan Feistel round genap: pulihkan v1
      const f2 = ((((v0 << 4) ^ (v0 >>> 5)) >>> 0) + v0) >>> 0;
      const k2 = (sum + subkeys[(sum >>> 11) & 3]) >>> 0;
      v1 = (v1 - ((f2 ^ k2) >>> 0)) >>> 0;

      // Kurangi konstanta DELTA
      sum = (sum - DELTA) >>> 0;

      // Kebalikan Feistel round ganjil: pulihkan v0
      const f1 = ((((v1 << 4) ^ (v1 >>> 5)) >>> 0) + v1) >>> 0;
      const k1 = (sum + subkeys[sum & 3]) >>> 0;
      v0 = (v0 - ((f1 ^ k1) >>> 0)) >>> 0;
    }

    const out = new Uint8Array(BLOCK_SIZE);
    const outView = new DataView(out.buffer);
    outView.setUint32(0, v0 >>> 0, false);
    outView.setUint32(4, v1 >>> 0, false);
    return out;
  }

  /**
   * Operasi XOR per-byte untuk dua blok 8 byte (digunakan pada mode CBC).
   * @param {Uint8Array} a
   * @param {Uint8Array} b
   * @returns {Uint8Array}
   */
  function xorBlock(a, b) {
    const out = new Uint8Array(BLOCK_SIZE);
    for (let i = 0; i < BLOCK_SIZE; i++) {
      out[i] = a[i] ^ b[i];
    }
    return out;
  }

  // =========================================================================
  // 4. PKCS#7 Padding & Validasi Unpadding Ketat
  // =========================================================================

  /**
   * Menambahkan PKCS#7 padding agar panjang data menjadi kelipatan 8 byte.
   * Jika panjang data sudah kelipatan 8 byte, tetap ditambahkan 1 blok penuh (8 byte 0x08).
   *
   * @param {Uint8Array} data
   * @returns {{ padded: Uint8Array, padLen: number }}
   */
  function pkcs7Pad(data) {
    const padLen = BLOCK_SIZE - (data.length % BLOCK_SIZE);
    const padded = new Uint8Array(data.length + padLen);
    padded.set(data, 0);
    padded.fill(padLen, data.length);
    return { padded, padLen };
  }

  /**
   * Menghapus dan memvalidasi PKCS#7 padding secara ketat.
   * Memeriksa panjang blok, rentang nilai byte terakhir (1..8), dan konsistensi
   * seluruh byte padding di akhir data.
   *
   * @param {Uint8Array} data
   * @returns {{ unpadded: Uint8Array, padLen: number }}
   */
  function pkcs7Unpad(data) {
    if (!(data instanceof Uint8Array) || data.length === 0) {
      throw new Error(
        'Dekripsi gagal: data ciphertext kosong.'
      );
    }
    if (data.length % BLOCK_SIZE !== 0) {
      throw new Error(
        `Dekripsi gagal: panjang data (${data.length} byte) bukan kelipatan 8 byte (ukuran blok XTEA).`
      );
    }

    const padLen = data[data.length - 1];
    if (padLen < 1 || padLen > BLOCK_SIZE || padLen > data.length) {
      throw new Error(
        `Validasi PKCS#7 unpadding gagal: byte padding akhir bernilai 0x${padLen
          .toString(16)
          .padStart(2, '0')
          .toUpperCase()} (seharusnya antara 0x01 hingga 0x08). Kunci salah, IV tidak cocok, mode operasi berbeda, atau ciphertext telah berubah.`
      );
    }

    for (let i = data.length - padLen; i < data.length; i++) {
      if (data[i] !== padLen) {
        throw new Error(
          `Validasi PKCS#7 unpadding gagal: byte padding tidak konsisten pada indeks ke-${i} (ditemukan 0x${data[i]
            .toString(16)
            .padStart(2, '0')
            .toUpperCase()}, diharapkan 0x${padLen
            .toString(16)
            .padStart(2, '0')
            .toUpperCase()}). Periksa kembali Kunci, IV (pada mode CBC), dan Mode Operasi Anda.`
        );
      }
    }

    return {
      unpadded: data.slice(0, data.length - padLen),
      padLen,
    };
  }

  // =========================================================================
  // 5. Analisis Pola Blok & Generator Metadata Block Inspector
  // =========================================================================

  /**
   * Menganalisis seluruh blok ciphertext untuk mendeteksi pola blok identik (terutama pada ECB).
   * @param {Uint8Array} ciphertextBytes
   * @param {'ECB'|'CBC'} mode
   * @returns {{
   *   totalBlocks: number,
   *   hasDuplicatePatterns: boolean,
   *   duplicateGroupCount: number,
   *   affectedBlockCount: number,
   *   duplicateMap: Object.<string, { groupId: number, count: number, blockNumbers: number[] }>
   * }}
   */
  function analyzeCiphertextPatterns(ciphertextBytes, mode) {
    const totalBlocks = Math.floor(ciphertextBytes.length / BLOCK_SIZE);
    const occurrences = new Map();

    for (let i = 0; i < totalBlocks; i++) {
      const slice = ciphertextBytes.subarray(i * BLOCK_SIZE, (i + 1) * BLOCK_SIZE);
      const hex = bytesToHex(slice);
      let list = occurrences.get(hex);
      if (!list) {
        list = [];
        occurrences.set(hex, list);
      }
      list.push(i + 1); // nomor blok 1-based
    }

    const duplicateMap = Object.create(null);
    let duplicateGroupCount = 0;
    let affectedBlockCount = 0;

    for (const [hex, blockNumbers] of occurrences.entries()) {
      if (blockNumbers.length >= 2) {
        duplicateGroupCount++;
        affectedBlockCount += blockNumbers.length;
        duplicateMap[hex] = {
          groupId: duplicateGroupCount,
          count: blockNumbers.length,
          blockNumbers,
        };
      }
    }

    return {
      totalBlocks,
      mode,
      hasDuplicatePatterns: duplicateGroupCount > 0,
      duplicateGroupCount,
      affectedBlockCount,
      duplicateMap,
    };
  }

  /**
   * Membangun detail inspeksi per blok untuk rentang indeks tertentu (mendukung pagination file besar).
   * @param {Uint8Array} paddedPlaintext
   * @param {Uint8Array} ciphertextBytes
   * @param {number} padLen
   * @param {object} patternAnalysis
   * @param {number} [startBlock=0] - Indeks blok 0-based
   * @param {number} [limit=64] - Jumlah maksimum blok yang dikembalikan
   * @returns {Array<object>}
   */
  function getBlockInspectionRange(
    paddedPlaintext,
    ciphertextBytes,
    padLen,
    patternAnalysis,
    startBlock = 0,
    limit = 64
  ) {
    const totalBlocks = Math.floor(paddedPlaintext.length / BLOCK_SIZE);
    const endBlock = Math.min(totalBlocks, startBlock + limit);
    const blocks = [];

    for (let b = startBlock; b < endBlock; b++) {
      const offset = b * BLOCK_SIZE;
      const isLastBlock = b === totalBlocks - 1;
      const paddingStartInBlock = isLastBlock ? BLOCK_SIZE - padLen : BLOCK_SIZE;

      const pSlice = paddedPlaintext.subarray(offset, offset + BLOCK_SIZE);
      const cSlice = ciphertextBytes.subarray(offset, offset + BLOCK_SIZE);

      const plaintextBytesInfo = new Array(BLOCK_SIZE);
      const ciphertextHexBytes = new Array(BLOCK_SIZE);

      for (let j = 0; j < BLOCK_SIZE; j++) {
        const val = pSlice[j];
        const isPadding = j >= paddingStartInBlock;
        const isPrintable = !isPadding && val >= 0x20 && val <= 0x7e;
        plaintextBytesInfo[j] = {
          value: val,
          hex: val.toString(16).padStart(2, '0').toUpperCase(),
          ascii: isPrintable ? String.fromCharCode(val) : '·',
          isPrintable,
          isPadding,
        };
        ciphertextHexBytes[j] = cSlice[j]
          .toString(16)
          .padStart(2, '0')
          .toUpperCase();
      }

      const cipherHexCompact = ciphertextHexBytes.join('');
      const dupInfo = patternAnalysis.duplicateMap[cipherHexCompact] || null;

      blocks.push({
        blockNumber: b + 1,
        byteOffset: offset,
        plaintextBytes: plaintextBytesInfo,
        plaintextHex: plaintextBytesInfo.map((x) => x.hex).join(' '),
        ciphertextHexBytes,
        ciphertextHex: ciphertextHexBytes.join(' '),
        ciphertextHexCompact: cipherHexCompact,
        paddingCount: isLastBlock ? padLen : 0,
        isDuplicateCipher: Boolean(dupInfo),
        duplicateGroup: dupInfo ? dupInfo.groupId : null,
        duplicateCount: dupInfo ? dupInfo.count : 1,
      });
    }

    return blocks;
  }

  // =========================================================================
  // 6. Mode Operasi ECB & CBC (Level Byte & Teks)
  // =========================================================================

  /**
   * Mengenkripsi data Uint8Array menggunakan XTEA dalam mode ECB atau CBC.
   *
   * @param {Uint8Array} plaintextBytes
   * @param {object} options
   * @param {string|Uint8Array} options.key
   * @param {'utf8'|'hex'} [options.keyFormat='utf8']
   * @param {'ECB'|'CBC'} [options.mode='ECB']
   * @param {string|Uint8Array|null} [options.iv=null]
   * @param {number} [options.rounds=32]
   * @returns {object}
   */
  function encryptBytes(plaintextBytes, options = {}) {
    if (!(plaintextBytes instanceof Uint8Array)) {
      throw new Error('Data plaintext harus berupa Uint8Array.');
    }

    const mode = String(options.mode || 'ECB').toUpperCase();
    if (mode !== 'ECB' && mode !== 'CBC') {
      throw new Error(`Mode operasi "${mode}" tidak didukung. Gunakan ECB atau CBC.`);
    }

    const rounds = Number.isInteger(options.rounds) && options.rounds > 0
      ? options.rounds
      : DEFAULT_ROUNDS;

    const keyInfo = normalizeKey(options.key, options.keyFormat || 'utf8');
    const ivBytes = mode === 'CBC' ? parseIV(options.iv) : null;

    const { padded, padLen } = pkcs7Pad(plaintextBytes);
    const totalBlocks = padded.length / BLOCK_SIZE;
    const ciphertextBytes = new Uint8Array(padded.length);

    let prevBlock = ivBytes;
    for (let i = 0; i < totalBlocks; i++) {
      const offset = i * BLOCK_SIZE;
      const plainBlock = padded.subarray(offset, offset + BLOCK_SIZE);

      let cipherBlock;
      if (mode === 'ECB') {
        cipherBlock = encryptBlock(plainBlock, keyInfo.subkeys, rounds);
      } else {
        const xored = xorBlock(plainBlock, prevBlock);
        cipherBlock = encryptBlock(xored, keyInfo.subkeys, rounds);
        prevBlock = cipherBlock;
      }

      ciphertextBytes.set(cipherBlock, offset);
    }

    const patternAnalysis = analyzeCiphertextPatterns(ciphertextBytes, mode);

    return {
      operation: 'encrypt',
      mode,
      ciphertextBytes,
      paddedPlaintextBytes: padded,
      plaintextBytes,
      ivBytes,
      patternAnalysis,
      metrics: {
        algorithm: 'XTEA-64/128',
        blockSizeBits: 64,
        keySizeBits: 128,
        cycles: rounds,
        feistelRounds: rounds * 2,
        mode,
        inputBytes: plaintextBytes.length,
        outputBytes: ciphertextBytes.length,
        totalBlocks,
        paddingBytes: padLen,
        keyInfo,
        ivHex: ivBytes ? bytesToHex(ivBytes) : null,
      },
    };
  }

  /**
   * Mendekripsi data ciphertext Uint8Array menggunakan XTEA dalam mode ECB atau CBC.
   * Melakukan validasi PKCS#7 unpadding secara ketat.
   *
   * @param {Uint8Array} ciphertextBytes
   * @param {object} options
   * @param {string|Uint8Array} options.key
   * @param {'utf8'|'hex'} [options.keyFormat='utf8']
   * @param {'ECB'|'CBC'} [options.mode='ECB']
   * @param {string|Uint8Array|null} [options.iv=null]
   * @param {number} [options.rounds=32]
   * @returns {object}
   */
  function decryptBytes(ciphertextBytes, options = {}) {
    if (!(ciphertextBytes instanceof Uint8Array)) {
      throw new Error('Data ciphertext harus berupa Uint8Array.');
    }
    if (ciphertextBytes.length === 0) {
      throw new Error('Ciphertext kosong. Masukkan data ciphertext yang akan didekripsi.');
    }
    if (ciphertextBytes.length % BLOCK_SIZE !== 0) {
      throw new Error(
        `Panjang ciphertext tidak valid (${ciphertextBytes.length} byte). Ciphertext XTEA harus kelipatan 8 byte (64-bit).`
      );
    }

    const mode = String(options.mode || 'ECB').toUpperCase();
    if (mode !== 'ECB' && mode !== 'CBC') {
      throw new Error(`Mode operasi "${mode}" tidak didukung. Gunakan ECB atau CBC.`);
    }

    const rounds = Number.isInteger(options.rounds) && options.rounds > 0
      ? options.rounds
      : DEFAULT_ROUNDS;

    const keyInfo = normalizeKey(options.key, options.keyFormat || 'utf8');
    const ivBytes = mode === 'CBC' ? parseIV(options.iv) : null;

    const totalBlocks = ciphertextBytes.length / BLOCK_SIZE;
    const paddedPlaintextBytes = new Uint8Array(ciphertextBytes.length);

    let prevBlock = ivBytes;
    for (let i = 0; i < totalBlocks; i++) {
      const offset = i * BLOCK_SIZE;
      const cipherBlock = ciphertextBytes.subarray(offset, offset + BLOCK_SIZE);

      let plainBlock;
      if (mode === 'ECB') {
        plainBlock = decryptBlock(cipherBlock, keyInfo.subkeys, rounds);
      } else {
        const decrypted = decryptBlock(cipherBlock, keyInfo.subkeys, rounds);
        plainBlock = xorBlock(decrypted, prevBlock);
        prevBlock = cipherBlock;
      }

      paddedPlaintextBytes.set(plainBlock, offset);
    }

    // Validasi PKCS#7 unpadding secara ketat
    const { unpadded, padLen } = pkcs7Unpad(paddedPlaintextBytes);
    const patternAnalysis = analyzeCiphertextPatterns(ciphertextBytes, mode);

    return {
      operation: 'decrypt',
      mode,
      plaintextBytes: unpadded,
      paddedPlaintextBytes,
      ciphertextBytes,
      ivBytes,
      patternAnalysis,
      metrics: {
        algorithm: 'XTEA-64/128',
        blockSizeBits: 64,
        keySizeBits: 128,
        cycles: rounds,
        feistelRounds: rounds * 2,
        mode,
        inputBytes: ciphertextBytes.length,
        outputBytes: unpadded.length,
        totalBlocks,
        paddingBytes: padLen,
        keyInfo,
        ivHex: ivBytes ? bytesToHex(ivBytes) : null,
      },
    };
  }

  /**
   * Helper enkripsi teks UTF-8 ke format Hex atau Base64.
   * @param {string} text
   * @param {object} options
   * @param {'hex'|'base64'} [options.outputFormat='hex']
   */
  function encryptText(text, options = {}) {
    const plaintextBytes = utf8ToBytes(text);
    const result = encryptBytes(plaintextBytes, options);
    const outputFormat = String(options.outputFormat || 'hex').toLowerCase();
    const formattedCiphertext =
      outputFormat === 'base64'
        ? bytesToBase64(result.ciphertextBytes)
        : bytesToHex(result.ciphertextBytes);

    return {
      ...result,
      outputFormat,
      ciphertextText: formattedCiphertext,
      ciphertextHex: bytesToHex(result.ciphertextBytes),
      ciphertextBase64: bytesToBase64(result.ciphertextBytes),
    };
  }

  /**
   * Helper dekripsi teks dari format Hex atau Base64 kembali ke UTF-8.
   * @param {string} ciphertextStr
   * @param {object} options
   * @param {'hex'|'base64'} [options.inputFormat='hex']
   */
  function decryptText(ciphertextStr, options = {}) {
    const inputFormat = String(options.inputFormat || 'hex').toLowerCase();
    const trimmed = String(ciphertextStr || '').trim();
    if (!trimmed) {
      throw new Error('Input ciphertext kosong. Masukkan teks Hex atau Base64 untuk didekripsi.');
    }

    const ciphertextBytes =
      inputFormat === 'base64'
        ? base64ToBytes(trimmed)
        : hexToBytes(trimmed, 'Ciphertext Hex');

    const result = decryptBytes(ciphertextBytes, options);
    const plaintextText = bytesToUtf8(result.plaintextBytes);

    return {
      ...result,
      inputFormat,
      plaintextText,
    };
  }

  return {
    BLOCK_SIZE,
    KEY_SIZE,
    DEFAULT_ROUNDS,
    DELTA,
    utf8ToBytes,
    bytesToUtf8,
    bytesToHex,
    hexToBytes,
    bytesToBase64,
    base64ToBytes,
    getRandomBytes,
    generateRandomKey,
    generateRandomIV,
    normalizeKey,
    parseIV,
    encryptBlock,
    decryptBlock,
    xorBlock,
    pkcs7Pad,
    pkcs7Unpad,
    analyzeCiphertextPatterns,
    getBlockInspectionRange,
    encryptBytes,
    decryptBytes,
    encryptText,
    decryptText,
  };
});
