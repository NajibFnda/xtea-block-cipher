/* XTEA-64/128 pure Vanilla JS engine supporting ECB, CBC, CFB (8/64-bit), and OFB (8/64-bit). */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.XTEAEngine = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const BLOCK_SIZE = 8;
  const KEY_SIZE = 16;
  const DEFAULT_ROUNDS = 32;
  const DELTA = 0x9E3779B9;
  const SUPPORTED_MODES = ['ECB', 'CBC', 'CFB', 'OFB'];
  const DEFAULT_FEEDBACK_BITS = 8;

  const textEncoder = new TextEncoder();
  const textDecoderStrict = new TextDecoder('utf-8', { fatal: true });

  /* Data encoding and random byte helpers */

  function utf8ToBytes(str) {
    return textEncoder.encode(String(str));
  }

  function bytesToUtf8(bytes) {
    try {
      return textDecoderStrict.decode(bytes);
    } catch (_err) {
      throw new Error(
        'Hasil dekripsi bukan teks UTF-8 yang valid. Pastikan Kunci, IV (untuk CBC, CFB, OFB), ukuran segmen, dan Mode Operasi sama persis dengan saat enkripsi.'
      );
    }
  }

  function bytesToHex(bytes, separator = '') {
    const parts = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) {
      parts[i] = bytes[i].toString(16).padStart(2, '0').toUpperCase();
    }
    return parts.join(separator);
  }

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

  function generateRandomIV() {
    return bytesToHex(getRandomBytes(BLOCK_SIZE));
  }

  /* 128-bit key normalization and 64-bit IV validation */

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
    /* Right-pad short keys with 0x00 or truncate long keys to 16 bytes. */
    const keyBytes = new Uint8Array(KEY_SIZE);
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

  function parseIV(ivInput, modeName = 'CBC') {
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
        `Mode ${modeName} memerlukan IV 64-bit (16 karakter Heksadesimal). Masukkan IV atau klik "Acak IV".`
      );
    }
    if (!/^[0-9a-fA-F]+$/.test(cleaned)) {
      throw new Error(
        'IV tidak valid: hanya karakter Heksadesimal (0-9, A-F) yang diperbolehkan.'
      );
    }
    if (cleaned.length !== 16) {
      throw new Error(
        `IV pada mode ${modeName} harus tepat 16 karakter Hex (8 byte / 64-bit), saat ini ${cleaned.length} karakter.`
      );
    }
    return hexToBytes(cleaned, 'IV');
  }

  function resolveFeedbackBits(mode, feedbackBits) {
    if (mode !== 'CFB' && mode !== 'OFB') {
      return null;
    }
    const bits = Number(feedbackBits || DEFAULT_FEEDBACK_BITS);
    if (bits !== 8 && bits !== 64) {
      throw new Error(
        `Ukuran segmen feedback (${bits}-bit) tidak didukung. Gunakan 8-bit atau 64-bit.`
      );
    }
    return bits;
  }

  /* Core XTEA 64-bit block cipher (32 cycles / 64 Feistel rounds, Big-Endian) */

  function encryptBlock(block8, subkeys, rounds = DEFAULT_ROUNDS) {
    const inView = new DataView(block8.buffer, block8.byteOffset, BLOCK_SIZE);
    let v0 = inView.getUint32(0, false) >>> 0;
    let v1 = inView.getUint32(4, false) >>> 0;
    let sum = 0;

    for (let i = 0; i < rounds; i++) {
      const f1 = ((((v1 << 4) ^ (v1 >>> 5)) >>> 0) + v1) >>> 0;
      const k1 = (sum + subkeys[sum & 3]) >>> 0;
      v0 = (v0 + ((f1 ^ k1) >>> 0)) >>> 0;

      sum = (sum + DELTA) >>> 0;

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

  function decryptBlock(block8, subkeys, rounds = DEFAULT_ROUNDS) {
    const inView = new DataView(block8.buffer, block8.byteOffset, BLOCK_SIZE);
    let v0 = inView.getUint32(0, false) >>> 0;
    let v1 = inView.getUint32(4, false) >>> 0;
    let sum = Math.imul(DELTA, rounds) >>> 0;

    for (let i = 0; i < rounds; i++) {
      const f2 = ((((v0 << 4) ^ (v0 >>> 5)) >>> 0) + v0) >>> 0;
      const k2 = (sum + subkeys[(sum >>> 11) & 3]) >>> 0;
      v1 = (v1 - ((f2 ^ k2) >>> 0)) >>> 0;

      sum = (sum - DELTA) >>> 0;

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

  function xorBlock(a, b) {
    const out = new Uint8Array(BLOCK_SIZE);
    for (let i = 0; i < BLOCK_SIZE; i++) {
      out[i] = a[i] ^ b[i];
    }
    return out;
  }

  /* Shift the 8-byte feedback queue left by 1 byte and append nextByte at the right edge. */
  function shiftQueueLeft1(queue, nextByte) {
    for (let i = 0; i < BLOCK_SIZE - 1; i++) {
      queue[i] = queue[i + 1];
    }
    queue[BLOCK_SIZE - 1] = nextByte;
  }

  /* PKCS#7 padding and strict unpadding (used by ECB and CBC) */

  function pkcs7Pad(data) {
    const padLen = BLOCK_SIZE - (data.length % BLOCK_SIZE);
    const padded = new Uint8Array(data.length + padLen);
    padded.set(data, 0);
    padded.fill(padLen, data.length);
    return { padded, padLen };
  }

  function pkcs7Unpad(data) {
    if (!(data instanceof Uint8Array) || data.length === 0) {
      throw new Error('Dekripsi gagal: data ciphertext kosong.');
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
            .toUpperCase()}). Periksa kembali Kunci, IV, dan Mode Operasi Anda.`
        );
      }
    }

    return {
      unpadded: data.slice(0, data.length - padLen),
      padLen,
    };
  }

  /* Stream-feedback engines (CFB-8, CFB-64, OFB-8, OFB-64) */

  /* Both encryption and decryption in CFB and OFB call encryptBlock on the register so both sides generate the identical keystream. */
  function runCFB(inputBytes, subkeys, ivBytes, rounds, feedbackBits, isEncrypt) {
    const len = inputBytes.length;
    const outputBytes = new Uint8Array(len);
    const keystreamBytes = new Uint8Array(len);
    const queue = ivBytes.slice();

    if (feedbackBits === 8) {
      for (let i = 0; i < len; i++) {
        const encryptedQueue = encryptBlock(queue, subkeys, rounds);
        const ksByte = encryptedQueue[0];
        const outByte = inputBytes[i] ^ ksByte;
        keystreamBytes[i] = ksByte;
        outputBytes[i] = outByte;
        shiftQueueLeft1(queue, isEncrypt ? outByte : inputBytes[i]);
      }
    } else {
      for (let offset = 0; offset < len; offset += BLOCK_SIZE) {
        const encryptedQueue = encryptBlock(queue, subkeys, rounds);
        const chunkLen = Math.min(BLOCK_SIZE, len - offset);
        for (let j = 0; j < chunkLen; j++) {
          const ksByte = encryptedQueue[j];
          const outByte = inputBytes[offset + j] ^ ksByte;
          keystreamBytes[offset + j] = ksByte;
          outputBytes[offset + j] = outByte;
        }
        if (chunkLen === BLOCK_SIZE) {
          const cipherChunk = isEncrypt
            ? outputBytes.subarray(offset, offset + BLOCK_SIZE)
            : inputBytes.subarray(offset, offset + BLOCK_SIZE);
          queue.set(cipherChunk, 0);
        }
      }
    }

    return { outputBytes, keystreamBytes };
  }

  function runOFB(inputBytes, subkeys, ivBytes, rounds, feedbackBits) {
    const len = inputBytes.length;
    const outputBytes = new Uint8Array(len);
    const keystreamBytes = new Uint8Array(len);
    const queue = ivBytes.slice();

    if (feedbackBits === 8) {
      for (let i = 0; i < len; i++) {
        const encryptedQueue = encryptBlock(queue, subkeys, rounds);
        const ksByte = encryptedQueue[0];
        keystreamBytes[i] = ksByte;
        outputBytes[i] = inputBytes[i] ^ ksByte;
        shiftQueueLeft1(queue, ksByte);
      }
    } else {
      for (let offset = 0; offset < len; offset += BLOCK_SIZE) {
        const encryptedQueue = encryptBlock(queue, subkeys, rounds);
        const chunkLen = Math.min(BLOCK_SIZE, len - offset);
        for (let j = 0; j < chunkLen; j++) {
          const ksByte = encryptedQueue[j];
          keystreamBytes[offset + j] = ksByte;
          outputBytes[offset + j] = inputBytes[offset + j] ^ ksByte;
        }
        queue.set(encryptedQueue, 0);
      }
    }

    return { outputBytes, keystreamBytes };
  }

  /* Block pattern analyzer and inspector metadata builder */

  function analyzeCiphertextPatterns(ciphertextBytes, mode) {
    const totalFullBlocks = Math.floor(ciphertextBytes.length / BLOCK_SIZE);
    const totalBlocks = Math.ceil(ciphertextBytes.length / BLOCK_SIZE);
    const occurrences = new Map();

    for (let i = 0; i < totalFullBlocks; i++) {
      const slice = ciphertextBytes.subarray(i * BLOCK_SIZE, (i + 1) * BLOCK_SIZE);
      const hex = bytesToHex(slice);
      let list = occurrences.get(hex);
      if (!list) {
        list = [];
        occurrences.set(hex, list);
      }
      list.push(i + 1);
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

  function getBlockInspectionRange(
    paddedPlaintext,
    ciphertextBytes,
    padLen,
    patternAnalysis,
    startBlock = 0,
    limit = 64,
    keystreamBytes = null
  ) {
    const totalBlocks = Math.ceil(paddedPlaintext.length / BLOCK_SIZE);
    const endBlock = Math.min(totalBlocks, startBlock + limit);
    const blocks = [];

    for (let b = startBlock; b < endBlock; b++) {
      const offset = b * BLOCK_SIZE;
      const byteCount = Math.min(BLOCK_SIZE, paddedPlaintext.length - offset);
      const isLastBlock = b === totalBlocks - 1;
      const paddingStartInBlock =
        isLastBlock && padLen > 0 ? byteCount - padLen : byteCount;

      const pSlice = paddedPlaintext.subarray(offset, offset + byteCount);
      const cSlice = ciphertextBytes.subarray(offset, offset + byteCount);
      const kSlice = keystreamBytes
        ? keystreamBytes.subarray(offset, offset + byteCount)
        : null;

      const plaintextBytesInfo = new Array(byteCount);
      const ciphertextHexBytes = new Array(byteCount);
      const keystreamHexBytes = kSlice ? new Array(byteCount) : null;

      for (let j = 0; j < byteCount; j++) {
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
        if (keystreamHexBytes) {
          keystreamHexBytes[j] = kSlice[j]
            .toString(16)
            .padStart(2, '0')
            .toUpperCase();
        }
      }

      const cipherHexCompact = ciphertextHexBytes.join('');
      const dupInfo =
        byteCount === BLOCK_SIZE
          ? patternAnalysis.duplicateMap[cipherHexCompact] || null
          : null;

      blocks.push({
        blockNumber: b + 1,
        byteOffset: offset,
        byteCount,
        isPartial: byteCount < BLOCK_SIZE,
        plaintextBytes: plaintextBytesInfo,
        plaintextHex: plaintextBytesInfo.map((x) => x.hex).join(' '),
        ciphertextHexBytes,
        ciphertextHex: ciphertextHexBytes.join(' '),
        ciphertextHexCompact: cipherHexCompact,
        keystreamHexBytes,
        paddingCount: isLastBlock ? padLen : 0,
        isDuplicateCipher: Boolean(dupInfo),
        duplicateGroup: dupInfo ? dupInfo.groupId : null,
        duplicateCount: dupInfo ? dupInfo.count : 1,
      });
    }

    return blocks;
  }

  /* High-level ECB, CBC, CFB, and OFB byte and text operations */

  function isStreamMode(mode) {
    return mode === 'CFB' || mode === 'OFB';
  }

  function formatModeLabel(mode, feedbackBits) {
    if (isStreamMode(mode) && feedbackBits) {
      return `${mode}-${feedbackBits}`;
    }
    return mode;
  }

  function encryptBytes(plaintextBytes, options = {}) {
    if (!(plaintextBytes instanceof Uint8Array)) {
      throw new Error('Data plaintext harus berupa Uint8Array.');
    }

    const mode = String(options.mode || 'ECB').toUpperCase();
    if (!SUPPORTED_MODES.includes(mode)) {
      throw new Error(
        `Mode operasi "${mode}" tidak didukung. Gunakan ECB, CBC, CFB, atau OFB.`
      );
    }

    const rounds = Number.isInteger(options.rounds) && options.rounds > 0
      ? options.rounds
      : DEFAULT_ROUNDS;

    const feedbackBits = resolveFeedbackBits(mode, options.feedbackBits);
    const keyInfo = normalizeKey(options.key, options.keyFormat || 'utf8');
    const ivBytes = mode !== 'ECB' ? parseIV(options.iv, mode) : null;

    let paddedPlaintextBytes;
    let ciphertextBytes;
    let keystreamBytes = null;
    let padLen = 0;

    if (mode === 'ECB' || mode === 'CBC') {
      const paddedObj = pkcs7Pad(plaintextBytes);
      paddedPlaintextBytes = paddedObj.padded;
      padLen = paddedObj.padLen;
      const totalBlocks = paddedPlaintextBytes.length / BLOCK_SIZE;
      ciphertextBytes = new Uint8Array(paddedPlaintextBytes.length);

      let prevBlock = ivBytes;
      for (let i = 0; i < totalBlocks; i++) {
        const offset = i * BLOCK_SIZE;
        const plainBlock = paddedPlaintextBytes.subarray(offset, offset + BLOCK_SIZE);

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
    } else if (mode === 'CFB') {
      paddedPlaintextBytes = plaintextBytes;
      const res = runCFB(plaintextBytes, keyInfo.subkeys, ivBytes, rounds, feedbackBits, true);
      ciphertextBytes = res.outputBytes;
      keystreamBytes = res.keystreamBytes;
    } else {
      paddedPlaintextBytes = plaintextBytes;
      const res = runOFB(plaintextBytes, keyInfo.subkeys, ivBytes, rounds, feedbackBits);
      ciphertextBytes = res.outputBytes;
      keystreamBytes = res.keystreamBytes;
    }

    const totalBlocks = Math.ceil(ciphertextBytes.length / BLOCK_SIZE);
    const lastBlockBytes =
      ciphertextBytes.length === 0
        ? 0
        : ciphertextBytes.length % BLOCK_SIZE || BLOCK_SIZE;
    const patternAnalysis = analyzeCiphertextPatterns(ciphertextBytes, mode);

    return {
      operation: 'encrypt',
      mode,
      modeLabel: formatModeLabel(mode, feedbackBits),
      feedbackBits,
      usesPadding: !isStreamMode(mode),
      ciphertextBytes,
      paddedPlaintextBytes,
      plaintextBytes,
      keystreamBytes,
      ivBytes,
      patternAnalysis,
      metrics: {
        algorithm: 'XTEA-64/128',
        blockSizeBits: 64,
        keySizeBits: 128,
        cycles: rounds,
        feistelRounds: rounds * 2,
        mode,
        modeLabel: formatModeLabel(mode, feedbackBits),
        feedbackBits,
        usesPadding: !isStreamMode(mode),
        inputBytes: plaintextBytes.length,
        outputBytes: ciphertextBytes.length,
        totalBlocks,
        lastBlockBytes,
        paddingBytes: padLen,
        keyInfo,
        ivHex: ivBytes ? bytesToHex(ivBytes) : null,
      },
    };
  }

  function decryptBytes(ciphertextBytes, options = {}) {
    if (!(ciphertextBytes instanceof Uint8Array)) {
      throw new Error('Data ciphertext harus berupa Uint8Array.');
    }

    const mode = String(options.mode || 'ECB').toUpperCase();
    if (!SUPPORTED_MODES.includes(mode)) {
      throw new Error(
        `Mode operasi "${mode}" tidak didukung. Gunakan ECB, CBC, CFB, atau OFB.`
      );
    }

    if (ciphertextBytes.length === 0) {
      throw new Error('Ciphertext kosong. Masukkan data ciphertext yang akan didekripsi.');
    }

    const stream = isStreamMode(mode);
    if (!stream && ciphertextBytes.length % BLOCK_SIZE !== 0) {
      throw new Error(
        `Panjang ciphertext tidak valid (${ciphertextBytes.length} byte). Mode ${mode} memerlukan kelipatan 8 byte (64-bit).`
      );
    }

    const rounds = Number.isInteger(options.rounds) && options.rounds > 0
      ? options.rounds
      : DEFAULT_ROUNDS;

    const feedbackBits = resolveFeedbackBits(mode, options.feedbackBits);
    const keyInfo = normalizeKey(options.key, options.keyFormat || 'utf8');
    const ivBytes = mode !== 'ECB' ? parseIV(options.iv, mode) : null;

    let paddedPlaintextBytes;
    let unpadded;
    let padLen = 0;
    let keystreamBytes = null;

    if (mode === 'ECB' || mode === 'CBC') {
      const totalBlocks = ciphertextBytes.length / BLOCK_SIZE;
      paddedPlaintextBytes = new Uint8Array(ciphertextBytes.length);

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

      const unpaddedObj = pkcs7Unpad(paddedPlaintextBytes);
      unpadded = unpaddedObj.unpadded;
      padLen = unpaddedObj.padLen;
    } else if (mode === 'CFB') {
      const res = runCFB(ciphertextBytes, keyInfo.subkeys, ivBytes, rounds, feedbackBits, false);
      paddedPlaintextBytes = res.outputBytes;
      unpadded = res.outputBytes;
      keystreamBytes = res.keystreamBytes;
    } else {
      const res = runOFB(ciphertextBytes, keyInfo.subkeys, ivBytes, rounds, feedbackBits);
      paddedPlaintextBytes = res.outputBytes;
      unpadded = res.outputBytes;
      keystreamBytes = res.keystreamBytes;
    }

    const totalBlocks = Math.ceil(ciphertextBytes.length / BLOCK_SIZE);
    const lastBlockBytes = ciphertextBytes.length % BLOCK_SIZE || BLOCK_SIZE;
    const patternAnalysis = analyzeCiphertextPatterns(ciphertextBytes, mode);

    return {
      operation: 'decrypt',
      mode,
      modeLabel: formatModeLabel(mode, feedbackBits),
      feedbackBits,
      usesPadding: !stream,
      plaintextBytes: unpadded,
      paddedPlaintextBytes,
      ciphertextBytes,
      keystreamBytes,
      ivBytes,
      patternAnalysis,
      metrics: {
        algorithm: 'XTEA-64/128',
        blockSizeBits: 64,
        keySizeBits: 128,
        cycles: rounds,
        feistelRounds: rounds * 2,
        mode,
        modeLabel: formatModeLabel(mode, feedbackBits),
        feedbackBits,
        usesPadding: !stream,
        inputBytes: ciphertextBytes.length,
        outputBytes: unpadded.length,
        totalBlocks,
        lastBlockBytes,
        paddingBytes: padLen,
        keyInfo,
        ivHex: ivBytes ? bytesToHex(ivBytes) : null,
      },
    };
  }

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
    SUPPORTED_MODES,
    DEFAULT_FEEDBACK_BITS,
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
