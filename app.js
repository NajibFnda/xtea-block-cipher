/* Application controller connecting XTEAEngine (xtea.js) to the web interface. */

(function () {
  'use strict';

  const XTEA = window.XTEAEngine;
  if (!XTEA) {
    throw new Error('XTEAEngine tidak ditemukan. Pastikan xtea.js dimuat sebelum app.js.');
  }

  const MODE_META = {
    ECB: {
      name: 'Electronic Codebook',
      shortDesc: 'Electronic Codebook (Independen)',
      securityHint: 'Tanpa IV, blok independen (rentan pola berulang)',
      ivHint: 'Tidak digunakan pada mode ECB. Setiap blok 64-bit dienkripsi independen tanpa chaining.',
      usesIV: false,
      isStream: false,
    },
    CBC: {
      name: 'Cipher Block Chaining',
      shortDesc: 'Cipher Block Chaining (IV 64-bit)',
      securityHint: 'IV 64-bit, blok dirantai (PKCS#7)',
      ivHint: 'Aktif pada mode CBC: blok plaintext pertama di-XOR dengan IV, lalu blok berikutnya dengan ciphertext sebelumnya.',
      usesIV: true,
      isStream: false,
    },
    CFB: {
      name: 'Cipher Feedback',
      shortDesc: 'Cipher Feedback (Stream, tanpa padding)',
      securityHint: 'IV 64-bit, ciphertext diumpan balik (tanpa padding)',
      ivHint: 'Aktif pada mode CFB: antrian 64-bit diisi IV lalu dienkripsi menjadi keystream, kemudian ciphertext dimasukkan kembali ke antrian.',
      usesIV: true,
      isStream: true,
    },
    OFB: {
      name: 'Output Feedback',
      shortDesc: 'Output Feedback (Stream, tanpa padding)',
      securityHint: 'IV 64-bit, keystream independen (error tidak menjalar)',
      ivHint: 'Aktif pada mode OFB: antrian 64-bit diisi IV lalu dienkripsi menjadi keystream, kemudian output enkripsi diumpan balik ke antrian.',
      usesIV: true,
      isStream: true,
    },
  };

  const state = {
    theme: document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light',
    keyFormat: 'utf8',
    mode: 'ECB',
    feedbackBits: 8,
    cipherFormat: 'hex',
    activeTab: 'text',
    keyVisible: true,
    selectedFile: null,
    lastFileResult: null,
    lastTextResult: null,
    lastSourceType: null,
    isProcessingFile: false,
    inspector: {
      result: null,
      page: 0,
      pageSize: 32,
    },
    toastTimer: null,
  };

  const dom = {
    btnThemeToggle: document.getElementById('btn-theme-toggle'),
    themeIcon: document.getElementById('theme-icon'),
    themeLabel: document.getElementById('theme-label'),

    metricAlgorithm: document.getElementById('metric-algorithm'),
    metricMode: document.getElementById('metric-mode'),
    metricModeDesc: document.getElementById('metric-mode-desc'),
    metricBlocks: document.getElementById('metric-blocks'),
    metricBytesSub: document.getElementById('metric-bytes-sub'),
    metricPaddingLabel: document.getElementById('metric-padding-label'),
    metricPadding: document.getElementById('metric-padding'),
    metricPaddingSub: document.getElementById('metric-padding-sub'),

    keyFormatBtns: Array.from(document.querySelectorAll('[data-key-format]')),
    keyInput: document.getElementById('key-input'),
    btnToggleKeyVis: document.getElementById('btn-toggle-key-vis'),
    keyVisIcon: document.getElementById('key-vis-icon'),
    btnGenKey: document.getElementById('btn-gen-key'),
    keyByteCount: document.getElementById('key-byte-count'),
    keyStatusChip: document.getElementById('key-status-chip'),
    keyProgressFill: document.getElementById('key-progress-fill'),
    keyHexPreview: document.getElementById('key-hex-preview'),

    modeBtns: Array.from(document.querySelectorAll('[data-mode]')),
    modeSecurityHint: document.getElementById('mode-security-hint'),
    feedbackPanel: document.getElementById('feedback-panel'),
    feedbackBitBtns: Array.from(document.querySelectorAll('[data-feedback-bits]')),
    feedbackHint: document.getElementById('feedback-hint'),
    ivPanel: document.getElementById('iv-panel'),
    ivInput: document.getElementById('iv-input'),
    ivByteCount: document.getElementById('iv-byte-count'),
    ivHint: document.getElementById('iv-hint'),
    btnGenIV: document.getElementById('btn-gen-iv'),

    tabBtns: Array.from(document.querySelectorAll('[data-tab]')),
    tabPanelText: document.getElementById('tab-panel-text'),
    tabPanelFile: document.getElementById('tab-panel-file'),

    cipherFormatBtns: Array.from(document.querySelectorAll('[data-cipher-format]')),
    btnDemoEcb: document.getElementById('btn-demo-ecb'),
    textInput: document.getElementById('text-input'),
    textOutput: document.getElementById('text-output'),
    textInputMeta: document.getElementById('text-input-meta'),
    textOutputMeta: document.getElementById('text-output-meta'),
    btnEncryptText: document.getElementById('btn-encrypt-text'),
    btnDecryptText: document.getElementById('btn-decrypt-text'),
    btnSwapText: document.getElementById('btn-swap-text'),
    btnCopyOutput: document.getElementById('btn-copy-output'),
    btnClearText: document.getElementById('btn-clear-text'),
    textAlert: document.getElementById('text-alert'),

    fileDropzone: document.getElementById('file-dropzone'),
    fileInput: document.getElementById('file-input'),
    selectedFileCard: document.getElementById('selected-file-card'),
    selectedFileName: document.getElementById('selected-file-name'),
    selectedFileDetails: document.getElementById('selected-file-details'),
    btnRemoveFile: document.getElementById('btn-remove-file'),
    btnEncryptFile: document.getElementById('btn-encrypt-file'),
    btnDecryptFile: document.getElementById('btn-decrypt-file'),
    fileLoading: document.getElementById('file-loading'),
    fileLoadingText: document.getElementById('file-loading-text'),
    fileResultCard: document.getElementById('file-result-card'),
    fileResultBadge: document.getElementById('file-result-badge'),
    fileResultName: document.getElementById('file-result-name'),
    fileResultMeta: document.getElementById('file-result-meta'),
    btnDownloadFile: document.getElementById('btn-download-file'),
    btnRoundtripFile: document.getElementById('btn-roundtrip-file'),
    fileAlert: document.getElementById('file-alert'),

    inspectorSection: document.getElementById('block-inspector-section'),
    patternBanner: document.getElementById('pattern-banner'),
    inspectorLoading: document.getElementById('inspector-loading'),
    inspectorError: document.getElementById('inspector-error'),
    inspectorErrorTitle: document.getElementById('inspector-error-title'),
    inspectorErrorDetail: document.getElementById('inspector-error-detail'),
    inspectorEmpty: document.getElementById('inspector-empty'),
    btnEmptyDemo: document.getElementById('btn-empty-demo'),
    btnFocusInput: document.getElementById('btn-focus-input'),
    inspectorTableWrap: document.getElementById('inspector-table-wrap'),
    inspectorTbody: document.getElementById('inspector-tbody'),
    inspectorPagination: document.getElementById('inspector-pagination'),
    paginationInfo: document.getElementById('pagination-info'),
    btnPagePrev: document.getElementById('btn-page-prev'),
    btnPageNext: document.getElementById('btn-page-next'),

    toast: document.getElementById('toast'),
  };

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatFileSize(bytes) {
    if (bytes < 1024) return `${bytes} byte`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB (${bytes.toLocaleString('id-ID')} byte)`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB (${bytes.toLocaleString('id-ID')} byte)`;
  }

  /* Pure JS IEEE 802.3 CRC-32 lookup table for byte-exact file verification. */
  const CRC32_TABLE = (function buildCRC32Table() {
    const table = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      }
      table[i] = c >>> 0;
    }
    return table;
  })();

  function computeCRC32(bytes) {
    let crc = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) {
      crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
    }
    return ((crc ^ 0xffffffff) >>> 0).toString(16).padStart(8, '0').toUpperCase();
  }

  function showToast(message) {
    dom.toast.classList.add('hidden');
    dom.toast.textContent = '';
    requestAnimationFrame(() => {
      dom.toast.textContent = message;
      dom.toast.classList.remove('hidden');
    });
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      dom.toast.classList.add('hidden');
    }, 2800);
  }

  function showAlert(el, type, title, detail) {
    const isError = type === 'error';
    el.className = `alert-box ${isError ? 'alert-error' : 'alert-success'}`;
    const iconSvg = isError
      ? '<svg class="alert-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>'
      : '<svg class="alert-icon" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>';

    el.innerHTML = `${iconSvg}<div><strong>${escapeHtml(title)}</strong>${detail ? `: ${escapeHtml(detail)}` : ''}</div>`;
  }

  function clearAlert(el) {
    el.className = 'alert-box hidden';
    el.innerHTML = '';
  }

  async function copyToClipboard(text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return;
    }
    const temp = document.createElement('textarea');
    temp.value = text;
    temp.style.position = 'fixed';
    temp.style.opacity = '0';
    document.body.appendChild(temp);
    temp.select();
    document.execCommand('copy');
    document.body.removeChild(temp);
  }

  /* Theme management */

  function applyTheme(theme, persist = false) {
    state.theme = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.classList.add('theme-switching');
    document.documentElement.setAttribute('data-theme', state.theme);
    void document.documentElement.offsetHeight;
    requestAnimationFrame(() => {
      document.documentElement.classList.remove('theme-switching');
    });

    const isDark = state.theme === 'dark';
    dom.btnThemeToggle.setAttribute('aria-pressed', String(isDark));
    dom.btnThemeToggle.setAttribute(
      'aria-label',
      isDark ? 'Aktifkan mode terang' : 'Aktifkan mode gelap'
    );
    dom.themeLabel.textContent = isDark ? 'Terang' : 'Gelap';
    dom.themeIcon.innerHTML = isDark
      ? '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square" stroke-linejoin="miter"><circle cx="12" cy="12" r="4"></circle><line x1="12" y1="2" x2="12" y2="5"></line><line x1="12" y1="19" x2="12" y2="22"></line><line x1="4.93" y1="4.93" x2="7.05" y2="7.05"></line><line x1="16.95" y1="16.95" x2="19.07" y2="19.07"></line><line x1="2" y1="12" x2="5" y2="12"></line><line x1="19" y1="12" x2="22" y2="12"></line><line x1="4.93" y1="19.07" x2="7.05" y2="16.95"></line><line x1="16.95" y1="7.05" x2="19.07" y2="4.93"></line></svg>'
      : '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="square" stroke-linejoin="miter"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>';

    if (persist) {
      try {
        localStorage.setItem('xtea-theme', state.theme);
      } catch (_err) {
        /* Ignore storage errors in restricted browsing contexts. */
      }
    }
  }

  /* Key, mode, IV, and telemetry synchronization */

  function updateKeyVisibilityUI() {
    dom.keyInput.type = state.keyVisible ? 'text' : 'password';
    const isHidden = !state.keyVisible;
    dom.btnToggleKeyVis.setAttribute('aria-pressed', String(isHidden));
    const label = isHidden ? 'Tampilkan kunci' : 'Sembunyikan kunci';
    dom.btnToggleKeyVis.setAttribute('aria-label', label);
    dom.btnToggleKeyVis.setAttribute('title', label);
    dom.keyVisIcon.innerHTML = isHidden
      ? '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"></path><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"></path><line x1="1" y1="1" x2="23" y2="23"></line>'
      : '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle>';
  }

  function updateKeyIndicator() {
    const rawVal = dom.keyInput.value;
    dom.keyInput.classList.remove('input-invalid');
    dom.keyInput.removeAttribute('aria-invalid');

    try {
      const info = XTEA.normalizeKey(rawVal, state.keyFormat);
      const byteLen = info.originalLength;
      const pct = Math.min(100, (byteLen / XTEA.KEY_SIZE) * 100);

      dom.keyByteCount.textContent = `${byteLen} / 16 byte (${byteLen * 8}-bit)`;
      dom.keyProgressFill.style.width = `${pct}%`;
      dom.keyProgressFill.classList.remove('is-padded', 'is-truncated');

      if (info.status === 'empty') {
        dom.keyStatusChip.className = 'status-tag tag-warn';
        dom.keyStatusChip.textContent = 'Kosong (di-pad 16 byte 0x00)';
        dom.keyProgressFill.classList.add('is-padded');
      } else if (info.status === 'padded') {
        dom.keyStatusChip.className = 'status-tag tag-info';
        dom.keyStatusChip.textContent = `Di-pad ${info.paddedBytes} byte 0x00`;
        dom.keyProgressFill.classList.add('is-padded');
      } else if (info.status === 'exact') {
        dom.keyStatusChip.className = 'status-tag tag-ok';
        dom.keyStatusChip.textContent = 'Tepat 16 byte (128-bit)';
      } else {
        dom.keyStatusChip.className = 'status-tag tag-warn';
        dom.keyStatusChip.textContent = `Dipotong ${info.truncatedBytes} byte`;
        dom.keyProgressFill.classList.add('is-truncated');
      }

      const hexParts = [];
      for (let i = 0; i < XTEA.KEY_SIZE; i++) {
        const hx = info.keyBytes[i].toString(16).padStart(2, '0').toUpperCase();
        if (i >= byteLen) {
          hexParts.push(`<span class="key-byte-item key-pad-byte" title="Byte padding 0x00">${hx}</span>`);
        } else {
          hexParts.push(`<span class="key-byte-item">${hx}</span>`);
        }
      }
      const subkeyTokens = info.subkeysHex
        .map((sk, idx) => `<span class="subkey-token">K${idx}=${sk}</span>`)
        .join('');
      dom.keyHexPreview.innerHTML = `<span class="key-bytes-grid">${hexParts.join('')}</span><span class="key-subkeys-line">${subkeyTokens}</span>`;
      return info;
    } catch (err) {
      dom.keyInput.classList.add('input-invalid');
      dom.keyInput.setAttribute('aria-invalid', 'true');
      dom.keyByteCount.textContent = 'Format Hex tidak valid';
      dom.keyStatusChip.className = 'status-tag tag-danger';
      dom.keyStatusChip.textContent = 'Harus Hex genap (0-9, A-F)';
      dom.keyProgressFill.style.width = '0%';
      dom.keyHexPreview.textContent = err.message;
      return null;
    }
  }

  function getActiveModeLabel(mode = state.mode, feedbackBits = state.feedbackBits) {
    return MODE_META[mode].isStream ? `${mode}-${feedbackBits}` : mode;
  }

  function updateIVIndicator() {
    const cleaned = dom.ivInput.value.replace(/\s+/g, '');
    const isHex = cleaned.length === 0 || /^[0-9a-fA-F]+$/.test(cleaned);
    const bytes = Math.floor(cleaned.length / 2);

    dom.ivByteCount.textContent = `${cleaned.length} / 16 hex (${bytes} byte)`;

    const usesIV = MODE_META[state.mode].usesIV;
    const isInvalid = usesIV && !(isHex && cleaned.length === 16);
    dom.ivByteCount.classList.toggle('is-invalid', isInvalid);
    dom.ivInput.classList.toggle('input-invalid', isInvalid);
    if (isInvalid) {
      dom.ivInput.setAttribute('aria-invalid', 'true');
    } else {
      dom.ivInput.removeAttribute('aria-invalid');
    }
  }

  function updateFeedbackBitsUI() {
    dom.feedbackBitBtns.forEach((btn) => {
      const active = Number(btn.dataset.feedbackBits) === state.feedbackBits;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
    if (state.feedbackBits === 8) {
      dom.feedbackHint.textContent =
        'Segmen 8-bit memproses 1 byte per geseran antrian 64-bit tanpa padding (sesuai contoh CFB/OFB 8-bit).';
    } else {
      dom.feedbackHint.textContent =
        'Segmen 64-bit (m = n) memakai seluruh 8 byte keystream per blok, blok akhir dipotong sesuai sisa byte tanpa padding.';
    }
  }

  function updateModeUI() {
    const meta = MODE_META[state.mode];

    dom.modeBtns.forEach((btn) => {
      const isSelected = btn.dataset.mode === state.mode;
      btn.classList.toggle('active', isSelected);
      btn.setAttribute('aria-checked', String(isSelected));
      btn.setAttribute('tabindex', isSelected ? '0' : '-1');
    });

    dom.feedbackPanel.classList.toggle('hidden', !meta.isStream);
    updateFeedbackBitsUI();

    dom.ivPanel.classList.toggle('is-disabled', !meta.usesIV);
    dom.ivInput.disabled = !meta.usesIV;
    dom.btnGenIV.disabled = !meta.usesIV;
    dom.ivHint.textContent = meta.ivHint;
    dom.modeSecurityHint.textContent = meta.securityHint;

    dom.metricMode.textContent = getActiveModeLabel();
    dom.metricMode.classList.toggle('is-chained', meta.usesIV);
    dom.metricModeDesc.textContent = meta.shortDesc;

    if (!state.inspector.result) {
      dom.metricPaddingLabel.textContent = meta.isStream ? 'Padding (Stream)' : 'Padding PKCS#7';
      dom.metricPaddingSub.textContent = meta.isStream
        ? 'Mode stream tidak memerlukan padding'
        : 'PKCS#7, kelipatan 8 byte (64-bit)';
    }

    updateIVIndicator();
  }

  function updateMetricsFromResult(result) {
    if (!result) {
      const meta = MODE_META[state.mode];
      dom.metricBlocks.textContent = '0 Blok';
      dom.metricBytesSub.textContent = '0 byte input ke 0 byte output';
      dom.metricPaddingLabel.textContent = meta.isStream ? 'Padding (Stream)' : 'Padding PKCS#7';
      dom.metricPadding.textContent = '0 Byte';
      dom.metricPaddingSub.textContent = meta.isStream
        ? 'Mode stream tidak memerlukan padding'
        : 'PKCS#7, kelipatan 8 byte (64-bit)';
      return;
    }

    const m = result.metrics;
    const meta = MODE_META[m.mode];
    dom.metricAlgorithm.textContent = m.algorithm;
    dom.metricMode.textContent = m.modeLabel;
    dom.metricMode.classList.toggle('is-chained', meta.usesIV);
    dom.metricModeDesc.textContent = meta.shortDesc;

    const partialSuffix =
      !m.usesPadding && m.lastBlockBytes > 0 && m.lastBlockBytes < XTEA.BLOCK_SIZE
        ? ` (blok akhir ${m.lastBlockBytes}B)`
        : '';
    dom.metricBlocks.textContent = `${m.totalBlocks.toLocaleString('id-ID')} Blok`;
    dom.metricBytesSub.textContent = `${m.inputBytes.toLocaleString('id-ID')} byte input ke ${m.outputBytes.toLocaleString('id-ID')} byte output${partialSuffix}`;

    if (m.usesPadding) {
      const padHex = '0x' + m.paddingBytes.toString(16).padStart(2, '0').toUpperCase();
      dom.metricPaddingLabel.textContent = 'Padding PKCS#7';
      dom.metricPadding.textContent = `${m.paddingBytes} Byte`;
      dom.metricPaddingSub.textContent = `Nilai byte ${padHex}${m.paddingBytes === 8 ? ' (1 blok penuh)' : ''}`;
    } else {
      dom.metricPaddingLabel.textContent = 'Padding (Stream)';
      dom.metricPadding.textContent = '0 Byte';
      dom.metricPaddingSub.textContent = `${m.modeLabel} tanpa padding (output = input)`;
    }
  }

  function updateTextInputCounter() {
    const val = dom.textInput.value;
    const byteLen = XTEA.utf8ToBytes(val).length;
    dom.textInputMeta.textContent = `${val.length.toLocaleString('id-ID')} karakter, ${byteLen.toLocaleString('id-ID')} byte`;
  }

  function getCryptoOptions() {
    const meta = MODE_META[state.mode];
    return {
      key: dom.keyInput.value,
      keyFormat: state.keyFormat,
      mode: state.mode,
      iv: meta.usesIV ? dom.ivInput.value : null,
      feedbackBits: meta.isStream ? state.feedbackBits : null,
      rounds: XTEA.DEFAULT_ROUNDS,
    };
  }

  /* Block Inspector states and rendering */

  function setInspectorViewState(view, errorTitle = '', errorDetail = '') {
    dom.inspectorLoading.classList.toggle('hidden', view !== 'loading');
    dom.inspectorError.classList.toggle('hidden', view !== 'error');
    dom.inspectorEmpty.classList.toggle('hidden', view !== 'empty');
    dom.inspectorTableWrap.classList.toggle('hidden', view !== 'table');
    dom.inspectorSection.setAttribute('aria-busy', String(view === 'loading'));

    if (view !== 'table') {
      dom.patternBanner.className = 'pattern-banner hidden';
      dom.patternBanner.innerHTML = '';
      dom.inspectorPagination.classList.add('hidden');
    }

    if (view === 'error') {
      dom.inspectorErrorTitle.textContent = errorTitle || 'Inspeksi blok tidak tersedia karena proses gagal';
      dom.inspectorErrorDetail.textContent =
        errorDetail ||
        'Periksa kembali kunci 128-bit, mode operasi, IV (untuk CBC, CFB, OFB), dan format ciphertext lalu ulangi proses.';
    }
  }

  function buildSplitHexCells(items, renderCell) {
    const htmlParts = [];
    for (let i = 0; i < items.length; i++) {
      if (i === 4) {
        htmlParts.push('<span class="half-sep" aria-hidden="true"></span>');
      }
      htmlParts.push(renderCell(items[i], i));
    }
    return htmlParts.join('');
  }

  function renderInspector(result, resetPage = true) {
    state.inspector.result = result;
    if (resetPage) state.inspector.page = 0;

    if (!result || result.metrics.totalBlocks === 0) {
      dom.inspectorTbody.innerHTML = '';
      setInspectorViewState('empty');
      return;
    }

    setInspectorViewState('table');

    const { paddedPlaintextBytes, ciphertextBytes, keystreamBytes, patternAnalysis, metrics } = result;
    const padLen = metrics.paddingBytes;
    const totalBlocks = metrics.totalBlocks;

    if (metrics.mode === 'ECB' && patternAnalysis.hasDuplicatePatterns) {
      dom.patternBanner.className = 'pattern-banner is-ecb-warning';
      const compareBtnHtml =
        state.lastSourceType === 'text'
          ? `
            <div class="pattern-compare-actions">
              <button type="button" class="btn btn-secondary btn-sm" data-compare-mode="CBC">Uji di CBC</button>
              <button type="button" class="btn btn-outline btn-sm" data-compare-mode="CFB">Uji di CFB</button>
              <button type="button" class="btn btn-outline btn-sm" data-compare-mode="OFB">Uji di OFB</button>
            </div>
          `
          : '';

      dom.patternBanner.innerHTML = `
        <div class="pattern-banner-content">
          <div class="pattern-badge-row">
            <span class="ecb-warning-badge">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"></path><line x1="12" y1="9" x2="12" y2="13"></line><line x1="12" y1="17" x2="12.01" y2="17"></line></svg>
              Pola Blok Identik Terdeteksi
            </span>
            <span class="mono pattern-stat">
              ${patternAnalysis.affectedBlockCount} dari ${totalBlocks} blok (${patternAnalysis.duplicateGroupCount} pola berulang)
            </span>
          </div>
          <p class="pattern-banner-desc">
            Pada mode ECB, blok plaintext 8-byte yang sama selalu menghasilkan blok ciphertext yang identik sehingga pola struktur data asli tetap terbaca.
          </p>
        </div>
        ${compareBtnHtml}
      `;

      dom.patternBanner.querySelectorAll('[data-compare-mode]').forEach((btn) => {
        btn.addEventListener('click', () => compareCurrentWithMode(btn.dataset.compareMode));
      });
    } else if (metrics.mode === 'CBC' && totalBlocks >= 2 && !patternAnalysis.hasDuplicatePatterns) {
      dom.patternBanner.className = 'pattern-banner is-cbc-safe';
      dom.patternBanner.innerHTML = `
        <div class="pattern-banner-content">
          <div class="pattern-badge-row">
            <span class="cbc-safe-badge">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>
              Mode CBC: Pola Blok Tersamarkan
            </span>
            <span class="mono pattern-stat">IV: ${escapeHtml(metrics.ivHex || '')}</span>
          </div>
          <p class="pattern-banner-desc">
            Seluruh ${totalBlocks.toLocaleString('id-ID')} blok ciphertext bersifat unik. Chaining XOR dengan IV 64-bit dan blok ciphertext sebelumnya menghilangkan pengulangan pola.
          </p>
        </div>
      `;
    } else if (metrics.mode === 'CFB') {
      dom.patternBanner.className = 'pattern-banner is-cbc-safe';
      dom.patternBanner.innerHTML = `
        <div class="pattern-banner-content">
          <div class="pattern-badge-row">
            <span class="cbc-safe-badge">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>
              Mode ${escapeHtml(metrics.modeLabel)}: Cipher Feedback (Stream)
            </span>
            <span class="mono pattern-stat">IV: ${escapeHtml(metrics.ivHex || '')}, 0 byte padding</span>
          </div>
          <p class="pattern-banner-desc">
            Antrian 64-bit diinisialisasi dengan IV lalu dienkripsi menjadi keystream, dan hasil ciphertext diumpan balik ke antrian per ${metrics.feedbackBits}-bit tanpa membutuhkan padding.
          </p>
        </div>
      `;
    } else if (metrics.mode === 'OFB') {
      dom.patternBanner.className = 'pattern-banner is-cbc-safe';
      dom.patternBanner.innerHTML = `
        <div class="pattern-banner-content">
          <div class="pattern-badge-row">
            <span class="cbc-safe-badge">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="square" stroke-linejoin="miter" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>
              Mode ${escapeHtml(metrics.modeLabel)}: Output Feedback (Stream)
            </span>
            <span class="mono pattern-stat">IV: ${escapeHtml(metrics.ivHex || '')}, 0 byte padding</span>
          </div>
          <p class="pattern-banner-desc">
            Keystream dibangkitkan dengan mengumpan balik output enkripsi antrian per ${metrics.feedbackBits}-bit secara independen dari ciphertext, sehingga kesalahan 1-bit tidak menjalar ke blok lain.
          </p>
        </div>
      `;
    } else {
      dom.patternBanner.className = 'pattern-banner hidden';
      dom.patternBanner.innerHTML = '';
    }

    const { page, pageSize } = state.inspector;
    const startBlock = page * pageSize;
    const blocks = XTEA.getBlockInspectionRange(
      paddedPlaintextBytes,
      ciphertextBytes,
      padLen,
      patternAnalysis,
      startBlock,
      pageSize,
      keystreamBytes
    );

    const rowsHtml = blocks
      .map((blk) => {
        const isEcbDup = metrics.mode === 'ECB' && blk.isDuplicateCipher;
        const rowClass = isEcbDup ? ' class="row-ecb-duplicate"' : '';

        const plainHexCells = buildSplitHexCells(blk.plaintextBytes, (b) => {
          const cls = b.isPadding ? 'byte-cell is-padding' : 'byte-cell';
          const title = b.isPadding
            ? `PKCS#7 Padding (0x${b.hex} = ${b.value})`
            : `Byte data 0x${b.hex} (${b.value})`;
          return `<span class="${cls}" title="${title}">${b.hex}</span>`;
        });

        const asciiCells = blk.plaintextBytes
          .map((b) => {
            if (b.isPadding) {
              return `<span class="ascii-char is-padding" title="PKCS#7 Padding 0x${b.hex}">P</span>`;
            }
            const cls = b.isPrintable ? 'ascii-char' : 'ascii-char is-nonprint';
            const title = b.isPrintable
              ? `ASCII '${b.ascii}' (0x${b.hex})`
              : `Byte non-printable (0x${b.hex})`;
            return `<span class="${cls}" title="${title}">${escapeHtml(b.ascii)}</span>`;
          })
          .join('');

        const cipherHexCells = buildSplitHexCells(blk.ciphertextHexBytes, (hx, idx) => {
          const cls = isEcbDup ? 'byte-cell is-cipher-dup' : 'byte-cell is-cipher';
          const ks = blk.keystreamHexBytes ? blk.keystreamHexBytes[idx] : null;
          const pt = blk.plaintextBytes[idx].hex;
          const titleAttr = ks
            ? ` title="Keystream 0x${ks} XOR Plaintext 0x${pt} = 0x${hx}"`
            : '';
          return `<span class="${cls}"${titleAttr}>${hx}</span>`;
        });

        const statusBadges = [];
        if (isEcbDup) {
          statusBadges.push(
            `<span class="row-dup-badge" title="Blok ini muncul ${blk.duplicateCount} kali dengan ciphertext identik">Identik (#${blk.duplicateGroup}, ${blk.duplicateCount}x)</span>`
          );
        }
        if (blk.paddingCount > 0) {
          statusBadges.push(
            `<span class="row-pad-badge">PKCS#7 (+${blk.paddingCount} byte)</span>`
          );
        }
        if (blk.isPartial) {
          statusBadges.push(
            `<span class="row-stream-badge">Parsial (${blk.byteCount}/8 byte, tanpa padding)</span>`
          );
        }
        if (statusBadges.length === 0) {
          statusBadges.push(
            metrics.usesPadding
              ? '<span class="row-normal-badge">Blok unik</span>'
              : '<span class="row-normal-badge">Stream unik</span>'
          );
        }

        const blockNoStr = '#' + String(blk.blockNumber).padStart(2, '0');
        const offsetHex = '0x' + blk.byteOffset.toString(16).padStart(4, '0').toUpperCase();

        return `
          <tr${rowClass}>
            <td data-label="Blok">
              <div class="block-num-cell">
                <span class="block-num-badge">${blockNoStr}</span>
                <span class="block-offset">${offsetHex}</span>
              </div>
            </td>
            <td data-label="Plaintext Hex (v0 | v1)"><div class="byte-row">${plainHexCells}</div></td>
            <td data-label="ASCII"><div class="ascii-strip">${asciiCells}</div></td>
            <td data-label="Ciphertext Hex (v0 | v1)"><div class="byte-row">${cipherHexCells}</div></td>
            <td data-label="Status Blok"><div class="block-status-stack">${statusBadges.join('')}</div></td>
          </tr>
        `;
      })
      .join('');

    dom.inspectorTbody.innerHTML = rowsHtml;

    if (totalBlocks > pageSize) {
      const shownStart = startBlock + 1;
      const shownEnd = Math.min(totalBlocks, startBlock + pageSize);
      const totalPages = Math.ceil(totalBlocks / pageSize);
      dom.inspectorPagination.classList.remove('hidden');
      dom.paginationInfo.textContent = `Menampilkan blok ${shownStart.toLocaleString('id-ID')} sampai ${shownEnd.toLocaleString('id-ID')} dari ${totalBlocks.toLocaleString('id-ID')} blok (Halaman ${page + 1}/${totalPages})`;
      dom.btnPagePrev.disabled = page === 0;
      dom.btnPageNext.disabled = shownEnd >= totalBlocks;
    } else {
      dom.inspectorPagination.classList.add('hidden');
    }
  }

  /* Text encryption and decryption */

  function formatEncryptSummary(metrics, formatName) {
    if (metrics.usesPadding) {
      return `${metrics.inputBytes} byte plaintext + ${metrics.paddingBytes} byte PKCS#7 padding menjadi ${metrics.totalBlocks} blok (${metrics.outputBytes} byte ciphertext ${formatName}).`;
    }
    if (metrics.inputBytes === 0) {
      return `Input kosong menghasilkan 0 byte ciphertext pada mode stream ${metrics.modeLabel} (tanpa padding).`;
    }
    return `${metrics.inputBytes} byte plaintext dienkripsi tanpa padding (stream ${metrics.modeLabel}) menjadi ${metrics.outputBytes} byte ciphertext ${formatName}.`;
  }

  function handleEncryptText() {
    clearAlert(dom.textAlert);
    const plaintext = dom.textInput.value;

    try {
      const t0 = performance.now();
      const result = XTEA.encryptText(plaintext, {
        ...getCryptoOptions(),
        outputFormat: state.cipherFormat,
      });
      const elapsed = (performance.now() - t0).toFixed(2);

      state.lastTextResult = result;
      state.lastSourceType = 'text';

      dom.textOutput.value = result.ciphertextText;
      dom.textOutputMeta.textContent = `${state.cipherFormat.toUpperCase()}, ${result.metrics.outputBytes} byte (${result.metrics.totalBlocks} blok)`;

      updateMetricsFromResult(result);
      renderInspector(result, true);

      showAlert(
        dom.textAlert,
        'success',
        `Enkripsi ${result.modeLabel} berhasil (${elapsed} ms)`,
        formatEncryptSummary(result.metrics, state.cipherFormat.toUpperCase())
      );
    } catch (err) {
      showAlert(dom.textAlert, 'error', 'Enkripsi gagal', err.message);
      setInspectorViewState('error', 'Enkripsi teks gagal', err.message);
    }
  }

  function handleDecryptText() {
    clearAlert(dom.textAlert);
    const ciphertext = dom.textInput.value;

    try {
      const t0 = performance.now();
      const result = XTEA.decryptText(ciphertext, {
        ...getCryptoOptions(),
        inputFormat: state.cipherFormat,
      });
      const elapsed = (performance.now() - t0).toFixed(2);

      state.lastTextResult = result;
      state.lastSourceType = 'text';

      dom.textOutput.value = result.plaintextText;
      dom.textOutputMeta.textContent = `UTF-8, ${result.metrics.outputBytes} byte (${result.plaintextText.length} karakter)`;

      updateMetricsFromResult(result);
      renderInspector(result, true);

      const decryptTitle = result.usesPadding
        ? `Dekripsi ${result.modeLabel} dan validasi PKCS#7 berhasil (${elapsed} ms)`
        : `Dekripsi ${result.modeLabel} berhasil (${elapsed} ms)`;
      const decryptDetail = result.usesPadding
        ? `${result.metrics.paddingBytes} byte padding PKCS#7 dihapus; pulih ${result.metrics.outputBytes} byte plaintext UTF-8.`
        : `Mode stream tanpa padding; pulih ${result.metrics.outputBytes} byte plaintext UTF-8.`;

      showAlert(dom.textAlert, 'success', decryptTitle, decryptDetail);
    } catch (err) {
      dom.textOutput.value = '';
      dom.textOutputMeta.textContent = 'Dekripsi gagal';
      showAlert(dom.textAlert, 'error', 'Dekripsi gagal', err.message);
      setInspectorViewState('error', 'Dekripsi teks gagal', err.message);
    }
  }

  function handleDemoECBvsCBC() {
    switchTab('text');

    if (!dom.keyInput.value.trim() || !updateKeyIndicator()) {
      setKeyFormat('utf8');
      dom.keyInput.value = 'KriptoUDINUS2026';
      updateKeyIndicator();
    }

    state.mode = 'ECB';
    updateModeUI();
    setCipherFormat('hex', false);

    /* Three identical 8-byte blocks (24 byte + 8 byte PKCS#7 padding = 4 blocks). */
    dom.textInput.value = 'UDINUS26UDINUS26UDINUS26';
    updateTextInputCounter();

    handleEncryptText();
    showToast('Contoh pola ECB dimuat: 3 blok "UDINUS26" menghasilkan ciphertext identik.');
    dom.inspectorSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function compareCurrentWithMode(targetMode) {
    state.mode = targetMode;
    const ivClean = dom.ivInput.value.replace(/\s+/g, '');
    if (MODE_META[targetMode].usesIV && !/^[0-9a-fA-F]{16}$/.test(ivClean)) {
      dom.ivInput.value = XTEA.generateRandomIV();
    }
    updateModeUI();

    if (state.lastTextResult && state.lastTextResult.operation === 'decrypt') {
      dom.textInput.value = state.lastTextResult.plaintextText;
      updateTextInputCounter();
    }

    handleEncryptText();
    showToast(`Mode diubah ke ${getActiveModeLabel()} dengan IV 64-bit. Semua blok ciphertext kini berbeda.`);
  }

  function handleSwapOutputToInput() {
    const out = dom.textOutput.value;
    if (!out) {
      showToast('Output masih kosong. Jalankan Enkripsi atau Dekripsi terlebih dahulu.');
      return;
    }
    dom.textInput.value = out;
    dom.textOutput.value = '';
    dom.textOutputMeta.textContent = 'Output dipindahkan ke Input';
    updateTextInputCounter();
    clearAlert(dom.textAlert);
    showToast('Output dipindahkan ke Input untuk uji round-trip.');
  }

  async function handleCopyOutput() {
    const out = dom.textOutput.value;
    if (!out) {
      showToast('Tidak ada hasil output untuk disalin.');
      return;
    }
    try {
      await copyToClipboard(out);
      showToast('Hasil output disalin ke clipboard.');
    } catch (_err) {
      showToast('Gagal menyalin otomatis. Salin teks langsung dari kotak Hasil Proses.');
    }
  }

  function handleClearText() {
    dom.textInput.value = '';
    dom.textOutput.value = '';
    dom.textOutputMeta.textContent = 'Belum ada hasil';
    state.lastTextResult = null;
    updateTextInputCounter();
    clearAlert(dom.textAlert);
    if (state.lastSourceType === 'text' || !state.inspector.result) {
      updateMetricsFromResult(null);
      renderInspector(null);
    }
  }

  /* File encryption and decryption with explicit loading state */

  function setFileProcessingState(isLoading, message = '') {
    state.isProcessingFile = isLoading;
    dom.fileLoading.classList.toggle('hidden', !isLoading);
    if (message) dom.fileLoadingText.textContent = message;
    dom.btnEncryptFile.disabled = isLoading || !state.selectedFile;
    dom.btnDecryptFile.disabled = isLoading || !state.selectedFile;
    dom.btnRemoveFile.disabled = isLoading;
    if (isLoading) {
      setInspectorViewState('loading');
    }
  }

  function setSelectedFileData(name, type, bytes) {
    const crc32 = computeCRC32(bytes);
    state.selectedFile = { name, type: type || 'application/octet-stream', bytes, crc32 };
    state.lastFileResult = null;

    dom.selectedFileName.textContent = name;
    dom.selectedFileDetails.textContent = `${formatFileSize(bytes.length)}, CRC-32: ${crc32}`;
    dom.selectedFileCard.classList.remove('hidden');
    dom.fileResultCard.classList.add('hidden');
    dom.btnEncryptFile.disabled = false;
    dom.btnDecryptFile.disabled = false;
    clearAlert(dom.fileAlert);
  }

  function clearSelectedFile() {
    state.selectedFile = null;
    state.lastFileResult = null;
    dom.fileInput.value = '';
    dom.selectedFileCard.classList.add('hidden');
    dom.fileResultCard.classList.add('hidden');
    dom.btnEncryptFile.disabled = true;
    dom.btnDecryptFile.disabled = true;
    clearAlert(dom.fileAlert);
  }

  async function handleFilePicked(file) {
    if (!file) return;
    setFileProcessingState(true, `Membaca byte dari "${file.name}"...`);
    try {
      const buffer = await file.arrayBuffer();
      const bytes = new Uint8Array(buffer);
      setSelectedFileData(file.name, file.type, bytes);
      setInspectorViewState(state.inspector.result ? 'table' : 'empty');
      showToast(`File "${file.name}" dimuat (${formatFileSize(bytes.length)}).`);
    } catch (err) {
      showAlert(dom.fileAlert, 'error', 'Gagal membaca file', err.message);
      setInspectorViewState('error', 'Gagal membaca file', err.message);
    } finally {
      setFileProcessingState(false);
    }
  }

  function deriveDecryptedFileName(name) {
    if (name.toLowerCase().endsWith('.enc') && name.length > 4) {
      return name.slice(0, -4);
    }
    return `decrypted_${name}`;
  }

  /* Yield one frame before synchronous XTEA computation so the loading indicator paints. */
  function runWithPaintFrame(work) {
    requestAnimationFrame(() => {
      setTimeout(work, 0);
    });
  }

  function handleEncryptFile() {
    clearAlert(dom.fileAlert);
    if (!state.selectedFile || state.isProcessingFile) return;

    const targetFile = state.selectedFile;
    setFileProcessingState(true, `Mengenkripsi "${targetFile.name}" (${getActiveModeLabel()})...`);

    runWithPaintFrame(() => {
      try {
        const t0 = performance.now();
        const result = XTEA.encryptBytes(targetFile.bytes, getCryptoOptions());
        const elapsed = (performance.now() - t0).toFixed(2);

        const outputName = `${targetFile.name}.enc`;
        const outCrc = computeCRC32(result.ciphertextBytes);

        state.lastFileResult = {
          operation: 'encrypt',
          outputName,
          bytes: result.ciphertextBytes,
          crc32: outCrc,
          inputSize: result.metrics.inputBytes,
          outputSize: result.metrics.outputBytes,
          mode: result.modeLabel,
        };
        state.lastSourceType = 'file';

        const padSummary = result.usesPadding
          ? `(+${result.metrics.paddingBytes}B PKCS#7)`
          : '(stream tanpa padding)';
        dom.fileResultBadge.className = 'status-tag tag-ok';
        dom.fileResultBadge.textContent = `Enkripsi ${result.modeLabel} selesai (${elapsed} ms)`;
        dom.fileResultName.textContent = outputName;
        dom.fileResultMeta.textContent = `${formatFileSize(result.metrics.outputBytes)}, ${result.metrics.totalBlocks.toLocaleString('id-ID')} blok ${padSummary}, CRC-32: ${outCrc}`;
        dom.fileResultCard.classList.remove('hidden');

        updateMetricsFromResult(result);
        renderInspector(result, true);

        showAlert(
          dom.fileAlert,
          'success',
          `File berhasil dienkripsi (${result.modeLabel})`,
          `Hasil siap sebagai "${outputName}". Klik Unduh File atau Muat ke Input (Round-Trip) untuk menguji dekripsi.`
        );
      } catch (err) {
        dom.fileResultCard.classList.add('hidden');
        showAlert(dom.fileAlert, 'error', 'Enkripsi file gagal', err.message);
        setInspectorViewState('error', 'Enkripsi file gagal', err.message);
      } finally {
        setFileProcessingState(false);
      }
    });
  }

  function handleDecryptFile() {
    clearAlert(dom.fileAlert);
    if (!state.selectedFile || state.isProcessingFile) return;

    const targetFile = state.selectedFile;
    setFileProcessingState(true, `Mendekripsi "${targetFile.name}" (${getActiveModeLabel()})...`);

    runWithPaintFrame(() => {
      try {
        const t0 = performance.now();
        const result = XTEA.decryptBytes(targetFile.bytes, getCryptoOptions());
        const elapsed = (performance.now() - t0).toFixed(2);

        const outputName = deriveDecryptedFileName(targetFile.name);
        const outCrc = computeCRC32(result.plaintextBytes);

        state.lastFileResult = {
          operation: 'decrypt',
          outputName,
          bytes: result.plaintextBytes,
          crc32: outCrc,
          inputSize: result.metrics.inputBytes,
          outputSize: result.metrics.outputBytes,
          mode: result.modeLabel,
        };
        state.lastSourceType = 'file';

        const decBadge = result.usesPadding
          ? `Dekripsi ${result.modeLabel} terverifikasi (${elapsed} ms)`
          : `Dekripsi ${result.modeLabel} selesai (${elapsed} ms)`;
        const decMetaPad = result.usesPadding
          ? `PKCS#7 -${result.metrics.paddingBytes}B valid`
          : 'stream tanpa padding';
        const decAlertDetail = result.usesPadding
          ? `Integritas PKCS#7 terverifikasi. File "${outputName}" (${result.metrics.outputBytes.toLocaleString('id-ID')} byte, CRC-32: ${outCrc}) siap diunduh.`
          : `Dekripsi stream selesai. File "${outputName}" (${result.metrics.outputBytes.toLocaleString('id-ID')} byte, CRC-32: ${outCrc}) siap diunduh.`;

        dom.fileResultBadge.className = 'status-tag tag-ok';
        dom.fileResultBadge.textContent = decBadge;
        dom.fileResultName.textContent = outputName;
        dom.fileResultMeta.textContent = `${formatFileSize(result.metrics.outputBytes)}, ${decMetaPad}, CRC-32: ${outCrc}`;
        dom.fileResultCard.classList.remove('hidden');

        updateMetricsFromResult(result);
        renderInspector(result, true);

        showAlert(
          dom.fileAlert,
          'success',
          `File berhasil didekripsi (${result.modeLabel})`,
          decAlertDetail
        );
      } catch (err) {
        dom.fileResultCard.classList.add('hidden');
        showAlert(dom.fileAlert, 'error', 'Dekripsi file gagal', err.message);
        setInspectorViewState('error', 'Dekripsi file gagal', err.message);
      } finally {
        setFileProcessingState(false);
      }
    });
  }

  function handleDownloadFile() {
    if (!state.lastFileResult) return;
    const blob = new Blob([state.lastFileResult.bytes], {
      type: 'application/octet-stream',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = state.lastFileResult.outputName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast(`Mengunduh "${state.lastFileResult.outputName}".`);
  }

  function handleRoundtripFile() {
    if (!state.lastFileResult) return;
    const { outputName, bytes } = state.lastFileResult;
    setSelectedFileData(outputName, 'application/octet-stream', bytes.slice());
    showToast(`"${outputName}" dimuat ke input. Pilih Dekripsi atau Enkripsi untuk uji round-trip.`);
  }

  /* Tab, radio, and format switching */

  function switchTab(tabName, moveFocus = false) {
    state.activeTab = tabName;
    dom.tabBtns.forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
      btn.setAttribute('tabindex', active ? '0' : '-1');
      if (active && moveFocus) btn.focus();
    });

    const isText = tabName === 'text';
    dom.tabPanelText.classList.toggle('active', isText);
    dom.tabPanelText.hidden = !isText;
    dom.tabPanelFile.classList.toggle('active', !isText);
    dom.tabPanelFile.hidden = isText;
  }

  function setKeyFormat(format) {
    state.keyFormat = format;
    dom.keyFormatBtns.forEach((btn) => {
      const active = btn.dataset.keyFormat === format;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
    dom.keyInput.placeholder =
      format === 'hex'
        ? 'Masukkan kunci Hex (32 karakter Hex = 16 byte)'
        : 'Masukkan kunci teks UTF-8 (dinormalisasi ke 16 byte)';
    updateKeyIndicator();
  }

  function setCipherFormat(format, refreshLastOutput = true) {
    state.cipherFormat = format;
    dom.cipherFormatBtns.forEach((btn) => {
      const active = btn.dataset.cipherFormat === format;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });

    if (
      refreshLastOutput &&
      state.lastTextResult &&
      state.lastTextResult.operation === 'encrypt' &&
      dom.textOutput.value
    ) {
      const formatted =
        format === 'base64'
          ? state.lastTextResult.ciphertextBase64
          : state.lastTextResult.ciphertextHex;
      dom.textOutput.value = formatted;
      dom.textOutputMeta.textContent = `${format.toUpperCase()}, ${state.lastTextResult.metrics.outputBytes} byte (${state.lastTextResult.metrics.totalBlocks} blok)`;
      if (!dom.textAlert.classList.contains('hidden') && dom.textAlert.classList.contains('alert-success')) {
        const m = state.lastTextResult.metrics;
        showAlert(
          dom.textAlert,
          'success',
          `Enkripsi ${m.modeLabel} berhasil`,
          formatEncryptSummary(m, format.toUpperCase())
        );
      }
    }
  }

  /* Event bindings */

  function bindEvents() {
    dom.btnThemeToggle.addEventListener('click', () => {
      const nextTheme = state.theme === 'dark' ? 'light' : 'dark';
      applyTheme(nextTheme, true);
      showToast(nextTheme === 'dark' ? 'Mode gelap aktif.' : 'Mode terang aktif.');
    });

    dom.keyFormatBtns.forEach((btn) => {
      btn.addEventListener('click', () => setKeyFormat(btn.dataset.keyFormat));
    });

    dom.keyInput.addEventListener('input', updateKeyIndicator);

    dom.btnToggleKeyVis.addEventListener('click', () => {
      state.keyVisible = !state.keyVisible;
      updateKeyVisibilityUI();
    });

    dom.btnGenKey.addEventListener('click', () => {
      dom.keyInput.value = XTEA.generateRandomKey(state.keyFormat);
      updateKeyIndicator();
      showToast(`Kunci acak 128-bit (${state.keyFormat.toUpperCase()}) dibuat.`);
    });

    dom.modeBtns.forEach((btn, index) => {
      btn.addEventListener('click', () => {
        state.mode = btn.dataset.mode;
        updateModeUI();
      });

      btn.addEventListener('keydown', (e) => {
        let nextIdx = null;
        if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
          nextIdx = (index + 1) % dom.modeBtns.length;
        } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
          nextIdx = (index - 1 + dom.modeBtns.length) % dom.modeBtns.length;
        } else if (e.key === 'Home') {
          nextIdx = 0;
        } else if (e.key === 'End') {
          nextIdx = dom.modeBtns.length - 1;
        }
        if (nextIdx !== null) {
          e.preventDefault();
          const nextBtn = dom.modeBtns[nextIdx];
          state.mode = nextBtn.dataset.mode;
          updateModeUI();
          nextBtn.focus();
        }
      });
    });

    dom.feedbackBitBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        state.feedbackBits = Number(btn.dataset.feedbackBits);
        updateModeUI();
      });
    });

    dom.ivInput.addEventListener('input', updateIVIndicator);

    dom.btnGenIV.addEventListener('click', () => {
      dom.ivInput.value = XTEA.generateRandomIV();
      updateIVIndicator();
      showToast('IV acak 64-bit (16 karakter Hex) dibuat.');
    });

    dom.tabBtns.forEach((btn, index) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
      btn.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          const nextIdx = (index + 1) % dom.tabBtns.length;
          switchTab(dom.tabBtns[nextIdx].dataset.tab, true);
        } else if (e.key === 'Home') {
          e.preventDefault();
          switchTab(dom.tabBtns[0].dataset.tab, true);
        } else if (e.key === 'End') {
          e.preventDefault();
          switchTab(dom.tabBtns[dom.tabBtns.length - 1].dataset.tab, true);
        }
      });
    });

    dom.cipherFormatBtns.forEach((btn) => {
      btn.addEventListener('click', () => setCipherFormat(btn.dataset.cipherFormat, true));
    });

    dom.textInput.addEventListener('input', updateTextInputCounter);
    dom.btnDemoEcb.addEventListener('click', handleDemoECBvsCBC);
    dom.btnEncryptText.addEventListener('click', handleEncryptText);
    dom.btnDecryptText.addEventListener('click', handleDecryptText);
    dom.btnSwapText.addEventListener('click', handleSwapOutputToInput);
    dom.btnCopyOutput.addEventListener('click', handleCopyOutput);
    dom.btnClearText.addEventListener('click', handleClearText);

    dom.btnEmptyDemo.addEventListener('click', handleDemoECBvsCBC);
    dom.btnFocusInput.addEventListener('click', () => {
      switchTab('text');
      dom.textInput.focus();
      dom.textInput.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });

    dom.fileDropzone.addEventListener('click', () => dom.fileInput.click());

    dom.fileInput.addEventListener('change', (e) => {
      if (e.target.files && e.target.files[0]) {
        handleFilePicked(e.target.files[0]);
      }
    });

    ['dragenter', 'dragover'].forEach((evt) => {
      dom.fileDropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dom.fileDropzone.classList.add('drag-over');
      });
    });

    ['dragleave', 'drop'].forEach((evt) => {
      dom.fileDropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dom.fileDropzone.classList.remove('drag-over');
      });
    });

    dom.fileDropzone.addEventListener('drop', (e) => {
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files[0]) {
        handleFilePicked(files[0]);
      }
    });

    dom.btnRemoveFile.addEventListener('click', clearSelectedFile);
    dom.btnEncryptFile.addEventListener('click', handleEncryptFile);
    dom.btnDecryptFile.addEventListener('click', handleDecryptFile);
    dom.btnDownloadFile.addEventListener('click', handleDownloadFile);
    dom.btnRoundtripFile.addEventListener('click', handleRoundtripFile);

    dom.btnPagePrev.addEventListener('click', () => {
      if (state.inspector.page > 0) {
        state.inspector.page--;
        renderInspector(state.inspector.result, false);
      }
    });

    dom.btnPageNext.addEventListener('click', () => {
      if (!state.inspector.result) return;
      const maxPage = Math.ceil(state.inspector.result.metrics.totalBlocks / state.inspector.pageSize) - 1;
      if (state.inspector.page < maxPage) {
        state.inspector.page++;
        renderInspector(state.inspector.result, false);
      }
    });
  }

  function init() {
    applyTheme(state.theme, false);
    bindEvents();
    updateKeyVisibilityUI();
    updateKeyIndicator();
    updateModeUI();
    updateTextInputCounter();
    updateMetricsFromResult(null);
    setInspectorViewState('empty');
  }

  init();
})();
