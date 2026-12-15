(() => {
  'use strict';

  const STORAGE_KEY = 'psb_encrypted_vault_v1';
  const VAULT_FORMAT = 'psb-vault-v1';
  const PBKDF2_ITERATIONS = 310000;
  const MAX_DESCRIPTION_LINES = 5;

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  /* ==================== APPLICATION STATE ==================== */
  const state = {
    encryptedVault: null,   // { app, format, kdf, iterations, cipher, salt, iv, ciphertext, updatedAt }
    activeWords: null,      // string[5] held ONLY in volatile memory while unlocked
    entries: [],            // Decrypted password entries held ONLY in memory while unlocked
    searchQuery: '',
    activeRecIndex: -1,
    fileHandle: null,       // Optional FileSystemFileHandle (Chrome/Edge Desktop)
    needsFileSave: false,
    vaultSourceLabel: '',
    currentView: 'login',   // 'login' | 'dashboard' | 'editor' | 'settings'
    editor: {
      mode: 'create',       // 'create' | 'view' | 'edit'
      entryId: null,
      snapshot: null
    },
    pendingFileAction: null // 'login-open' | 'settings-import'
  };

  /* ==================== DOM REFERENCES ==================== */
  const views = {
    login: document.getElementById('view-login'),
    dashboard: document.getElementById('view-dashboard'),
    editor: document.getElementById('view-editor'),
    settings: document.getElementById('view-settings')
  };

  const els = {
    // Login / Setup
    loginHeading: document.getElementById('login-heading'),
    loginDescription: document.getElementById('login-description'),
    setupWarning: document.getElementById('setup-warning'),
    vaultSourceBanner: document.getElementById('vault-source-banner'),
    vaultSourceText: document.getElementById('vault-source-text'),
    authForm: document.getElementById('auth-form'),
    btnToggleAuthWords: document.getElementById('btn-toggle-auth-words'),
    setupConfirmSection: document.getElementById('setup-confirm-section'),
    authError: document.getElementById('auth-error'),
    btnAuthSubmit: document.getElementById('btn-auth-submit'),
    btnAuthSubmitText: document.getElementById('btn-auth-submit-text'),
    btnOpenVaultFile: document.getElementById('btn-open-vault-file'),
    btnResetVault: document.getElementById('btn-reset-vault'),

    // Dashboard
    btnFileSyncPill: document.getElementById('btn-file-sync-pill'),
    syncPillLabel: document.getElementById('sync-pill-label'),
    btnOpenSettings: document.getElementById('btn-open-settings'),
    dashboardSearch: document.getElementById('dashboard-search'),
    btnClearSearch: document.getElementById('btn-clear-search'),
    searchRecommendations: document.getElementById('search-recommendations'),
    btnAddPassword: document.getElementById('btn-add-password'),
    entriesCount: document.getElementById('entries-count'),
    btnResetFilter: document.getElementById('btn-reset-filter'),
    passwordCardsGrid: document.getElementById('password-cards-grid'),
    dashboardEmpty: document.getElementById('dashboard-empty'),
    emptyStateTitle: document.getElementById('empty-state-title'),
    emptyStateDesc: document.getElementById('empty-state-desc'),
    btnEmptyAdd: document.getElementById('btn-empty-add'),

    // Editor
    btnEditorBack: document.getElementById('btn-editor-back'),
    editorHeading: document.getElementById('editor-heading'),
    btnEditorCancel: document.getElementById('btn-editor-cancel'),
    btnEditorPrimary: document.getElementById('btn-editor-primary'),
    editorModeBanner: document.getElementById('editor-mode-banner'),
    editorForm: document.getElementById('editor-form'),
    fieldDomain: document.getElementById('field-domain'),
    fieldEmail: document.getElementById('field-email'),
    btnCopyEmail: document.getElementById('btn-copy-email'),
    fieldPassword: document.getElementById('field-password'),
    btnGeneratePassword: document.getElementById('btn-generate-password'),
    btnTogglePassword: document.getElementById('btn-toggle-password'),
    btnCopyPassword: document.getElementById('btn-copy-password'),
    radioAutoSignInYes: document.getElementById('radio-autosignin-yes'),
    radioAutoSignInNo: document.getElementById('radio-autosignin-no'),
    fieldDescription: document.getElementById('field-description'),
    descriptionLinesHint: document.getElementById('description-lines-hint'),
    editorError: document.getElementById('editor-error'),
    editorDangerZone: document.getElementById('editor-danger-zone'),
    btnDeleteEntry: document.getElementById('btn-delete-entry'),

    // Settings
    btnSettingsBack: document.getElementById('btn-settings-back'),
    changeWordsForm: document.getElementById('change-words-form'),
    btnToggleSettingsWords: document.getElementById('btn-toggle-settings-words'),
    changeWordsError: document.getElementById('change-words-error'),
    changeWordsSuccess: document.getElementById('change-words-success'),
    btnChangeWords: document.getElementById('btn-change-words'),
    fsSyncBox: document.getElementById('fs-sync-box'),
    fsSyncStatus: document.getElementById('fs-sync-status'),
    btnLinkLocalFile: document.getElementById('btn-link-local-file'),
    btnExportEncrypted: document.getElementById('btn-export-encrypted'),
    btnExportUnencrypted: document.getElementById('btn-export-unencrypted'),
    btnImportFile: document.getElementById('btn-import-file'),
    btnLockOut: document.getElementById('btn-lock-out'),

    // Shared
    hiddenFileInput: document.getElementById('hidden-file-input'),
    modalBackdrop: document.getElementById('modal-backdrop'),
    modalTitle: document.getElementById('modal-title'),
    modalBody: document.getElementById('modal-body'),
    btnModalClose: document.getElementById('btn-modal-close'),
    toastContainer: document.getElementById('toast-container')
  };

  /* ==================== BASE64 & BYTE UTILITIES ==================== */
  function bytesToBase64(bytes) {
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < bytes.length; i += chunk) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
    }
    return btoa(binary);
  }

  function base64ToBytes(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function getRandomBytes(length) {
    const buf = new Uint8Array(length);
    crypto.getRandomValues(buf);
    return buf;
  }

  /* ==================== PURE-JS FALLBACK CRYPTO (PBKDF2-SHA256 + AES-256-GCM) ==================== */
  // Used only when window.crypto.subtle is unavailable (e.g. testing on phone over plain LAN HTTP).
  const PureCrypto = (() => {
    const K256 = new Uint32Array([
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);

    const W_TMP = new Uint32Array(64);
    const SHA256_IV = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);

    function rotr(x, n) {
      return (x >>> n) | (x << (32 - n));
    }

    function sha256CompressBlock(state) {
      for (let i = 16; i < 64; i++) {
        const w15 = W_TMP[i - 15];
        const w2 = W_TMP[i - 2];
        const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
        const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
        W_TMP[i] = (W_TMP[i - 16] + s0 + W_TMP[i - 7] + s1) >>> 0;
      }
      let a = state[0], b = state[1], c = state[2], d = state[3];
      let e = state[4], f = state[5], g = state[6], h = state[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ ((~e) & g);
        const temp1 = (h + S1 + ch + K256[i] + W_TMP[i]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      state[0] = (state[0] + a) >>> 0; state[1] = (state[1] + b) >>> 0;
      state[2] = (state[2] + c) >>> 0; state[3] = (state[3] + d) >>> 0;
      state[4] = (state[4] + e) >>> 0; state[5] = (state[5] + f) >>> 0;
      state[6] = (state[6] + g) >>> 0; state[7] = (state[7] + h) >>> 0;
    }

    function sha256(msg) {
      const bitLen = msg.length * 8;
      const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
      const buf = new Uint8Array(paddedLen);
      buf.set(msg);
      buf[msg.length] = 0x80;
      const view = new DataView(buf.buffer);
      view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
      view.setUint32(paddedLen - 4, bitLen >>> 0, false);

      const hState = new Uint32Array(SHA256_IV);
      for (let offset = 0; offset < paddedLen; offset += 64) {
        for (let i = 0; i < 16; i++) {
          W_TMP[i] = view.getUint32(offset + i * 4, false);
        }
        sha256CompressBlock(hState);
      }

      const out = new Uint8Array(32);
      const ov = new DataView(out.buffer);
      for (let i = 0; i < 8; i++) ov.setUint32(i * 4, hState[i], false);
      return out;
    }

    function hmacSha256(key, data) {
      const k = key.length > 64 ? sha256(key) : key;
      const ipad = new Uint8Array(64);
      const opad = new Uint8Array(64);
      ipad.fill(0x36);
      opad.fill(0x5c);
      for (let i = 0; i < k.length; i++) {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
      }
      const inner = new Uint8Array(64 + data.length);
      inner.set(ipad);
      inner.set(data, 64);
      const innerHash = sha256(inner);
      const outer = new Uint8Array(64 + 32);
      outer.set(opad);
      outer.set(innerHash, 64);
      return sha256(outer);
    }

    function pbkdf2Sha256(password, salt, iterations, keyLen) {
      const k = password.length > 64 ? sha256(password) : password;
      const ipad = new Uint8Array(64);
      const opad = new Uint8Array(64);
      ipad.fill(0x36);
      opad.fill(0x5c);
      for (let i = 0; i < k.length; i++) {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
      }

      // Precompute inner and outer SHA-256 midstates for 64-byte key pads
      const innerMid = new Uint32Array(SHA256_IV);
      const ipadView = new DataView(ipad.buffer);
      for (let i = 0; i < 16; i++) W_TMP[i] = ipadView.getUint32(i * 4, false);
      sha256CompressBlock(innerMid);

      const outerMid = new Uint32Array(SHA256_IV);
      const opadView = new DataView(opad.buffer);
      for (let i = 0; i < 16; i++) W_TMP[i] = opadView.getUint32(i * 4, false);
      sha256CompressBlock(outerMid);

      const blocks = Math.ceil(keyLen / 32);
      const derived = new Uint8Array(blocks * 32);
      const saltBlock = new Uint8Array(salt.length + 4);
      saltBlock.set(salt);

      const curState = new Uint32Array(8);
      const uWords = new Uint32Array(8);
      const tWords = new Uint32Array(8);

      for (let b = 1; b <= blocks; b++) {
        saltBlock[salt.length] = (b >>> 24) & 0xff;
        saltBlock[salt.length + 1] = (b >>> 16) & 0xff;
        saltBlock[salt.length + 2] = (b >>> 8) & 0xff;
        saltBlock[salt.length + 3] = b & 0xff;

        const u1 = hmacSha256(k, saltBlock);
        const u1View = new DataView(u1.buffer);
        for (let i = 0; i < 8; i++) {
          uWords[i] = u1View.getUint32(i * 4, false);
          tWords[i] = uWords[i];
        }

        for (let iter = 2; iter <= iterations; iter++) {
          // Inner HMAC block: 64-byte ipad (midstate) + 32-byte uWords
          for (let i = 0; i < 8; i++) W_TMP[i] = uWords[i];
          W_TMP[8] = 0x80000000;
          W_TMP[9] = 0; W_TMP[10] = 0; W_TMP[11] = 0;
          W_TMP[12] = 0; W_TMP[13] = 0; W_TMP[14] = 0;
          W_TMP[15] = 768; // (64 + 32) * 8 bits
          curState.set(innerMid);
          sha256CompressBlock(curState);

          // Outer HMAC block: 64-byte opad (midstate) + 32-byte innerHash
          for (let i = 0; i < 8; i++) W_TMP[i] = curState[i];
          W_TMP[8] = 0x80000000;
          W_TMP[9] = 0; W_TMP[10] = 0; W_TMP[11] = 0;
          W_TMP[12] = 0; W_TMP[13] = 0; W_TMP[14] = 0;
          W_TMP[15] = 768;
          curState.set(outerMid);
          sha256CompressBlock(curState);

          for (let i = 0; i < 8; i++) {
            uWords[i] = curState[i];
            tWords[i] ^= curState[i];
          }
        }

        const outView = new DataView(derived.buffer, (b - 1) * 32, 32);
        for (let i = 0; i < 8; i++) outView.setUint32(i * 4, tWords[i], false);
      }
      return derived.subarray(0, keyLen);
    }

    // AES-256 S-box and Rcon
    const SBOX = new Uint8Array([
      0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
      0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
      0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
      0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
      0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
      0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
      0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
      0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
      0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
      0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
      0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
      0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
      0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
      0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
      0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
      0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
    ]);
    const RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

    function expandKey256(key) {
      const rk = new Uint8Array(240); // 15 round keys * 16 bytes
      rk.set(key);
      let bytesGen = 32;
      let rconIdx = 0;
      const tmp = new Uint8Array(4);
      while (bytesGen < 240) {
        tmp[0] = rk[bytesGen - 4];
        tmp[1] = rk[bytesGen - 3];
        tmp[2] = rk[bytesGen - 2];
        tmp[3] = rk[bytesGen - 1];
        if (bytesGen % 32 === 0) {
          const t = tmp[0];
          tmp[0] = SBOX[tmp[1]] ^ RCON[rconIdx++];
          tmp[1] = SBOX[tmp[2]];
          tmp[2] = SBOX[tmp[3]];
          tmp[3] = SBOX[t];
        } else if (bytesGen % 32 === 16) {
          tmp[0] = SBOX[tmp[0]];
          tmp[1] = SBOX[tmp[1]];
          tmp[2] = SBOX[tmp[2]];
          tmp[3] = SBOX[tmp[3]];
        }
        for (let i = 0; i < 4; i++) {
          rk[bytesGen] = rk[bytesGen - 32] ^ tmp[i];
          bytesGen++;
        }
      }
      return rk;
    }

    function xtime(a) {
      return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
    }

    function aes256EncryptBlock(rk, input16) {
      const s = new Uint8Array(input16);
      for (let i = 0; i < 16; i++) s[i] ^= rk[i];

      for (let round = 1; round <= 14; round++) {
        for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];

        // ShiftRows (column-major state)
        let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
        t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
        t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

        if (round < 14) {
          for (let c = 0; c < 4; c++) {
            const idx = c * 4;
            const a0 = s[idx], a1 = s[idx + 1], a2 = s[idx + 2], a3 = s[idx + 3];
            const xr = a0 ^ a1 ^ a2 ^ a3;
            s[idx]     ^= xr ^ xtime(a0 ^ a1);
            s[idx + 1] ^= xr ^ xtime(a1 ^ a2);
            s[idx + 2] ^= xr ^ xtime(a2 ^ a3);
            s[idx + 3] ^= xr ^ xtime(a3 ^ a0);
          }
        }
        const rkOff = round * 16;
        for (let i = 0; i < 16; i++) s[i] ^= rk[rkOff + i];
      }
      return s;
    }

    function gf128Mul(x, y) {
      const z = new Uint8Array(16);
      const v = new Uint8Array(y);
      for (let i = 0; i < 128; i++) {
        const bit = (x[i >> 3] >> (7 - (i & 7))) & 1;
        if (bit) {
          for (let j = 0; j < 16; j++) z[j] ^= v[j];
        }
        const lsb = v[15] & 1;
        for (let j = 15; j > 0; j--) {
          v[j] = ((v[j] >>> 1) | ((v[j - 1] & 1) << 7)) & 0xff;
        }
        v[0] = (v[0] >>> 1) & 0xff;
        if (lsb) v[0] ^= 0xe1;
      }
      return z;
    }

    function ghash(h, ciphertext) {
      let y = new Uint8Array(16);
      for (let i = 0; i < ciphertext.length; i += 16) {
        const block = new Uint8Array(16);
        block.set(ciphertext.subarray(i, Math.min(i + 16, ciphertext.length)));
        for (let j = 0; j < 16; j++) y[j] ^= block[j];
        y = gf128Mul(y, h);
      }
      const lenBlock = new Uint8Array(16);
      const bitLen = ciphertext.length * 8;
      const view = new DataView(lenBlock.buffer);
      view.setUint32(8, Math.floor(bitLen / 0x100000000), false);
      view.setUint32(12, bitLen >>> 0, false);
      for (let j = 0; j < 16; j++) y[j] ^= lenBlock[j];
      return gf128Mul(y, h);
    }

    function gctr(rk, icb, input) {
      const out = new Uint8Array(input.length);
      const cb = new Uint8Array(icb);
      const view = new DataView(cb.buffer);
      for (let i = 0; i < input.length; i += 16) {
        const ks = aes256EncryptBlock(rk, cb);
        const end = Math.min(16, input.length - i);
        for (let j = 0; j < end; j++) {
          out[i + j] = input[i + j] ^ ks[j];
        }
        view.setUint32(12, (view.getUint32(12, false) + 1) >>> 0, false);
      }
      return out;
    }

    function aes256GcmEncrypt(key32, iv12, plaintext) {
      const rk = expandKey256(key32);
      const h = aes256EncryptBlock(rk, new Uint8Array(16));
      const j0 = new Uint8Array(16);
      j0.set(iv12);
      j0[15] = 1;

      const cb1 = new Uint8Array(j0);
      cb1[15] = 2;
      const ciphertext = gctr(rk, cb1, plaintext);
      const s = ghash(h, ciphertext);
      const eJ0 = aes256EncryptBlock(rk, j0);

      const out = new Uint8Array(ciphertext.length + 16);
      out.set(ciphertext);
      for (let i = 0; i < 16; i++) {
        out[ciphertext.length + i] = s[i] ^ eJ0[i];
      }
      return out;
    }

    function aes256GcmDecrypt(key32, iv12, dataWithTag) {
      if (dataWithTag.length < 16) {
        throw new Error('Invalid ciphertext');
      }
      const ciphertext = dataWithTag.subarray(0, dataWithTag.length - 16);
      const tag = dataWithTag.subarray(dataWithTag.length - 16);

      const rk = expandKey256(key32);
      const h = aes256EncryptBlock(rk, new Uint8Array(16));
      const j0 = new Uint8Array(16);
      j0.set(iv12);
      j0[15] = 1;

      const s = ghash(h, ciphertext);
      const eJ0 = aes256EncryptBlock(rk, j0);

      let diff = 0;
      for (let i = 0; i < 16; i++) {
        diff |= (s[i] ^ eJ0[i]) ^ tag[i];
      }
      if (diff !== 0) {
        throw new Error('Authentication tag mismatch');
      }

      const cb1 = new Uint8Array(j0);
      cb1[15] = 2;
      return gctr(rk, cb1, ciphertext);
    }

    return {
      pbkdf2Sha256,
      aes256GcmEncrypt,
      aes256GcmDecrypt
    };
  })();

  /* ==================== VAULT CRYPTO API ==================== */
  function wordsToPassphraseBytes(words) {
    return encoder.encode(words.map((w) => w.trim()).join('\x00'));
  }

  async function encryptVaultPayload(words, payloadObject) {
    const salt = getRandomBytes(16);
    const iv = getRandomBytes(12);
    const plaintext = encoder.encode(JSON.stringify(payloadObject));
    const passBytes = wordsToPassphraseBytes(words);

    let encryptedBytes;
    if (window.crypto && window.crypto.subtle) {
      const keyMaterial = await window.crypto.subtle.importKey(
        'raw',
        passBytes,
        'PBKDF2',
        false,
        ['deriveKey']
      );
      const aesKey = await window.crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt,
          iterations: PBKDF2_ITERATIONS,
          hash: 'SHA-256'
        },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt']
      );
      const cipherBuf = await window.crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        aesKey,
        plaintext
      );
      encryptedBytes = new Uint8Array(cipherBuf);
    } else {
      const key = PureCrypto.pbkdf2Sha256(passBytes, salt, PBKDF2_ITERATIONS, 32);
      encryptedBytes = PureCrypto.aes256GcmEncrypt(key, iv, plaintext);
    }

    return {
      app: 'PasswordStorebox',
      format: VAULT_FORMAT,
      kdf: 'PBKDF2-SHA256',
      iterations: PBKDF2_ITERATIONS,
      cipher: 'AES-256-GCM',
      salt: bytesToBase64(salt),
      iv: bytesToBase64(iv),
      ciphertext: bytesToBase64(encryptedBytes),
      updatedAt: payloadObject.updatedAt
    };
  }

  async function decryptVaultPayload(words, vaultObj) {
    if (!isValidEncryptedVault(vaultObj)) {
      throw new Error('Invalid encrypted vault file format.');
    }

    const salt = base64ToBytes(vaultObj.salt);
    const iv = base64ToBytes(vaultObj.iv);
    const cipherBytes = base64ToBytes(vaultObj.ciphertext);
    const iterations = Number(vaultObj.iterations) || PBKDF2_ITERATIONS;
    const passBytes = wordsToPassphraseBytes(words);

    let plainBytes;
    if (window.crypto && window.crypto.subtle) {
      const keyMaterial = await window.crypto.subtle.importKey(
        'raw',
        passBytes,
        'PBKDF2',
        false,
        ['deriveKey']
      );
      const aesKey = await window.crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt,
          iterations,
          hash: 'SHA-256'
        },
        keyMaterial,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
      );
      const plainBuf = await window.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        aesKey,
        cipherBytes
      );
      plainBytes = new Uint8Array(plainBuf);
    } else {
      const key = PureCrypto.pbkdf2Sha256(passBytes, salt, iterations, 32);
      plainBytes = PureCrypto.aes256GcmDecrypt(key, iv, cipherBytes);
    }

    const parsed = JSON.parse(decoder.decode(plainBytes));
    if (!parsed || !Array.isArray(parsed.entries)) {
      throw new Error('Decrypted payload is malformed.');
    }
    return parsed;
  }

  function isValidEncryptedVault(obj) {
    return Boolean(
      obj &&
      typeof obj === 'object' &&
      obj.format === VAULT_FORMAT &&
      typeof obj.salt === 'string' &&
      typeof obj.iv === 'string' &&
      typeof obj.ciphertext === 'string'
    );
  }

  /* ==================== VALIDATION & HELPERS ==================== */
  function readWordGroup(groupName) {
    const inputs = Array.from(document.querySelectorAll(`input[data-word-group="${groupName}"]`));
    inputs.sort((a, b) => Number(a.dataset.index) - Number(b.dataset.index));
    return inputs.map((el) => el.value.trim());
  }

  function clearWordGroup(groupName) {
    const inputs = document.querySelectorAll(`input[data-word-group="${groupName}"]`);
    inputs.forEach((el) => {
      el.value = '';
    });
  }

  function validateFiveWords(words, labelPrefix = 'Words') {
    if (!Array.isArray(words) || words.length !== 5) {
      return `${labelPrefix} must contain exactly 5 words.`;
    }
    for (let i = 0; i < 5; i++) {
      if (!words[i]) {
        return `Please enter Word ${i + 1}.`;
      }
      if (/\s/.test(words[i])) {
        return `Word ${i + 1} must be a single word with no spaces.`;
      }
    }
    return null;
  }

  function wordsEqual(a, b) {
    return a.length === 5 && b.length === 5 && a.every((w, i) => w === b[i]);
  }

  function createEntryId() {
    if (crypto.randomUUID) return crypto.randomUUID();
    return 'entry-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 9);
  }

  function normalizeEntry(raw) {
    return {
      id: typeof raw.id === 'string' && raw.id ? raw.id : createEntryId(),
      domain: String(raw.domain || '').trim(),
      emailUsername: String(raw.emailUsername ?? raw.email ?? raw.username ?? '').trim(),
      password: String(raw.password ?? ''),
      autoSignIn: Boolean(raw.autoSignIn ?? raw.auto_sign_in ?? false),
      description: limitToFiveLines(String(raw.description ?? raw.notes ?? '')),
      createdAt: raw.createdAt || new Date().toISOString(),
      updatedAt: raw.updatedAt || new Date().toISOString()
    };
  }

  function limitToFiveLines(text) {
    const lines = text.replace(/\r\n/g, '\n').split('\n');
    if (lines.length <= MAX_DESCRIPTION_LINES) return lines.join('\n');
    return lines.slice(0, MAX_DESCRIPTION_LINES).join('\n');
  }

  function countLines(text) {
    if (!text) return 0;
    return text.replace(/\r\n/g, '\n').split('\n').length;
  }

  function getDomainColor(domain) {
    const palette = [
      '#2563eb', '#4f46e5', '#7c3aed', '#0891b2',
      '#0d9488', '#059669', '#d97706', '#db2777'
    ];
    let hash = 0;
    for (let i = 0; i < domain.length; i++) {
      hash = (hash * 31 + domain.charCodeAt(i)) >>> 0;
    }
    return palette[hash % palette.length];
  }

  function getDomainInitial(domain) {
    const cleaned = (domain || '?').replace(/^https?:\/\//i, '').replace(/^www\./i, '').trim();
    return (cleaned[0] || '?').toUpperCase();
  }

  function showToast(message, type = 'info') {
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    els.toastContainer.appendChild(toast);
    setTimeout(() => {
      toast.remove();
    }, 3200);
  }

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function appendHighlightedText(container, text, query) {
    if (!query) {
      container.textContent = text;
      return;
    }
    const regex = new RegExp(`(${escapeRegExp(query)})`, 'ig');
    const parts = text.split(regex);
    parts.forEach((part) => {
      if (part.toLowerCase() === query.toLowerCase()) {
        const mark = document.createElement('mark');
        mark.textContent = part;
        container.appendChild(mark);
      } else if (part) {
        container.appendChild(document.createTextNode(part));
      }
    });
  }

  /* ==================== VAULT STORAGE & FILE SYNC ==================== */
  function readLocalStoredVault() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      return isValidEncryptedVault(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  function writeLocalStoredVault(vaultObj) {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(vaultObj));
    } catch {
      // Ignore storage quota / disabled storage errors; file export remains available
    }
  }

  function clearLocalStoredVault() {
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore
    }
  }

  async function tryFetchWorkspaceDataJson() {
    try {
      const res = await fetch('./data.json', { cache: 'no-store' });
      if (!res.ok) return null;
      const text = (await res.text()).trim();
      if (!text) return null;
      const parsed = JSON.parse(text);
      return isValidEncryptedVault(parsed) ? parsed : null;
    } catch {
      return null;
    }
  }

  async function writeToLinkedFileHandle(vaultObj) {
    if (!state.fileHandle) return false;
    try {
      const writable = await state.fileHandle.createWritable();
      await writable.write(JSON.stringify(vaultObj, null, 2));
      await writable.close();
      return true;
    } catch {
      return false;
    }
  }

  async function persistVault(words = state.activeWords, entries = state.entries) {
    const payload = {
      version: 1,
      updatedAt: new Date().toISOString(),
      entries
    };
    const encrypted = await encryptVaultPayload(words, payload);
    state.encryptedVault = encrypted;
    writeLocalStoredVault(encrypted);

    if (state.fileHandle) {
      const written = await writeToLinkedFileHandle(encrypted);
      state.needsFileSave = !written;
    } else {
      state.needsFileSave = true;
    }
    updateSyncIndicators();
    return encrypted;
  }

  function updateSyncIndicators() {
    const supportsFS = typeof window.showSaveFilePicker === 'function';
    if (supportsFS) {
      els.fsSyncBox.classList.remove('hidden');
      if (state.fileHandle) {
        els.fsSyncStatus.textContent = `Auto-syncing to ${state.fileHandle.name}`;
        els.btnLinkLocalFile.textContent = 'Change linked file';
      } else {
        els.fsSyncStatus.textContent = 'No local file linked';
        els.btnLinkLocalFile.textContent = 'Link data.json';
      }
    } else {
      els.fsSyncBox.classList.add('hidden');
    }

    if (state.fileHandle && !state.needsFileSave) {
      els.btnFileSyncPill.classList.remove('unsaved');
      els.syncPillLabel.textContent = `Synced: ${state.fileHandle.name}`;
    } else if (state.needsFileSave) {
      els.btnFileSyncPill.classList.add('unsaved');
      els.syncPillLabel.textContent = 'Save data.json';
    } else {
      els.btnFileSyncPill.classList.remove('unsaved');
      els.syncPillLabel.textContent = 'Encrypted';
    }
  }

  function triggerJsonDownload(filename, dataObject) {
    const blob = new Blob([JSON.stringify(dataObject, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function saveOrLinkDataFile() {
    if (!state.encryptedVault) return;
    if (typeof window.showSaveFilePicker === 'function' && !state.fileHandle) {
      try {
        const handle = await window.showSaveFilePicker({
          suggestedName: 'data.json',
          types: [{ description: 'Encrypted JSON Vault', accept: { 'application/json': ['.json'] } }]
        });
        state.fileHandle = handle;
        const ok = await writeToLinkedFileHandle(state.encryptedVault);
        if (ok) {
          state.needsFileSave = false;
          updateSyncIndicators();
          showToast(`Linked and saved to ${handle.name}`, 'success');
          return;
        }
      } catch (err) {
        if (err && err.name === 'AbortError') return;
      }
    }
    triggerJsonDownload('data.json', state.encryptedVault);
    state.needsFileSave = false;
    updateSyncIndicators();
    showToast('Downloaded encrypted data.json', 'success');
  }

  /* ==================== NAVIGATION ==================== */
  function showView(name) {
    state.currentView = name;
    Object.entries(views).forEach(([key, section]) => {
      if (key === name) {
        section.classList.remove('hidden');
        section.classList.add('active');
      } else {
        section.classList.add('hidden');
        section.classList.remove('active');
      }
    });
    window.scrollTo({ top: 0, behavior: 'auto' });
  }

  /* ==================== LOGIN / SETUP VIEW ==================== */
  function renderLoginView() {
    const hasVault = Boolean(state.encryptedVault);
    els.authError.classList.add('hidden');
    els.authError.textContent = '';
    clearWordGroup('auth');
    clearWordGroup('setup-confirm');
    setWordGroupVisibility('auth', false, els.btnToggleAuthWords);

    if (hasVault) {
      els.loginHeading.textContent = 'Unlock Your Vault';
      els.loginDescription.textContent = 'Enter your 5 preset words to decrypt your separate vault file.';
      els.setupWarning.classList.add('hidden');
      els.setupConfirmSection.classList.add('hidden');
      els.btnAuthSubmitText.textContent = 'Unlock Vault';
      els.btnResetVault.classList.remove('hidden');

      if (state.vaultSourceLabel) {
        els.vaultSourceText.textContent = state.vaultSourceLabel;
        els.vaultSourceBanner.classList.remove('hidden');
      } else {
        els.vaultSourceBanner.classList.add('hidden');
      }
    } else {
      els.loginHeading.textContent = 'Create Your 5-Word Vault';
      els.loginDescription.textContent = 'Set 5 secret words to encrypt your password file.';
      els.setupWarning.classList.remove('hidden');
      els.setupConfirmSection.classList.remove('hidden');
      els.vaultSourceBanner.classList.add('hidden');
      els.btnAuthSubmitText.textContent = 'Encrypt & Create Vault';
      els.btnResetVault.classList.add('hidden');
    }

    showView('login');
  }

  function setWordGroupVisibility(groupName, show, toggleBtn) {
    const type = show ? 'text' : 'password';
    document.querySelectorAll(`input[data-word-group="${groupName}"]`).forEach((input) => {
      input.type = type;
    });
    if (groupName === 'auth') {
      document.querySelectorAll('input[data-word-group="setup-confirm"]').forEach((input) => {
        input.type = type;
      });
    }
    if (groupName === 'old') {
      document.querySelectorAll('input[data-word-group="new"], input[data-word-group="new-confirm"]').forEach((input) => {
        input.type = type;
      });
    }
    if (toggleBtn) {
      toggleBtn.textContent = show ? 'Hide words' : 'Show words';
      toggleBtn.setAttribute('aria-pressed', String(show));
    }
  }

  function setupWordInputsBehavior() {
    document.querySelectorAll('.word-input').forEach((input) => {
      // Paste 5 words into the first word box
      input.addEventListener('paste', (e) => {
        const text = (e.clipboardData || window.clipboardData).getData('text');
        const tokens = text.trim().split(/\s+/).filter(Boolean);
        if (tokens.length >= 2) {
          e.preventDefault();
          const group = input.dataset.wordGroup;
          const startIdx = Number(input.dataset.index);
          const groupInputs = Array.from(document.querySelectorAll(`input[data-word-group="${group}"]`))
            .sort((a, b) => Number(a.dataset.index) - Number(b.dataset.index));
          for (let i = 0; i < tokens.length && startIdx + i < groupInputs.length; i++) {
            groupInputs[startIdx + i].value = tokens[i];
          }
          const nextFocusIdx = Math.min(startIdx + tokens.length, groupInputs.length - 1);
          groupInputs[nextFocusIdx].focus();
        }
      });

      // Space moves to next word cleanly
      input.addEventListener('keydown', (e) => {
        if (e.key === ' ') {
          e.preventDefault();
          const group = input.dataset.wordGroup;
          const idx = Number(input.dataset.index);
          if (idx < 4) {
            const next = document.querySelector(`input[data-word-group="${group}"][data-index="${idx + 1}"]`);
            if (next) next.focus();
          }
        }
      });
    });
  }

  async function handleAuthSubmit(e) {
    e.preventDefault();
    els.authError.classList.add('hidden');

    const words = readWordGroup('auth');
    const err = validateFiveWords(words, 'Secret words');
    if (err) {
      els.authError.textContent = err;
      els.authError.classList.remove('hidden');
      return;
    }

    els.btnAuthSubmit.disabled = true;
    const prevLabel = els.btnAuthSubmitText.textContent;
    els.btnAuthSubmitText.textContent = state.encryptedVault ? 'Decrypting...' : 'Encrypting...';

    try {
      if (state.encryptedVault) {
        const decrypted = await decryptVaultPayload(words, state.encryptedVault);
        state.activeWords = words;
        state.entries = decrypted.entries.map(normalizeEntry);
        state.searchQuery = '';
        els.dashboardSearch.value = '';
        clearWordGroup('auth');
        renderDashboard();
        showView('dashboard');
      } else {
        const confirmWords = readWordGroup('setup-confirm');
        const confirmErr = validateFiveWords(confirmWords, 'Confirmation words');
        if (confirmErr) {
          throw new Error(confirmErr);
        }
        if (!wordsEqual(words, confirmWords)) {
          throw new Error('The two sets of 5 words do not match.');
        }

        state.activeWords = words;
        state.entries = [];
        state.vaultSourceLabel = 'Local encrypted vault';
        await persistVault(words, []);
        clearWordGroup('auth');
        clearWordGroup('setup-confirm');
        renderDashboard();
        showView('dashboard');
        showToast('Vault created & encrypted!', 'success');
      }
    } catch (error) {
      const msg = state.encryptedVault
        ? 'Incorrect 5 words — unable to decrypt vault.'
        : (error.message || 'Could not create vault.');
      els.authError.textContent = msg;
      els.authError.classList.remove('hidden');
    } finally {
      els.btnAuthSubmit.disabled = false;
      els.btnAuthSubmitText.textContent = prevLabel;
    }
  }

  /* ==================== DASHBOARD & AUTO-RECOMMENDATION ==================== */
  function getFilteredEntries(query) {
    const sorted = [...state.entries].sort((a, b) => {
      const dCmp = a.domain.localeCompare(b.domain, undefined, { sensitivity: 'base' });
      if (dCmp !== 0) return dCmp;
      return a.emailUsername.localeCompare(b.emailUsername, undefined, { sensitivity: 'base' });
    });

    const q = (query || '').trim().toLowerCase();
    if (!q) return sorted;

    return sorted.filter((entry) =>
      entry.domain.toLowerCase().includes(q) ||
      entry.emailUsername.toLowerCase().includes(q)
    );
  }

  function getRecommendations(query) {
    const q = (query || '').trim().toLowerCase();
    if (!state.entries.length) return [];

    if (!q) {
      return state.entries.slice(0, 5).map((entry) => ({ entry, score: 1 }));
    }

    const scored = [];
    for (const entry of state.entries) {
      const d = entry.domain.toLowerCase();
      const e = entry.emailUsername.toLowerCase();
      let score = 0;
      if (d.startsWith(q)) score = 4;
      else if (e.startsWith(q)) score = 3;
      else if (d.includes(q)) score = 2;
      else if (e.includes(q)) score = 1;
      if (score > 0) scored.push({ entry, score });
    }

    scored.sort((a, b) => b.score - a.score || a.entry.domain.localeCompare(b.entry.domain));
    return scored.slice(0, 6);
  }

  function renderRecommendations(showDropdown = true) {
    const query = els.dashboardSearch.value.trim();
    const recs = getRecommendations(query);
    els.searchRecommendations.innerHTML = '';
    state.activeRecIndex = -1;

    if (!showDropdown || recs.length === 0) {
      els.searchRecommendations.classList.add('hidden');
      els.dashboardSearch.setAttribute('aria-expanded', 'false');
      return;
    }

    recs.forEach(({ entry }, idx) => {
      const li = document.createElement('li');
      li.className = 'rec-item';
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', 'false');
      li.dataset.index = String(idx);

      const main = document.createElement('div');
      main.className = 'rec-main';

      const avatar = document.createElement('span');
      avatar.className = 'domain-avatar sm';
      avatar.style.background = getDomainColor(entry.domain);
      avatar.textContent = getDomainInitial(entry.domain);

      const textWrap = document.createElement('div');
      textWrap.className = 'rec-text';

      const domDiv = document.createElement('div');
      domDiv.className = 'rec-domain';
      appendHighlightedText(domDiv, entry.domain, query);

      const emailDiv = document.createElement('div');
      emailDiv.className = 'rec-email';
      appendHighlightedText(emailDiv, entry.emailUsername || 'No email / username', query);

      textWrap.appendChild(domDiv);
      textWrap.appendChild(emailDiv);
      main.appendChild(avatar);
      main.appendChild(textWrap);

      const badge = document.createElement('span');
      badge.className = 'rec-badge';
      badge.textContent = 'Select';

      li.appendChild(main);
      li.appendChild(badge);

      li.addEventListener('mousedown', (e) => {
        // Use mousedown so blur doesn't swallow click before selection
        e.preventDefault();
        applyRecommendation(entry);
      });

      els.searchRecommendations.appendChild(li);
    });

    els.searchRecommendations.classList.remove('hidden');
    els.dashboardSearch.setAttribute('aria-expanded', 'true');
  }

  function applyRecommendation(entry) {
    const filterValue = entry.emailUsername && state.entries.filter((x) => x.domain.toLowerCase() === entry.domain.toLowerCase()).length > 1
      ? entry.emailUsername
      : entry.domain;
    state.searchQuery = filterValue;
    els.dashboardSearch.value = filterValue;
    els.searchRecommendations.classList.add('hidden');
    els.dashboardSearch.setAttribute('aria-expanded', 'false');
    renderDashboard();
  }

  function renderDashboard() {
    updateSyncIndicators();
    const query = state.searchQuery;
    const filtered = getFilteredEntries(query);
    const total = state.entries.length;

    els.btnClearSearch.classList.toggle('hidden', !query);
    els.btnResetFilter.classList.toggle('hidden', !query);

    if (query) {
      els.entriesCount.textContent = `Showing ${filtered.length} of ${total} password${total === 1 ? '' : 's'}`;
    } else {
      els.entriesCount.textContent = `${total} saved password${total === 1 ? '' : 's'}`;
    }

    els.passwordCardsGrid.innerHTML = '';

    if (filtered.length === 0) {
      els.dashboardEmpty.classList.remove('hidden');
      if (total === 0) {
        els.emptyStateTitle.textContent = 'No passwords saved yet';
        els.emptyStateDesc.textContent = 'Add your first account to encrypt and store it safely.';
        els.btnEmptyAdd.classList.remove('hidden');
      } else {
        els.emptyStateTitle.textContent = 'No matching passwords';
        els.emptyStateDesc.textContent = `No entries match "${query}".`;
        els.btnEmptyAdd.classList.add('hidden');
      }
      return;
    }

    els.dashboardEmpty.classList.add('hidden');

    filtered.forEach((entry) => {
      const card = document.createElement('button');
      card.type = 'button';
      card.className = 'password-card';
      card.setAttribute('role', 'listitem');

      const left = document.createElement('div');
      left.className = 'card-left';

      const avatar = document.createElement('div');
      avatar.className = 'domain-avatar';
      avatar.style.background = getDomainColor(entry.domain);
      avatar.textContent = getDomainInitial(entry.domain);
      avatar.setAttribute('aria-hidden', 'true');

      const info = document.createElement('div');
      info.className = 'card-info';

      const dom = document.createElement('div');
      dom.className = 'card-domain';
      dom.textContent = entry.domain;

      const email = document.createElement('div');
      email.className = 'card-email';
      email.textContent = entry.emailUsername || 'No email / username';

      info.appendChild(dom);
      info.appendChild(email);
      left.appendChild(avatar);
      left.appendChild(info);

      const chevron = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      chevron.setAttribute('class', 'card-chevron');
      chevron.setAttribute('viewBox', '0 0 24 24');
      chevron.setAttribute('fill', 'none');
      chevron.setAttribute('stroke', 'currentColor');
      chevron.setAttribute('stroke-width', '2');
      chevron.setAttribute('aria-hidden', 'true');
      const poly = document.createElementNS('http://www.w3.org/2000/svg', 'polyline');
      poly.setAttribute('points', '9 18 15 12 9 6');
      chevron.appendChild(poly);

      card.appendChild(left);
      card.appendChild(chevron);

      card.addEventListener('click', () => openEditorForEntry(entry.id));
      els.passwordCardsGrid.appendChild(card);
    });
  }

  /* ==================== EDITOR PAGE ==================== */
  function openEditorNew() {
    state.editor = {
      mode: 'create',
      entryId: null,
      snapshot: {
        domain: '',
        emailUsername: '',
        password: '',
        autoSignIn: false,
        description: ''
      }
    };
    populateEditorForm(state.editor.snapshot);
    applyEditorModeUI();
    showView('editor');
    els.fieldDomain.focus();
  }

  function openEditorForEntry(entryId) {
    const entry = state.entries.find((item) => item.id === entryId);
    if (!entry) return;
    state.editor = {
      mode: 'view',
      entryId: entry.id,
      snapshot: {
        domain: entry.domain,
        emailUsername: entry.emailUsername,
        password: entry.password,
        autoSignIn: Boolean(entry.autoSignIn),
        description: entry.description || ''
      }
    };
    populateEditorForm(state.editor.snapshot);
    applyEditorModeUI();
    showView('editor');
  }

  function populateEditorForm(data) {
    els.fieldDomain.value = data.domain;
    els.fieldEmail.value = data.emailUsername;
    els.fieldPassword.value = data.password;
    els.fieldPassword.type = 'password';
    updatePasswordVisibilityIcon(false);
    els.radioAutoSignInYes.checked = Boolean(data.autoSignIn);
    els.radioAutoSignInNo.checked = !data.autoSignIn;
    els.fieldDescription.value = limitToFiveLines(data.description || '');
    updateDescriptionLineHint();
    els.editorError.classList.add('hidden');
  }

  function applyEditorModeUI() {
    const mode = state.editor.mode;
    const isEditable = mode === 'create' || mode === 'edit';

    els.fieldDomain.readOnly = !isEditable;
    els.fieldEmail.readOnly = !isEditable;
    els.fieldPassword.readOnly = !isEditable;
    els.fieldDescription.readOnly = !isEditable;
    els.radioAutoSignInYes.disabled = !isEditable;
    els.radioAutoSignInNo.disabled = !isEditable;
    els.btnGeneratePassword.disabled = !isEditable;
    els.btnGeneratePassword.classList.toggle('hidden', !isEditable);

    if (mode === 'create') {
      els.editorHeading.textContent = 'New Password';
      els.btnEditorPrimary.textContent = 'Save';
      els.btnEditorCancel.classList.add('hidden');
      els.editorModeBanner.classList.add('hidden');
      els.editorDangerZone.classList.add('hidden');
    } else if (mode === 'view') {
      els.editorHeading.textContent = state.editor.snapshot.domain || 'Password Details';
      els.btnEditorPrimary.textContent = 'Edit';
      els.btnEditorCancel.classList.add('hidden');
      els.editorModeBanner.classList.remove('hidden');
      els.editorDangerZone.classList.remove('hidden');
    } else {
      els.editorHeading.textContent = `Edit ${state.editor.snapshot.domain || 'Password'}`;
      els.btnEditorPrimary.textContent = 'Save';
      els.btnEditorCancel.classList.remove('hidden');
      els.editorModeBanner.classList.add('hidden');
      els.editorDangerZone.classList.remove('hidden');
    }
  }

  function updatePasswordVisibilityIcon(visible) {
    const openIcon = els.btnTogglePassword.querySelector('.icon-eye-open');
    const closedIcon = els.btnTogglePassword.querySelector('.icon-eye-closed');
    openIcon.classList.toggle('hidden', visible);
    closedIcon.classList.toggle('hidden', !visible);
    els.btnTogglePassword.setAttribute('aria-pressed', String(visible));
  }

  function updateDescriptionLineHint() {
    const lines = countLines(els.fieldDescription.value);
    els.descriptionLinesHint.textContent = `${lines} / ${MAX_DESCRIPTION_LINES} lines`;
  }

  function getEditorFormValues() {
    return {
      domain: els.fieldDomain.value.trim(),
      emailUsername: els.fieldEmail.value.trim(),
      password: els.fieldPassword.value,
      autoSignIn: els.radioAutoSignInYes.checked,
      description: limitToFiveLines(els.fieldDescription.value)
    };
  }

  function hasUnsavedEditorChanges() {
    if (state.editor.mode === 'view') return false;
    const current = getEditorFormValues();
    const snap = state.editor.snapshot;
    return (
      current.domain !== snap.domain ||
      current.emailUsername !== snap.emailUsername ||
      current.password !== snap.password ||
      current.autoSignIn !== snap.autoSignIn ||
      current.description !== snap.description
    );
  }

  async function handleEditorPrimaryClick() {
    if (state.editor.mode === 'view') {
      state.editor.mode = 'edit';
      applyEditorModeUI();
      els.fieldDomain.focus();
      return;
    }

    const values = getEditorFormValues();
    if (!values.domain) {
      els.editorError.textContent = 'Domain is required (e.g. Gmail, GitHub).';
      els.editorError.classList.remove('hidden');
      els.fieldDomain.focus();
      return;
    }

    els.editorError.classList.add('hidden');
    els.btnEditorPrimary.disabled = true;

    try {
      const now = new Date().toISOString();
      if (state.editor.mode === 'create') {
        const newEntry = {
          id: createEntryId(),
          ...values,
          createdAt: now,
          updatedAt: now
        };
        state.entries.push(newEntry);
        await persistVault();
        renderDashboard();
        showView('dashboard');
        showToast('Password saved & encrypted', 'success');
      } else {
        const idx = state.entries.findIndex((item) => item.id === state.editor.entryId);
        if (idx === -1) throw new Error('Entry not found.');
        state.entries[idx] = {
          ...state.entries[idx],
          ...values,
          updatedAt: now
        };
        await persistVault();
        state.editor.snapshot = { ...values };
        state.editor.mode = 'view';
        populateEditorForm(values);
        applyEditorModeUI();
        showToast('Changes saved & encrypted', 'success');
      }
    } catch (err) {
      els.editorError.textContent = err.message || 'Failed to save entry.';
      els.editorError.classList.remove('hidden');
    } finally {
      els.btnEditorPrimary.disabled = false;
    }
  }

  function handleEditorBack() {
    if (!hasUnsavedEditorChanges()) {
      renderDashboard();
      showView('dashboard');
      return;
    }
    openConfirmModal(
      'Discard Unsaved Changes?',
      'You have unsaved changes in this password entry. Leave without saving?',
      'Discard',
      () => {
        renderDashboard();
        showView('dashboard');
      }
    );
  }

  function generateStrongPassword() {
    const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
    const lower = 'abcdefghijkmnopqrstuvwxyz';
    const digits = '23456789';
    const symbols = '!@#$%^&*-_+=';
    const all = upper + lower + digits + symbols;
    const rand = getRandomBytes(20);
    const chars = [
      upper[rand[0] % upper.length],
      lower[rand[1] % lower.length],
      digits[rand[2] % digits.length],
      symbols[rand[3] % symbols.length]
    ];
    for (let i = 4; i < 18; i++) {
      chars.push(all[rand[i] % all.length]);
    }
    // Fisher-Yates shuffle
    const shuffleRand = getRandomBytes(chars.length);
    for (let i = chars.length - 1; i > 0; i--) {
      const j = shuffleRand[i] % (i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    els.fieldPassword.value = chars.join('');
    els.fieldPassword.type = 'text';
    updatePasswordVisibilityIcon(true);
    showToast('Generated 18-character strong password', 'success');
  }

  async function copyFieldText(value, label) {
    if (!value) {
      showToast(`Nothing to copy for ${label}`, 'error');
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      showToast(`${label} copied to clipboard`, 'success');
    } catch {
      showToast('Clipboard permission blocked by browser', 'error');
    }
  }

  /* ==================== SETTINGS PAGE ==================== */
  function openSettingsView() {
    clearWordGroup('old');
    clearWordGroup('new');
    clearWordGroup('new-confirm');
    setWordGroupVisibility('old', false, els.btnToggleSettingsWords);
    els.changeWordsError.classList.add('hidden');
    els.changeWordsSuccess.classList.add('hidden');
    updateSyncIndicators();
    showView('settings');
  }

  async function handleChangeWordsSubmit(e) {
    e.preventDefault();
    els.changeWordsError.classList.add('hidden');
    els.changeWordsSuccess.classList.add('hidden');

    const oldWords = readWordGroup('old');
    const newWords = readWordGroup('new');
    const confirmWords = readWordGroup('new-confirm');

    const oldErr = validateFiveWords(oldWords, 'Old words');
    if (oldErr) {
      els.changeWordsError.textContent = oldErr;
      els.changeWordsError.classList.remove('hidden');
      return;
    }
    const newErr = validateFiveWords(newWords, 'New words');
    if (newErr) {
      els.changeWordsError.textContent = newErr;
      els.changeWordsError.classList.remove('hidden');
      return;
    }
    if (!wordsEqual(newWords, confirmWords)) {
      els.changeWordsError.textContent = 'New 5 words and confirmation do not match.';
      els.changeWordsError.classList.remove('hidden');
      return;
    }

    els.btnChangeWords.disabled = true;
    els.btnChangeWords.textContent = 'Re-encrypting...';

    try {
      // Literally decrypt the stored encrypted vault with old 5 words first
      const decrypted = await decryptVaultPayload(oldWords, state.encryptedVault);
      const cleanEntries = decrypted.entries.map(normalizeEntry);

      // Re-encrypt decrypted entries using the new 5 words
      state.activeWords = newWords;
      state.entries = cleanEntries;
      await persistVault(newWords, cleanEntries);

      clearWordGroup('old');
      clearWordGroup('new');
      clearWordGroup('new-confirm');
      els.changeWordsSuccess.textContent = state.fileHandle
        ? `Vault decrypted and re-encrypted using your new 5 words (synced to ${state.fileHandle.name}).`
        : 'Vault decrypted and re-encrypted using your new 5 words. Remember to export your updated data.json backup.';
      els.changeWordsSuccess.classList.remove('hidden');
      showToast('5 secret words updated!', 'success');
    } catch {
      els.changeWordsError.textContent = 'Incorrect old 5 words — could not decrypt vault.';
      els.changeWordsError.classList.remove('hidden');
    } finally {
      els.btnChangeWords.disabled = false;
      els.btnChangeWords.textContent = 'Change 5 Words & Re-encrypt';
    }
  }

  function handleLockOut() {
    // Wipe sensitive plaintext and secret words from volatile memory
    state.activeWords = null;
    state.entries = [];
    state.searchQuery = '';
    state.editor = { mode: 'create', entryId: null, snapshot: null };

    els.dashboardSearch.value = '';
    els.passwordCardsGrid.innerHTML = '';
    els.fieldDomain.value = '';
    els.fieldEmail.value = '';
    els.fieldPassword.value = '';
    els.fieldDescription.value = '';
    clearWordGroup('old');
    clearWordGroup('new');
    clearWordGroup('new-confirm');

    renderLoginView();
    showToast('Vault locked', 'info');
  }

  /* ==================== IMPORT & EXPORT FILES ==================== */
  async function handleFileSelected(file) {
    if (!file) return;
    let parsed;
    try {
      const text = await file.text();
      parsed = JSON.parse(text);
    } catch {
      showToast('Selected file is not valid JSON.', 'error');
      return;
    }

    if (state.pendingFileAction === 'login-open') {
      if (!isValidEncryptedVault(parsed)) {
        showToast('Not a valid Password Storebox encrypted file.', 'error');
        return;
      }
      state.encryptedVault = parsed;
      state.vaultSourceLabel = `Loaded file: ${file.name}`;
      writeLocalStoredVault(parsed);
      renderLoginView();
      showToast(`Loaded encrypted file ${file.name}. Enter its 5 words to unlock.`, 'success');
      return;
    }

    if (state.pendingFileAction === 'settings-import') {
      if (isValidEncryptedVault(parsed)) {
        openImportEncryptedModal(file.name, parsed);
        return;
      }
      const rawEntries = Array.isArray(parsed) ? parsed : (parsed && Array.isArray(parsed.entries) ? parsed.entries : null);
      if (!rawEntries) {
        showToast('Unrecognized file format. Expected encrypted vault or JSON password list.', 'error');
        return;
      }
      const normalized = rawEntries.map(normalizeEntry).filter((x) => x.domain || x.emailUsername || x.password);
      openImportUnencryptedModal(file.name, normalized);
    }
  }

  function mergeEntries(existing, incoming) {
    const map = new Map();
    existing.forEach((item) => map.set(item.id, item));
    incoming.forEach((item) => {
      const duplicate = Array.from(map.values()).find(
        (cur) => cur.domain === item.domain && cur.emailUsername === item.emailUsername && cur.password === item.password
      );
      if (!duplicate) {
        const fresh = map.has(item.id) ? { ...item, id: createEntryId() } : item;
        map.set(fresh.id, fresh);
      }
    });
    return Array.from(map.values());
  }

  function openImportEncryptedModal(filename, vaultObj) {
    els.modalTitle.textContent = 'Import Encrypted Vault';
    els.modalBody.innerHTML = '';

    const desc = document.createElement('p');
    desc.className = 'muted-text';
    desc.textContent = `Enter the 5 secret words used to encrypt "${filename}". Imported passwords will be saved into your active vault.`;

    const grid = document.createElement('div');
    grid.className = 'words-grid';
    const inputs = [];
    for (let i = 0; i < 5; i++) {
      const wrap = document.createElement('div');
      wrap.className = 'word-input-wrap';
      const num = document.createElement('span');
      num.className = 'word-num';
      num.textContent = String(i + 1);
      const inp = document.createElement('input');
      inp.type = 'password';
      inp.className = 'word-input';
      inp.placeholder = `Word ${i + 1}`;
      inp.autocomplete = 'off';
      inp.autocapitalize = 'none';
      inp.spellcheck = false;
      wrap.appendChild(num);
      wrap.appendChild(inp);
      grid.appendChild(wrap);
      inputs.push(inp);
    }

    const modeWrap = document.createElement('div');
    modeWrap.className = 'radio-group';
    modeWrap.innerHTML = `
      <label class="radio-option">
        <input type="radio" name="importMode" value="merge" checked>
        <span class="radio-pill">Merge entries</span>
      </label>
      <label class="radio-option">
        <input type="radio" name="importMode" value="replace">
        <span class="radio-pill">Replace vault</span>
      </label>
    `;

    const errBox = document.createElement('div');
    errBox.className = 'form-error hidden';

    const actions = document.createElement('div');
    actions.className = 'modal-actions';
    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-secondary btn-sm';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.addEventListener('click', closeModal);

    const confirmBtn = document.createElement('button');
    confirmBtn.type = 'button';
    confirmBtn.className = 'btn btn-primary btn-sm';
    confirmBtn.textContent = 'Decrypt & Import';

    confirmBtn.addEventListener('click', async () => {
      const importWords = inputs.map((x) => x.value.trim());
      const vErr = validateFiveWords(importWords, 'Import words');
      if (vErr) {
        errBox.textContent = vErr;
        errBox.classList.remove('hidden');
        return;
      }
      errBox.classList.add('hidden');
      confirmBtn.disabled = true;
      confirmBtn.textContent = 'Decrypting...';

      try {
        const decrypted = await decryptVaultPayload(importWords, vaultObj);
        const importedEntries = decrypted.entries.map(normalizeEntry);
        const replace = modeWrap.querySelector('input[value="replace"]').checked;
        state.entries = replace ? importedEntries : mergeEntries(state.entries, importedEntries);
        await persistVault();
        closeModal();
        showToast(`Imported ${importedEntries.length} password(s)`, 'success');
      } catch {
        errBox.textContent = 'Incorrect 5 words for this encrypted file.';
        errBox.classList.remove('hidden');
      } finally {
        confirmBtn.disabled = false;
        confirmBtn.textContent = 'Decrypt & Import';
      }
    });

    actions.appendChild(cancelBtn);
    actions.appendChild(confirmBtn);
    els.modalBody.appendChild(desc);
    els.modalBody.appendChild(grid);
    els.modalBody.appendChild(modeWrap);
    els.modalBody.appendChild(errBox);
    els.modalBody.appendChild(actions);
    openModal();
    inputs[0].focus();
  }

  function openImportUnencryptedModal(filename, entries) {
    els.modalTitle.textContent = 'Import Unencrypted File';
    els.modalBody.innerHTML = '';

    const desc = document.createElement('p');
    desc.className = 'muted-text';
    desc.textContent = `Found ${entries.length} password record(s) in "${filename}". They will be encrypted with your current 5 words.`;

    const modeWrap = document.createElement('div');
    modeWrap.className = 'radio-group';
    modeWrap.innerHTML = `
      <label class="radio-option">
        <input type="radio" name="importPlainMode" value="merge" checked>
        <span class="radio-pill">Merge entries</span>
      </label>
      <label class="radio-option">
        <input type="radio" name="importPlainMode" value="replace">
        <span class="radio-pill">Replace vault</span>
      </label>
    `;

    const actions = document.createElement('div');
    actions.className = 'modal-actions';
    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-secondary btn-sm';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.addEventListener('click', closeModal);

    const confirmBtn = document.createElement('button');
    confirmBtn.type = 'button';
    confirmBtn.className = 'btn btn-primary btn-sm';
    confirmBtn.textContent = 'Import & Encrypt';
    confirmBtn.addEventListener('click', async () => {
      confirmBtn.disabled = true;
      const replace = modeWrap.querySelector('input[value="replace"]').checked;
      state.entries = replace ? entries : mergeEntries(state.entries, entries);
      await persistVault();
      closeModal();
      showToast(`Imported and encrypted ${entries.length} password(s)`, 'success');
    });

    actions.appendChild(cancelBtn);
    actions.appendChild(confirmBtn);
    els.modalBody.appendChild(desc);
    els.modalBody.appendChild(modeWrap);
    els.modalBody.appendChild(actions);
    openModal();
  }

  function openConfirmModal(title, message, confirmLabel, onConfirm, isDanger = true) {
    els.modalTitle.textContent = title;
    els.modalBody.innerHTML = '';

    const p = document.createElement('p');
    p.className = 'muted-text';
    p.textContent = message;

    const actions = document.createElement('div');
    actions.className = 'modal-actions';

    const cancelBtn = document.createElement('button');
    cancelBtn.type = 'button';
    cancelBtn.className = 'btn btn-secondary btn-sm';
    cancelBtn.textContent = 'Cancel';
    cancelBtn.addEventListener('click', closeModal);

    const okBtn = document.createElement('button');
    okBtn.type = 'button';
    okBtn.className = `btn ${isDanger ? 'btn-danger' : 'btn-primary'} btn-sm`;
    okBtn.textContent = confirmLabel;
    okBtn.addEventListener('click', async () => {
      closeModal();
      await onConfirm();
    });

    actions.appendChild(cancelBtn);
    actions.appendChild(okBtn);
    els.modalBody.appendChild(p);
    els.modalBody.appendChild(actions);
    openModal();
  }

  function openModal() {
    els.modalBackdrop.classList.remove('hidden');
  }

  function closeModal() {
    els.modalBackdrop.classList.add('hidden');
    els.modalBody.innerHTML = '';
  }

  /* ==================== EVENT WIRING ==================== */
  function bindEvents() {
    setupWordInputsBehavior();

    // Login / Setup
    els.authForm.addEventListener('submit', handleAuthSubmit);

    els.btnToggleAuthWords.addEventListener('click', () => {
      const pressed = els.btnToggleAuthWords.getAttribute('aria-pressed') === 'true';
      setWordGroupVisibility('auth', !pressed, els.btnToggleAuthWords);
    });

    els.btnOpenVaultFile.addEventListener('click', () => {
      state.pendingFileAction = 'login-open';
      els.hiddenFileInput.value = '';
      els.hiddenFileInput.click();
    });

    els.btnResetVault.addEventListener('click', () => {
      openConfirmModal(
        'Create New Vault?',
        'No database or recovery exists. Clearing the current vault removes browser-cached encrypted data permanently unless you exported data.json.',
        'Clear & Create New',
        () => {
          clearLocalStoredVault();
          state.encryptedVault = null;
          state.fileHandle = null;
          state.needsFileSave = false;
          state.vaultSourceLabel = '';
          renderLoginView();
          showToast('Ready to set up a new 5-word vault', 'info');
        }
      );
    });

    // Dashboard Search + Auto-recommendation
    els.dashboardSearch.addEventListener('input', () => {
      state.searchQuery = els.dashboardSearch.value;
      renderDashboard();
      renderRecommendations(true);
    });

    els.dashboardSearch.addEventListener('focus', () => {
      if (state.entries.length > 0) {
        renderRecommendations(true);
      }
    });

    els.dashboardSearch.addEventListener('blur', () => {
      setTimeout(() => {
        els.searchRecommendations.classList.add('hidden');
        els.dashboardSearch.setAttribute('aria-expanded', 'false');
      }, 120);
    });

    els.dashboardSearch.addEventListener('keydown', (e) => {
      const items = Array.from(els.searchRecommendations.querySelectorAll('.rec-item'));
      if (e.key === 'ArrowDown' && items.length) {
        e.preventDefault();
        state.activeRecIndex = (state.activeRecIndex + 1) % items.length;
        updateActiveRecommendation(items);
      } else if (e.key === 'ArrowUp' && items.length) {
        e.preventDefault();
        state.activeRecIndex = (state.activeRecIndex - 1 + items.length) % items.length;
        updateActiveRecommendation(items);
      } else if (e.key === 'Enter' && state.activeRecIndex >= 0 && items[state.activeRecIndex]) {
        e.preventDefault();
        const recs = getRecommendations(els.dashboardSearch.value);
        if (recs[state.activeRecIndex]) {
          applyRecommendation(recs[state.activeRecIndex].entry);
        }
      } else if (e.key === 'Escape') {
        els.searchRecommendations.classList.add('hidden');
        els.dashboardSearch.setAttribute('aria-expanded', 'false');
      }
    });

    function updateActiveRecommendation(items) {
      items.forEach((item, i) => {
        const active = i === state.activeRecIndex;
        item.classList.toggle('active', active);
        item.setAttribute('aria-selected', String(active));
      });
      if (items[state.activeRecIndex]) {
        items[state.activeRecIndex].scrollIntoView({ block: 'nearest' });
      }
    }

    const clearSearch = () => {
      state.searchQuery = '';
      els.dashboardSearch.value = '';
      els.searchRecommendations.classList.add('hidden');
      renderDashboard();
      els.dashboardSearch.focus();
    };

    els.btnClearSearch.addEventListener('click', clearSearch);
    els.btnResetFilter.addEventListener('click', clearSearch);

    els.btnAddPassword.addEventListener('click', openEditorNew);
    els.btnEmptyAdd.addEventListener('click', openEditorNew);
    els.btnOpenSettings.addEventListener('click', openSettingsView);
    els.btnFileSyncPill.addEventListener('click', saveOrLinkDataFile);

    // Editor
    els.btnEditorBack.addEventListener('click', handleEditorBack);
    els.btnEditorPrimary.addEventListener('click', handleEditorPrimaryClick);
    els.btnEditorCancel.addEventListener('click', () => {
      state.editor.mode = 'view';
      populateEditorForm(state.editor.snapshot);
      applyEditorModeUI();
    });

    els.btnTogglePassword.addEventListener('click', () => {
      const show = els.fieldPassword.type === 'password';
      els.fieldPassword.type = show ? 'text' : 'password';
      updatePasswordVisibilityIcon(show);
    });

    els.btnCopyEmail.addEventListener('click', () => copyFieldText(els.fieldEmail.value, 'Email / Username'));
    els.btnCopyPassword.addEventListener('click', () => copyFieldText(els.fieldPassword.value, 'Password'));
    els.btnGeneratePassword.addEventListener('click', generateStrongPassword);

    // Limit description textarea up to 5 lines
    els.fieldDescription.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        const currentLines = els.fieldDescription.value.replace(/\r\n/g, '\n').split('\n').length;
        const selected = els.fieldDescription.value.slice(
          els.fieldDescription.selectionStart,
          els.fieldDescription.selectionEnd
        );
        const removedNewlines = (selected.match(/\n/g) || []).length;
        if (currentLines - removedNewlines >= MAX_DESCRIPTION_LINES) {
          e.preventDefault();
          showToast('Description is limited to 5 lines', 'info');
        }
      }
    });

    els.fieldDescription.addEventListener('input', () => {
      const limited = limitToFiveLines(els.fieldDescription.value);
      if (limited !== els.fieldDescription.value) {
        els.fieldDescription.value = limited;
      }
      updateDescriptionLineHint();
    });

    els.btnDeleteEntry.addEventListener('click', () => {
      const domainLabel = state.editor.snapshot.domain || 'this password';
      openConfirmModal(
        'Delete Password?',
        `Are you sure you want to permanently remove "${domainLabel}" from your vault?`,
        'Delete',
        async () => {
          state.entries = state.entries.filter((item) => item.id !== state.editor.entryId);
          await persistVault();
          renderDashboard();
          showView('dashboard');
          showToast('Password deleted', 'info');
        }
      );
    });

    // Settings
    els.btnSettingsBack.addEventListener('click', () => {
      renderDashboard();
      showView('dashboard');
    });

    els.btnToggleSettingsWords.addEventListener('click', () => {
      const pressed = els.btnToggleSettingsWords.getAttribute('aria-pressed') === 'true';
      setWordGroupVisibility('old', !pressed, els.btnToggleSettingsWords);
    });

    els.changeWordsForm.addEventListener('submit', handleChangeWordsSubmit);

    els.btnLinkLocalFile.addEventListener('click', async () => {
      if (typeof window.showSaveFilePicker !== 'function') return;
      try {
        const handle = await window.showSaveFilePicker({
          suggestedName: 'data.json',
          types: [{ description: 'Encrypted JSON Vault', accept: { 'application/json': ['.json'] } }]
        });
        state.fileHandle = handle;
        await writeToLinkedFileHandle(state.encryptedVault);
        state.needsFileSave = false;
        updateSyncIndicators();
        showToast(`Linked and saved to ${handle.name}`, 'success');
      } catch (err) {
        if (err && err.name !== 'AbortError') {
          showToast('Could not link file in this browser.', 'error');
        }
      }
    });

    els.btnExportEncrypted.addEventListener('click', () => {
      if (!state.encryptedVault) return;
      triggerJsonDownload('data.json', state.encryptedVault);
      state.needsFileSave = false;
      updateSyncIndicators();
      showToast('Exported encrypted data.json', 'success');
    });

    els.btnExportUnencrypted.addEventListener('click', () => {
      openConfirmModal(
        'Export Unencrypted Passwords?',
        'This file will contain all your passwords in plain readable text without encryption. Store it securely and delete it when done.',
        'Export Plaintext JSON',
        () => {
          triggerJsonDownload('passwords-unencrypted.json', {
            app: 'PasswordStorebox',
            encrypted: false,
            exportedAt: new Date().toISOString(),
            entries: state.entries
          });
          showToast('Exported unencrypted JSON file', 'info');
        }
      );
    });

    els.btnImportFile.addEventListener('click', () => {
      state.pendingFileAction = 'settings-import';
      els.hiddenFileInput.value = '';
      els.hiddenFileInput.click();
    });

    els.hiddenFileInput.addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      await handleFileSelected(file);
    });

    els.btnLockOut.addEventListener('click', handleLockOut);

    // Modal close handlers
    els.btnModalClose.addEventListener('click', closeModal);
    els.modalBackdrop.addEventListener('click', (e) => {
      if (e.target === els.modalBackdrop) closeModal();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !els.modalBackdrop.classList.contains('hidden')) {
        closeModal();
      }
    });
  }

  /* ==================== INITIALIZATION ==================== */
  async function init() {
    bindEvents();

    const [workspaceVault, localVault] = await Promise.all([
      tryFetchWorkspaceDataJson(),
      Promise.resolve(readLocalStoredVault())
    ]);

    if (workspaceVault && localVault) {
      const wsTime = Date.parse(workspaceVault.updatedAt || '') || 0;
      const locTime = Date.parse(localVault.updatedAt || '') || 0;
      if (locTime > wsTime) {
        state.encryptedVault = localVault;
        state.vaultSourceLabel = 'Encrypted vault loaded (local newer than data.json)';
        state.needsFileSave = true;
      } else {
        state.encryptedVault = workspaceVault;
        state.vaultSourceLabel = 'Loaded encrypted data.json';
        writeLocalStoredVault(workspaceVault);
      }
    } else if (workspaceVault) {
      state.encryptedVault = workspaceVault;
      state.vaultSourceLabel = 'Loaded encrypted data.json';
      writeLocalStoredVault(workspaceVault);
    } else if (localVault) {
      state.encryptedVault = localVault;
      state.vaultSourceLabel = 'Encrypted vault loaded from browser storage';
    }

    renderLoginView();
  }

  init();
})();
