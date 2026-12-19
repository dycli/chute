// Shared zero-knowledge WebCrypto primitives matching chute/src/vault.rs byte-for-byte.
// Classic script format (attaches to globalThis.ChuteCrypto and module.exports in Node)
// so it runs identically in Chromium MV3 importScripts, Firefox/Ladybird MV2 background.scripts,
// and Node unit tests with zero build step.

(() => {
  const PBKDF2_ITERS = 600000;

  function b64Enc(bytes) {
    let bin = '';
    const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    for (let i = 0; i < u.length; i++) bin += String.fromCharCode(u[i]);
    return btoa(bin);
  }

  function b64Dec(str) {
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function b64UrlEnc(bytes) {
    return b64Enc(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function b64UrlDec(str) {
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
    return b64Dec(padded);
  }

  async function deriveMasterKey(password, saltB64, iters = PBKDF2_ITERS) {
    const base = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: b64Dec(saltB64), iterations: iters, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
  }

  async function exportRawKeyB64(key) {
    return b64Enc(new Uint8Array(await crypto.subtle.exportKey('raw', key)));
  }

  async function importAesKeyB64(rawB64) {
    return crypto.subtle.importKey('raw', b64Dec(rawB64), 'AES-GCM', true, ['encrypt', 'decrypt']);
  }

  async function aesEncrypt(key, aadStr, plainBytes) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: new TextEncoder().encode(aadStr) },
      key,
      plainBytes
    );
    return { nonce: b64Enc(nonce), ct: b64Enc(new Uint8Array(ct)) };
  }

  async function aesDecrypt(key, nonceB64, aadStr, ctB64) {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64Dec(nonceB64), additionalData: new TextEncoder().encode(aadStr) },
      key,
      b64Dec(ctB64)
    );
    return new Uint8Array(plain);
  }

  async function ecdhSealToPublicKey(recipientSpkiB64, plainBytes) {
    const recipientPk = await crypto.subtle.importKey(
      'spki',
      b64Dec(recipientSpkiB64),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    const eph = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits']
    );
    const ephSpki = new Uint8Array(await crypto.subtle.exportKey('spki', eph.publicKey));
    const sharedBits = await crypto.subtle.deriveBits(
      { name: 'ECDH', public: recipientPk },
      eph.privateKey,
      256
    );
    const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    const wrapKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: ephSpki,
        info: new TextEncoder().encode('chute-vault-wrap-v1'),
      },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: ephSpki },
      wrapKey,
      plainBytes
    );
    return {
      alg: 'ecdh-p256-hkdf-aes256gcm',
      epk: b64Enc(ephSpki),
      nonce: b64Enc(nonce),
      ct: b64Enc(new Uint8Array(ct)),
    };
  }

  async function ecdhOpenWithPrivateKey(privPkcs8Bytes, env) {
    const privKey = await crypto.subtle.importKey(
      'pkcs8',
      privPkcs8Bytes,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits']
    );
    const epkDer = b64Dec(env.epk);
    const epk = await crypto.subtle.importKey(
      'spki',
      epkDer,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      []
    );
    const sharedBits = await crypto.subtle.deriveBits({ name: 'ECDH', public: epk }, privKey, 256);
    const hkdfBase = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
    const wrapKey = await crypto.subtle.deriveKey(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: epkDer,
        info: new TextEncoder().encode('chute-vault-wrap-v1'),
      },
      hkdfBase,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64Dec(env.nonce), additionalData: epkDer },
      wrapKey,
      b64Dec(env.ct)
    );
    return new Uint8Array(plain);
  }

  // Strict eTLD+1 / hostname matching — prevents phishing subdomain attacks (e.g. github.com.evil.com).
  const TWO_PART_TLDS = new Set([
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'com.au', 'net.au', 'org.au',
    'co.jp', 'ne.jp', 'or.jp', 'co.nz', 'com.br', 'com.mx', 'co.za',
  ]);

  function extractRegistrableDomain(hostname) {
    const h = (hostname || '').toLowerCase().replace(/\.+$/, '');
    if (!h || h === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(':')) return h;
    const parts = h.split('.');
    if (parts.length <= 2) return h;
    const lastTwo = parts.slice(-2).join('.');
    if (TWO_PART_TLDS.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return lastTwo;
  }

  function urlMatchesOrigin(storedUrl, pageUrl) {
    if (!storedUrl || !pageUrl) return false;
    try {
      const page = new URL(pageUrl);
      if (page.protocol !== 'https:' && page.protocol !== 'http:') return false;
      const raw = storedUrl.trim();
      const candidate = new URL(/^https?:\/\//i.test(raw) ? raw : 'https://' + raw);
      const pageHost = page.hostname.toLowerCase();
      const candHost = candidate.hostname.toLowerCase();
      if (pageHost === candHost) return true;
      const pageReg = extractRegistrableDomain(pageHost);
      const candReg = extractRegistrableDomain(candHost);
      return Boolean(pageReg && candReg && pageReg === candReg);
    } catch (_) {
      return false;
    }
  }

  function base32Decode(str) {
    const clean = str.toUpperCase().replace(/[^A-Z2-7]/g, '');
    const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = 0;
    let val = 0;
    const out = [];
    for (const c of clean) {
      const idx = alpha.indexOf(c);
      if (idx < 0) continue;
      val = (val << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        out.push((val >>> (bits - 8)) & 0xff);
        bits -= 8;
      }
    }
    return new Uint8Array(out);
  }

  function parseTotpSecret(raw) {
    if (!raw) return '';
    const s = raw.trim();
    if (s.toLowerCase().startsWith('otpauth://')) {
      try { return new URL(s).searchParams.get('secret') || ''; } catch (_) {}
    }
    return s;
  }

  async function computeTotp(rawSecret) {
    const sec = parseTotpSecret(rawSecret);
    if (!sec) return null;
    const keyBytes = base32Decode(sec);
    if (!keyBytes.length) return null;
    const now = Math.floor(Date.now() / 1000);
    const counter = Math.floor(now / 30);
    const rem = 30 - (now % 30);
    const msg = new Uint8Array(8);
    let c = counter;
    for (let i = 7; i >= 0; i--) {
      msg[i] = c & 0xff;
      c = Math.floor(c / 256);
    }
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
    const off = mac[19] & 0x0f;
    const bin =
      ((mac[off] & 0x7f) << 24) |
      ((mac[off + 1] & 0xff) << 16) |
      ((mac[off + 2] & 0xff) << 8) |
      (mac[off + 3] & 0xff);
    const raw = String(bin % 1000000).padStart(6, '0');
    return { raw, formatted: raw.slice(0, 3) + ' ' + raw.slice(3), rem };
  }

  function generatePassword(len = 24) {
    const chars = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+?';
    const rnd = crypto.getRandomValues(new Uint8Array(len));
    return Array.from(rnd, (b) => chars[b % chars.length]).join('');
  }

  async function generatePasskeyKeypair() {
    const kp = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
    const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
    const credId = b64UrlEnc(crypto.getRandomValues(new Uint8Array(32)));
    return { credential_id: credId, private_jwk: JSON.stringify(privJwk), public_spki: b64Enc(pubSpki) };
  }

  const exportsObj = {
    PBKDF2_ITERS,
    b64Enc,
    b64Dec,
    b64UrlEnc,
    b64UrlDec,
    deriveMasterKey,
    exportRawKeyB64,
    importAesKeyB64,
    aesEncrypt,
    aesDecrypt,
    ecdhSealToPublicKey,
    ecdhOpenWithPrivateKey,
    extractRegistrableDomain,
    urlMatchesOrigin,
    parseTotpSecret,
    computeTotp,
    generatePassword,
    generatePasskeyKeypair,
  };

  globalThis.ChuteCrypto = exportsObj;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportsObj;
  }
})();
