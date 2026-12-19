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
  const REVERSE_DNS_ROOTS = new Set(['com', 'org', 'net', 'io', 'edu', 'gov']);
  const COMMON_WEB_TLDS = new Set([
    'com', 'org', 'net', 'io', 'dev', 'app', 'ai', 'co', 'is', 'uk', 'de',
    'fr', 'jp', 'au', 'ca', 'us', 'edu', 'gov', 'me', 'tv', 'gg', 'xyz',
    'info', 'biz', 'cloud', 'tech', 'site', 'online', 'sh', 'so', 'to',
  ]);
  const GENERIC_TITLE_LABELS = new Set([
    'www', 'app', 'web', 'mail', 'login', 'auth', 'sso', 'api', 'com', 'org', 'net', 'account',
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

  function extractAndroidAppDomain(raw) {
    const s = (raw || '').trim();
    if (!s) return null;
    let pkg = '';
    if (/^androidapp:\/\//i.test(s)) {
      pkg = s.slice('androidapp://'.length).split(/[/?#\s]/)[0].toLowerCase().replace(/\.+$/, '');
    } else if (!s.includes('://') && !s.includes('/') && !/\s/.test(s)) {
      const lower = s.toLowerCase().replace(/\.+$/, '');
      const parts = lower.split('.');
      if (
        parts.length >= 3 &&
        REVERSE_DNS_ROOTS.has(parts[0]) &&
        !COMMON_WEB_TLDS.has(parts[parts.length - 1]) &&
        parts.every((p) => /^[a-z0-9_-]+$/.test(p))
      ) {
        pkg = lower;
      }
    }
    if (!pkg) return null;
    const parts = pkg.split('.').filter(Boolean);
    if (parts.length < 2) return null;
    if (parts.length >= 3 && parts[0].length === 2 && (parts[1] === 'co' || parts[1] === 'org' || parts[1] === 'com')) {
      return `${parts[2]}.${parts[1]}.${parts[0]}`;
    }
    return `${parts[1]}.${parts[0]}`;
  }

  function splitCandidateUrls(raw) {
    if (!raw) return [];
    const out = [];
    for (const part of String(raw).split(/[\r\n,;]+/)) {
      const t = part.trim();
      if (!t) continue;
      // Also split space-separated URLs like "https://github.com https://gist.github.com"
      const sub = t.split(/\s+(?=(?:https?|androidapp|ssh|git):\/\/)/i);
      for (const s of sub) {
        const clean = s.trim();
        if (clean) out.push(clean);
      }
    }
    return out;
  }

  function extractHostFromCandidate(raw) {
    const s = (raw || '').trim();
    if (!s) return '';
    const appDomain = extractAndroidAppDomain(s);
    if (appDomain) return appDomain;
    if (/^(javascript|data|file|about|mailto):/i.test(s)) return '';
    // SCP-style git URL: git@github.com:org/repo
    const scp = s.match(/^[^@\s:/]+@([a-z0-9.-]+\.[a-z]{2,}):/i);
    if (scp) return scp[1].toLowerCase().replace(/\.+$/, '');
    try {
      const normalized = /^[a-z][a-z0-9+.-]*:\/\//i.test(s)
        ? s.replace(/^(ssh|git|ftp|sftp):\/\//i, 'https://')
        : 'https://' + s.replace(/^\/+/, '');
      const u = new URL(normalized);
      if (u.protocol !== 'https:' && u.protocol !== 'http:') return '';
      return u.hostname.toLowerCase().replace(/\.+$/, '');
    } catch (_) {
      return '';
    }
  }

  function parsePageHost(pageUrl) {
    if (!pageUrl) return '';
    const p = String(pageUrl).trim();
    try {
      const page = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(p) ? p : 'https://' + p);
      if (page.protocol !== 'https:' && page.protocol !== 'http:') return '';
      return page.hostname.toLowerCase().replace(/\.+$/, '');
    } catch (_) {
      return '';
    }
  }

  function urlMatchesOrigin(storedUrl, pageUrl) {
    if (!storedUrl || !pageUrl) return false;
    const pageHost = parsePageHost(pageUrl);
    if (!pageHost) return false;
    const pageReg = extractRegistrableDomain(pageHost);
    for (const token of splitCandidateUrls(storedUrl)) {
      const candHost = extractHostFromCandidate(token);
      if (!candHost) continue;
      if (pageHost === candHost) return true;
      const candReg = extractRegistrableDomain(candHost);
      if (pageReg && candReg && pageReg === candReg) return true;
    }
    return false;
  }

  // Matches a login item against a page URL using (1) primary url & extra urls
  // (including androidapp:// and reverse-DNS package names), or (2) when the item
  // has no host-bound URL at all, a strict domain/brand match on its title.
  function matchLoginForUrl(data, pageUrl) {
    if (!data || !pageUrl) return { matched: false, via: null };
    const pageHost = parsePageHost(pageUrl);
    if (!pageHost) return { matched: false, via: null };

    const urls = [];
    if (data.url) urls.push(data.url);
    if (Array.isArray(data.urls)) {
      for (const u of data.urls) if (u) urls.push(u);
    }

    let hasAnyBoundHost = false;
    for (const u of urls) {
      if (urlMatchesOrigin(u, pageUrl)) return { matched: true, via: 'url' };
      for (const tok of splitCandidateUrls(u)) {
        if (extractHostFromCandidate(tok)) hasAnyBoundHost = true;
      }
    }

    // Only fall back to title matching if the item isn't already bound to a different site.
    const title = (data.title || '').trim();
    if (!hasAnyBoundHost && title) {
      if (!/\s/.test(title) && title.includes('.') && urlMatchesOrigin(title, pageUrl)) {
        return { matched: true, via: 'url' };
      }
      const pageReg = extractRegistrableDomain(pageHost);
      const brand = pageReg.split('.')[0];
      if (brand && brand.length >= 3 && !GENERIC_TITLE_LABELS.has(brand)) {
        const titleNorm = title.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
        const titleCompact = title.toLowerCase().replace(/[^a-z0-9]+/g, '');
        const firstWord = titleNorm.split(' ')[0];
        if (titleNorm === brand || titleCompact === brand || firstWord === brand) {
          return { matched: true, via: 'title' };
        }
      }
    }
    return { matched: false, via: null };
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

  // ---- Minimal canonical CBOR + FIDO2 / WebAuthn Level 2/3 helpers ----
  function cborHead(major, n) {
    const m = major << 5;
    if (n < 24) return [m | n];
    if (n < 0x100) return [m | 24, n];
    if (n < 0x10000) return [m | 25, (n >>> 8) & 0xff, n & 0xff];
    return [m | 26, (n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  }

  function cborEncode(val) {
    if (typeof val === 'number') {
      if (val >= 0) return new Uint8Array(cborHead(0, val));
      return new Uint8Array(cborHead(1, -1 - val));
    }
    if (val instanceof Uint8Array) {
      const h = cborHead(2, val.length);
      const out = new Uint8Array(h.length + val.length);
      out.set(h, 0);
      out.set(val, h.length);
      return out;
    }
    if (typeof val === 'string') {
      const b = new TextEncoder().encode(val);
      const h = cborHead(3, b.length);
      const out = new Uint8Array(h.length + b.length);
      out.set(h, 0);
      out.set(b, h.length);
      return out;
    }
    if (val instanceof Map) {
      const parts = [new Uint8Array(cborHead(5, val.size))];
      for (const [k, v] of val.entries()) {
        parts.push(cborEncode(k), cborEncode(v));
      }
      const total = parts.reduce((acc, p) => acc + p.length, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const p of parts) {
        out.set(p, off);
        off += p.length;
      }
      return out;
    }
    throw new Error('Unsupported CBOR type');
  }

  function padLeft32(bytes) {
    if (bytes.length === 32) return bytes;
    if (bytes.length > 32) return bytes.slice(bytes.length - 32);
    const out = new Uint8Array(32);
    out.set(bytes, 32 - bytes.length);
    return out;
  }

  // Convert WebCrypto ECDSA IEEE P1363 (r || s) signature to ASN.1 DER required by WebAuthn.
  function p1363ToDer(sigBytes) {
    const half = sigBytes.length / 2;
    const encodeInt = (raw) => {
      let i = 0;
      while (i < raw.length - 1 && raw[i] === 0) i++;
      let slice = raw.slice(i);
      if (slice[0] & 0x80) {
        const prefixed = new Uint8Array(slice.length + 1);
        prefixed[0] = 0x00;
        prefixed.set(slice, 1);
        slice = prefixed;
      }
      return new Uint8Array([0x02, slice.length, ...slice]);
    };
    const r = encodeInt(sigBytes.slice(0, half));
    const s = encodeInt(sigBytes.slice(half));
    const bodyLen = r.length + s.length;
    const header = bodyLen < 128 ? [0x30, bodyLen] : [0x30, 0x81, bodyLen];
    const out = new Uint8Array(header.length + bodyLen);
    out.set(header, 0);
    out.set(r, header.length);
    out.set(s, header.length + r.length);
    return out;
  }

  // Deterministic 16-byte AAGUID identifying Chute Vault synced software passkeys.
  const CHUTE_AAGUID = new Uint8Array([
    0xc4, 0x07, 0xe0, 0x01, 0x5a, 0x1f, 0x4c, 0x8a,
    0x9e, 0x2b, 0x7d, 0x1c, 0x6f, 0x8e, 0x3a, 0x01,
  ]);

  function rpIdMatchesOrigin(rpId, originUrl) {
    const rp = (rpId || '').trim().toLowerCase().replace(/\.+$/, '');
    const host = parsePageHost(originUrl);
    if (!rp || !host) return false;
    if (rp === host) return true;
    if (host === 'localhost' || /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.includes(':')) return false;
    if (!host.endsWith('.' + rp)) return false;
    // Block claiming a bare public suffix like "com" or "co.uk".
    const reg = extractRegistrableDomain(host);
    return rp.length >= reg.length && (rp === reg || rp.endsWith('.' + reg));
  }

  async function sha256Bytes(bytes) {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  }

  async function importPasskeyPrivateKey(rawKeyStr) {
    const trimmed = String(rawKeyStr || '').trim();
    if (trimmed.startsWith('{')) {
      const jwk = JSON.parse(trimmed);
      if (jwk.kty === 'EC') {
        const crv = jwk.crv || 'P-256';
        const hash = crv === 'P-384' ? 'SHA-384' : (crv === 'P-521' ? 'SHA-512' : 'SHA-256');
        const key = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: crv }, false, ['sign']);
        return { key, alg: { name: 'ECDSA', hash }, isEcdsa: true };
      }
      if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') {
        const key = await crypto.subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign']);
        return { key, alg: { name: 'Ed25519' }, isEcdsa: false };
      }
      if (jwk.kty === 'RSA') {
        const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
        return { key, alg: { name: 'RSASSA-PKCS1-v1_5' }, isEcdsa: false };
      }
    }
    // PKCS#8 PEM fallback (e.g. raw KeePassXC KPEX_PASSKEY_PRIVATE_KEY_PEM)
    const b64 = trimmed.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
    const der = b64Dec(b64);
    for (const [impAlg, signAlg, isEcdsa] of [
      [{ name: 'ECDSA', namedCurve: 'P-256' }, { name: 'ECDSA', hash: 'SHA-256' }, true],
      [{ name: 'ECDSA', namedCurve: 'P-384' }, { name: 'ECDSA', hash: 'SHA-384' }, true],
      [{ name: 'Ed25519' }, { name: 'Ed25519' }, false],
      [{ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, { name: 'RSASSA-PKCS1-v1_5' }, false],
    ]) {
      try {
        const key = await crypto.subtle.importKey('pkcs8', der, impAlg, false, ['sign']);
        return { key, alg: signAlg, isEcdsa };
      } catch (_) {}
    }
    throw new Error('Unsupported passkey private key format');
  }

  async function makePasskeyCredential({ origin, rpId, challengeB64Url, userName = '', userDisplayName = '', userIdB64Url = '', crossOrigin = false }) {
    const resolvedRpId = (rpId || parsePageHost(origin)).toLowerCase().replace(/\.+$/, '');
    if (!rpIdMatchesOrigin(resolvedRpId, origin)) {
      throw new Error(`SecurityError: RP ID "${resolvedRpId}" does not match origin "${origin}"`);
    }
    const kp = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const privJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
    const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', kp.publicKey));
    const credIdBytes = crypto.getRandomValues(new Uint8Array(32));
    const credIdB64u = b64UrlEnc(credIdBytes);

    const clientDataStr = JSON.stringify({
      type: 'webauthn.create',
      challenge: challengeB64Url,
      origin,
      crossOrigin: Boolean(crossOrigin),
    });
    const clientDataBytes = new TextEncoder().encode(clientDataStr);

    // Canonical COSE EC2 P-256 public key map (keys sorted by CBOR encoding: 1, 3, -1, -2, -3).
    const coseMap = new Map([
      [1, 2],    // kty: EC2
      [3, -7],   // alg: ES256
      [-1, 1],   // crv: P-256
      [-2, padLeft32(b64UrlDec(privJwk.x))],
      [-3, padLeft32(b64UrlDec(privJwk.y))],
    ]);
    const coseKeyBytes = cborEncode(coseMap);

    const rpIdHash = await sha256Bytes(new TextEncoder().encode(resolvedRpId));
    // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40) = 0x5D
    const authData = new Uint8Array(32 + 1 + 4 + 16 + 2 + credIdBytes.length + coseKeyBytes.length);
    let off = 0;
    authData.set(rpIdHash, off); off += 32;
    authData[off++] = 0x5d;
    // signCount = 0 (4 zero bytes — WebAuthn L3 synced passkey standard)
    off += 4;
    authData.set(CHUTE_AAGUID, off); off += 16;
    authData[off++] = (credIdBytes.length >>> 8) & 0xff;
    authData[off++] = credIdBytes.length & 0xff;
    authData.set(credIdBytes, off); off += credIdBytes.length;
    authData.set(coseKeyBytes, off);

    const attObj = cborEncode(new Map([
      ['fmt', 'none'],
      ['attStmt', new Map()],
      ['authData', authData],
    ]));

    return {
      vaultPayload: {
        title: userName ? `${resolvedRpId} (${userName})` : `Passkey (${resolvedRpId})`,
        rp_id: resolvedRpId,
        user_name: userName,
        user_display_name: userDisplayName || userName,
        user_handle: userIdB64Url,
        credential_id: credIdB64u,
        private_jwk: JSON.stringify(privJwk),
        public_spki: b64Enc(pubSpki),
        sign_count: 0,
        notes: `Created on ${origin}`,
      },
      credential: {
        id: credIdB64u,
        rawIdB64u: credIdB64u,
        clientDataJsonB64u: b64UrlEnc(clientDataBytes),
        attestationObjectB64u: b64UrlEnc(attObj),
        authDataB64u: b64UrlEnc(authData),
        publicKeySpkiB64u: b64UrlEnc(pubSpki),
        publicKeyAlgorithm: -7,
        transports: ['internal', 'hybrid'],
      },
    };
  }

  async function signPasskeyAssertion({ origin, rpId, challengeB64Url, credentialIdB64Url, privateJwkStr, userHandleB64Url = '', crossOrigin = false }) {
    const resolvedRpId = (rpId || parsePageHost(origin)).toLowerCase().replace(/\.+$/, '');
    if (!rpIdMatchesOrigin(resolvedRpId, origin)) {
      throw new Error(`SecurityError: RP ID "${resolvedRpId}" does not match origin "${origin}"`);
    }
    const { key, alg, isEcdsa } = await importPasskeyPrivateKey(privateJwkStr);
    const clientDataStr = JSON.stringify({
      type: 'webauthn.get',
      challenge: challengeB64Url,
      origin,
      crossOrigin: Boolean(crossOrigin),
    });
    const clientDataBytes = new TextEncoder().encode(clientDataStr);
    const clientDataHash = await sha256Bytes(clientDataBytes);

    const rpIdHash = await sha256Bytes(new TextEncoder().encode(resolvedRpId));
    // Flags: UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) = 0x1D
    const authData = new Uint8Array(37);
    authData.set(rpIdHash, 0);
    authData[32] = 0x1d;
    // signCount = 0 (bytes 33..36 already zero)

    const sigInput = new Uint8Array(authData.length + clientDataHash.length);
    sigInput.set(authData, 0);
    sigInput.set(clientDataHash, authData.length);

    const rawSig = new Uint8Array(await crypto.subtle.sign(alg, key, sigInput));
    const sigBytes = isEcdsa ? p1363ToDer(rawSig) : rawSig;

    return {
      id: credentialIdB64Url,
      rawIdB64u: credentialIdB64Url,
      clientDataJsonB64u: b64UrlEnc(clientDataBytes),
      authenticatorDataB64u: b64UrlEnc(authData),
      signatureB64u: b64UrlEnc(sigBytes),
      userHandleB64u: userHandleB64Url || '',
    };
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
    extractAndroidAppDomain,
    urlMatchesOrigin,
    matchLoginForUrl,
    parseTotpSecret,
    computeTotp,
    generatePassword,
    generatePasskeyKeypair,
    rpIdMatchesOrigin,
    makePasskeyCredential,
    signPasskeyAssertion,
    p1363ToDer,
    cborEncode,
  };

  globalThis.ChuteCrypto = exportsObj;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exportsObj;
  }
})();
