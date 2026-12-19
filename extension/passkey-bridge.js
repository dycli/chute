// Chute Vault WebAuthn Passkey Bridge (runs in page MAIN world at document_start)
// Intercepts navigator.credentials.create/get({ publicKey }) and delegates to Chute Vault.
// Always falls back transparently to native browser/OS WebAuthn if user declines or no passkey matches.

(() => {
  if (window.__chutePasskeyBridge) return;
  window.__chutePasskeyBridge = true;
  if (!navigator.credentials || typeof navigator.credentials.create !== 'function') return;

  const origCreate = navigator.credentials.create.bind(navigator.credentials);
  const origGet = navigator.credentials.get.bind(navigator.credentials);

  function toB64u(buf) {
    if (!buf) return '';
    let u8;
    if (buf instanceof ArrayBuffer) u8 = new Uint8Array(buf);
    else if (ArrayBuffer.isView(buf)) u8 = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    else return '';
    let bin = '';
    for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function fromB64u(str) {
    if (!str) return new ArrayBuffer(0);
    const pad = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
    const bin = atob(pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  const pending = new Map();
  let seq = 0;

  window.addEventListener('message', (ev) => {
    if (ev.source !== window || !ev.data || ev.data.__chutePasskeyResp !== true) return;
    const entry = pending.get(ev.data.reqId);
    if (!entry) return;
    pending.delete(ev.data.reqId);
    entry.resolve(ev.data);
  });

  function sendBridgeRequest(action, payload, signal) {
    return new Promise((resolve, reject) => {
      if (signal && signal.aborted) {
        reject(new DOMException('The operation was aborted.', 'AbortError'));
        return;
      }
      const reqId = `cpk_${Date.now()}_${++seq}_${Math.random().toString(36).slice(2, 8)}`;
      const onAbort = () => {
        if (pending.has(reqId)) {
          pending.delete(reqId);
          window.postMessage({ __chutePasskeyReq: true, reqId, action: 'cancel' }, '*');
          reject(new DOMException('The operation was aborted.', 'AbortError'));
        }
      };
      if (signal) signal.addEventListener('abort', onAbort, { once: true });

      pending.set(reqId, {
        resolve: (data) => {
          if (signal) signal.removeEventListener('abort', onAbort);
          resolve(data);
        },
      });
      window.postMessage({ __chutePasskeyReq: true, reqId, action, payload }, '*');
    });
  }

  function makeProtoObject(Ctor, props) {
    let obj;
    try {
      obj = typeof Ctor !== 'undefined' && Ctor.prototype ? Object.create(Ctor.prototype) : {};
    } catch (_) {
      obj = {};
    }
    for (const [k, v] of Object.entries(props)) {
      Object.defineProperty(obj, k, {
        value: v,
        enumerable: typeof v !== 'function',
        configurable: true,
        writable: false,
      });
    }
    return obj;
  }

  function buildAttestationCredential(c) {
    const rawId = fromB64u(c.rawIdB64u);
    const clientDataJSON = fromB64u(c.clientDataJsonB64u);
    const attestationObject = fromB64u(c.attestationObjectB64u);
    const authData = fromB64u(c.authDataB64u);
    const publicKey = fromB64u(c.publicKeySpkiB64u);
    const transports = Array.isArray(c.transports) ? c.transports : ['internal', 'hybrid'];
    const alg = typeof c.publicKeyAlgorithm === 'number' ? c.publicKeyAlgorithm : -7;

    const response = makeProtoObject(globalThis.AuthenticatorAttestationResponse, {
      clientDataJSON,
      attestationObject,
      getTransports: () => [...transports],
      getAuthenticatorData: () => authData.slice(0),
      getPublicKey: () => publicKey.slice(0),
      getPublicKeyAlgorithm: () => alg,
    });

    return makeProtoObject(globalThis.PublicKeyCredential, {
      id: c.id,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: c.id,
        rawId: c.rawIdB64u,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: c.clientDataJsonB64u,
          attestationObject: c.attestationObjectB64u,
          authenticatorData: c.authDataB64u,
          publicKey: c.publicKeySpkiB64u,
          publicKeyAlgorithm: alg,
          transports: [...transports],
        },
      }),
    });
  }

  function buildAssertionCredential(c) {
    const rawId = fromB64u(c.rawIdB64u);
    const clientDataJSON = fromB64u(c.clientDataJsonB64u);
    const authenticatorData = fromB64u(c.authenticatorDataB64u);
    const signature = fromB64u(c.signatureB64u);
    const userHandle = c.userHandleB64u ? fromB64u(c.userHandleB64u) : null;

    const response = makeProtoObject(globalThis.AuthenticatorAssertionResponse, {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle,
    });

    return makeProtoObject(globalThis.PublicKeyCredential, {
      id: c.id,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: c.id,
        rawId: c.rawIdB64u,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        clientExtensionResults: {},
        response: {
          clientDataJSON: c.clientDataJsonB64u,
          authenticatorData: c.authenticatorDataB64u,
          signature: c.signatureB64u,
          ...(c.userHandleB64u ? { userHandle: c.userHandleB64u } : {}),
        },
      }),
    });
  }

  navigator.credentials.create = async function chuteCredentialsCreate(options) {
    if (!options || !options.publicKey) {
      return origCreate(options);
    }
    const pk = options.publicKey;
    const payload = {
      origin: window.location.origin,
      crossOrigin: window.top !== window.self,
      rpId: (pk.rp && pk.rp.id) || window.location.hostname,
      rpName: (pk.rp && pk.rp.name) || window.location.hostname,
      challengeB64Url: toB64u(pk.challenge),
      userName: (pk.user && pk.user.name) || '',
      userDisplayName: (pk.user && pk.user.displayName) || '',
      userIdB64Url: pk.user && pk.user.id ? toB64u(pk.user.id) : '',
      excludeCredentialIds: Array.isArray(pk.excludeCredentials)
        ? pk.excludeCredentials.map((c) => toB64u(c.id)).filter(Boolean)
        : [],
    };
    const resp = await sendBridgeRequest('create', payload, options.signal);
    if (resp && resp.credential) {
      return buildAttestationCredential(resp.credential);
    }
    if (resp && resp.errorName) {
      throw new DOMException(resp.error || 'Passkey operation failed', resp.errorName);
    }
    if (resp && resp.cancelled) {
      throw new DOMException('The operation was cancelled.', 'NotAllowedError');
    }
    return origCreate(options);
  };

  navigator.credentials.get = async function chuteCredentialsGet(options) {
    if (!options || !options.publicKey) {
      return origGet(options);
    }
    const pk = options.publicKey;
    const payload = {
      origin: window.location.origin,
      crossOrigin: window.top !== window.self,
      rpId: pk.rpId || window.location.hostname,
      challengeB64Url: toB64u(pk.challenge),
      mediation: options.mediation || 'optional',
      allowCredentialIds: Array.isArray(pk.allowCredentials)
        ? pk.allowCredentials.map((c) => toB64u(c.id)).filter(Boolean)
        : [],
    };
    const resp = await sendBridgeRequest('get', payload, options.signal);
    if (resp && resp.credential) {
      return buildAssertionCredential(resp.credential);
    }
    if (resp && resp.errorName) {
      throw new DOMException(resp.error || 'Passkey operation failed', resp.errorName);
    }
    if (resp && resp.cancelled) {
      throw new DOMException('The operation was cancelled.', 'NotAllowedError');
    }
    return origGet(options);
  };

  if (typeof globalThis.PublicKeyCredential !== 'undefined') {
    try {
      PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(true);
      PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(true);
    } catch (_) {}
  }
})();
