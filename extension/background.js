// Chute Vault Background Controller
// Runs identically in:
// - Brave / Chrome (MV3 service worker via sw.js, session keys persisted in RAM-only storage.session)
// - Firefox & Ladybird 2026.51+ (MV2 persistent background page, session keys kept strictly in RAM)

(() => {
  const api = globalThis.ChuteCompat;
  const C = globalThis.ChuteCrypto;
  if (!api || !C) return;

  const DEFAULT_SERVER = 'https://chute.su.is';
  const APPROVAL_ALARM = 'chute-check-approvals';

  // In-memory warm cache (stays alive directly in MV2 background page; rehydrated from
  // chrome.storage.session when MV3 service worker wakes).
  let mem = {
    unlocked: false,
    masterKey: null,
    privPkcs8: null,
    profile: null,
    vaults: [],
    vaultKeys: new Map(), // vault_id -> CryptoKey
    items: [],            // [{ vault_id, vault_name, env, data }]
    lastSyncedAt: 0,
    pendingApprovals: [],
    lastCapturedLogin: null,
    updateCheckAt: 0,
    updateAvailable: null,
    linkedCheckAt: 0,
    linkedDesktop: false,
    user: null,
    authMethod: null,
  };

  async function getSettings() {
    const res = await api.storageLocalGet({
      serverUrl: DEFAULT_SERVER,
      token: '',
      deviceName: 'browser-ext',
    });
    return {
      serverUrl: (res.serverUrl || DEFAULT_SERVER).replace(/\/+$/, ''),
      token: (res.token || '').trim(),
      deviceName: (res.deviceName || 'browser-ext').trim() || 'browser-ext',
    };
  }

  async function apiFetch(path, opts = {}) {
    const { serverUrl, token } = await getSettings();
    const headers = new Headers(opts.headers || {});
    if (token) headers.set('Authorization', 'Bearer ' + token);
    return fetch(serverUrl + path, {
      ...opts,
      headers,
      credentials: 'omit',
    });
  }

  async function hydrateFromSession() {
    if (mem.unlocked && mem.masterKey && mem.vaultKeys.size > 0) return true;
    if (!api.hasSessionStorage) return Boolean(mem.unlocked && mem.masterKey);
    const s = await api.storageSessionGet([
      'unlocked',
      'masterKeyB64',
      'privPkcs8B64',
      'profile',
      'vaults',
      'vaultKeysB64',
      'items',
      'lastSyncedAt',
      'user',
      'authMethod',
    ]);
    if (!s.unlocked || !s.masterKeyB64 || !s.privPkcs8B64) {
      mem.unlocked = false;
      return tryLinkedDesktopUnlock();
    }
    mem.unlocked = true;
    mem.masterKey = await C.importAesKeyB64(s.masterKeyB64);
    mem.privPkcs8 = C.b64Dec(s.privPkcs8B64);
    mem.profile = s.profile || null;
    mem.vaults = s.vaults || [];
    mem.vaultKeys = new Map();
    if (s.vaultKeysB64) {
      for (const [vid, rawB64] of Object.entries(s.vaultKeysB64)) {
        mem.vaultKeys.set(vid, await C.importAesKeyB64(rawB64));
      }
    }
    mem.items = s.items || [];
    mem.lastSyncedAt = s.lastSyncedAt || 0;
    mem.user = s.user || null;
    mem.authMethod = s.authMethod || null;
    return true;
  }

  async function persistToSession() {
    if (!api.hasSessionStorage) return;
    if (!mem.unlocked || !mem.masterKey || !mem.privPkcs8) {
      await api.storageSessionClear();
      return;
    }
    const vaultKeysB64 = {};
    for (const [vid, key] of mem.vaultKeys.entries()) {
      vaultKeysB64[vid] = await C.exportRawKeyB64(key);
    }
    const basePayload = {
      unlocked: true,
      masterKeyB64: await C.exportRawKeyB64(mem.masterKey),
      privPkcs8B64: C.b64Enc(mem.privPkcs8),
      profile: mem.profile,
      vaults: mem.vaults,
      vaultKeysB64,
      lastSyncedAt: mem.lastSyncedAt,
      user: mem.user,
      authMethod: mem.authMethod,
    };
    try {
      await api.storageSessionSet({ ...basePayload, items: mem.items });
    } catch (_) {
      // Fallback if vault exceeds storage.session quota: keep keys in session and re-fetch items on wake.
      try {
        await api.storageSessionSet({ ...basePayload, items: [], lastSyncedAt: 0 });
      } catch (_) {}
    }
  }

  async function tryLinkedDesktopUnlock() {
    if (Date.now() - (mem.linkedCheckAt || 0) < 5000) return false;
    mem.linkedCheckAt = Date.now();
    const rt = api.raw && api.raw.runtime;
    if (!rt || typeof rt.sendNativeMessage !== 'function') return false;
    try {
      const resp = await new Promise((resolve) => {
        let settled = false;
        const done = (v) => {
          if (settled) return;
          settled = true;
          resolve(v);
        };
        setTimeout(() => done(null), 1500);
        try {
          const ret = rt.sendNativeMessage('is.su.chute', { type: 'GET_SESSION' }, (res) => {
            if (rt.lastError) done(null);
            else done(res);
          });
          if (ret && typeof ret.then === 'function') ret.then(done, () => done(null));
        } catch (_) {
          try {
            const ret2 = rt.sendNativeMessage('is.su.chute', { type: 'GET_SESSION' });
            if (ret2 && typeof ret2.then === 'function') ret2.then(done, () => done(null));
            else done(null);
          } catch (_) {
            done(null);
          }
        }
      });
      if (!resp || !resp.ok || !resp.unlocked || !resp.session) return false;
      const s = resp.session;
      if (!s.masterKeyB64 || !s.privPkcs8B64) return false;
      mem.unlocked = true;
      mem.linkedDesktop = true;
      mem.masterKey = await C.importAesKeyB64(s.masterKeyB64);
      mem.privPkcs8 = C.b64Dec(s.privPkcs8B64);
      mem.profile = s.profile || null;
      mem.vaults = s.vaults || [];
      mem.vaultKeys = new Map();
      if (s.vaultKeysB64) {
        for (const [vid, rawB64] of Object.entries(s.vaultKeysB64)) {
          mem.vaultKeys.set(vid, await C.importAesKeyB64(rawB64));
        }
      }
      await loadAllVaultsAndItems();
      return true;
    } catch (_) {
      return false;
    }
  }

  async function lockVault() {
    mem = {
      unlocked: false,
      masterKey: null,
      privPkcs8: null,
      profile: null,
      vaults: [],
      vaultKeys: new Map(),
      items: [],
      lastSyncedAt: 0,
      pendingApprovals: [],
      lastCapturedLogin: null,
      user: mem.user,
      authMethod: mem.authMethod,
    };
    if (api.hasSessionStorage) await api.storageSessionClear();
    await updateBadge();
  }

  async function fetchMeAndProfile() {
    const meRes = await apiFetch('/api/me');
    if (meRes.status === 401) {
      return { authenticated: false, error: 'Unauthorized — connect Tailscale or paste a Chute token in Setup.' };
    }
    if (!meRes.ok) {
      return { authenticated: false, error: `Server error HTTP ${meRes.status}` };
    }
    const me = await meRes.json();
    mem.user = me.user || null;
    mem.authMethod = me.auth_method || null;

    const profRes = await apiFetch('/api/vault/profile');
    if (!profRes.ok) {
      return { authenticated: true, user: mem.user, authMethod: mem.authMethod, profile: null };
    }
    const profData = await profRes.json();
    mem.profile = profData.profile || null;
    return {
      authenticated: true,
      user: mem.user,
      authMethod: mem.authMethod,
      profile: mem.profile,
    };
  }

  async function loadAllVaultsAndItems() {
    if (!mem.unlocked || !mem.privPkcs8) return;
    const vRes = await apiFetch('/api/vault/vaults');
    if (!vRes.ok) throw new Error(`Failed loading vaults (HTTP ${vRes.status})`);
    const vaults = (await vRes.json()).vaults || [];
    mem.vaults = vaults;

    const allItems = [];
    for (const v of vaults) {
      let key = mem.vaultKeys.get(v.id);
      if (!key) {
        try {
          const env = JSON.parse(v.my_wrapped_key);
          const raw = await C.ecdhOpenWithPrivateKey(mem.privPkcs8, env);
          key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', true, ['encrypt', 'decrypt']);
          mem.vaultKeys.set(v.id, key);
        } catch (_) {
          continue;
        }
      }
      const iRes = await apiFetch(`/api/vault/vaults/${encodeURIComponent(v.id)}/items`);
      if (!iRes.ok) continue;
      const envs = (await iRes.json()).items || [];
      for (const env of envs) {
        try {
          const plain = await C.aesDecrypt(key, env.nonce, `${v.id}:${env.id}`, env.ciphertext);
          const data = JSON.parse(new TextDecoder().decode(plain));
          allItems.push({ vault_id: v.id, vault_name: v.name, env, data });
        } catch (_) {}
      }
    }
    mem.items = allItems;
    mem.lastSyncedAt = Date.now();
    await persistToSession();
    await fetchPendingApprovals();
  }

  async function ensureFreshItems(maxAgeMs = 15_000) {
    if (!mem.unlocked) return;
    if (!mem.items.length || Date.now() - (mem.lastSyncedAt || 0) > maxAgeMs) {
      try {
        await loadAllVaultsAndItems();
      } catch (_) {}
    }
  }

  async function unlockWithPassword(password) {
    const status = await fetchMeAndProfile();
    if (!status.authenticated) throw new Error(status.error || 'Not authenticated');
    if (!status.profile) throw new Error('No Vault profile found yet. Create one in Chute first.');

    const p = status.profile;
    const mk = await C.deriveMasterKey(password, p.salt_b64, p.kdf_iters || C.PBKDF2_ITERS);
    let checkStr = '';
    try {
      const checkBytes = await C.aesDecrypt(mk, p.key_check_nonce, 'chute-vault-check', p.key_check_ct);
      checkStr = new TextDecoder().decode(checkBytes);
    } catch (_) {
      throw new Error('Wrong master password.');
    }
    if (checkStr !== 'chute-ok-v1') throw new Error('Wrong master password.');

    const privBytes = await C.aesDecrypt(mk, p.enc_private_nonce, 'chute-vault-privkey', p.enc_private_key);
    mem.unlocked = true;
    mem.masterKey = mk;
    mem.privPkcs8 = privBytes;
    mem.profile = p;
    mem.vaultKeys = new Map();

    await loadAllVaultsAndItems();
    return true;
  }

  async function fetchPendingApprovals() {
    try {
      const res = await apiFetch('/api/vault/approvals/pending');
      if (!res.ok) return [];
      mem.pendingApprovals = (await res.json()).approvals || [];
      await updateBadge();
      return mem.pendingApprovals;
    } catch (_) {
      return [];
    }
  }

  function isNewerSemver(remote, local) {
    const r = String(remote || '').split('.').map((n) => parseInt(n, 10) || 0);
    const l = String(local || '').split('.').map((n) => parseInt(n, 10) || 0);
    for (let i = 0; i < Math.max(r.length, l.length); i++) {
      if ((r[i] || 0) > (l[i] || 0)) return true;
      if ((r[i] || 0) < (l[i] || 0)) return false;
    }
    return false;
  }

  async function checkExtensionUpdate() {
    if (Date.now() - (mem.updateCheckAt || 0) < 10 * 60 * 1000) return mem.updateAvailable;
    mem.updateCheckAt = Date.now();
    try {
      const localVer = api.raw.runtime?.getManifest?.()?.version || '0.0.0';
      const res = await apiFetch('/extension/version.json');
      if (!res.ok) return mem.updateAvailable;
      const data = await res.json();
      if (data && data.version && isNewerSemver(data.version, localVer)) {
        const { serverUrl } = await getSettings();
        mem.updateAvailable = { version: data.version, url: `${serverUrl}/extension/` };
      } else {
        mem.updateAvailable = null;
      }
    } catch (_) {}
    return mem.updateAvailable;
  }

  async function updateBadge() {
    const count = mem.pendingApprovals.length;
    await api.setBadge(count > 0 ? String(count) : '', count > 0 ? '#d97706' : null);
  }

  async function resolveApproval(approvalId, approve) {
    await hydrateFromSession();
    const { deviceName } = await getSettings();
    if (!approve) {
      const res = await apiFetch(`/api/vault/approvals/${encodeURIComponent(approvalId)}/resolve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ approve: false, resolved_by: deviceName }),
      });
      if (!res.ok) throw new Error('Deny failed HTTP ' + res.status);
      await fetchPendingApprovals();
      return true;
    }

    if (!mem.unlocked) throw new Error('Unlock your Vault first to approve.');
    const apr = mem.pendingApprovals.find((a) => a.id === approvalId);
    if (!apr) throw new Error('Approval request not found or already resolved.');

    let found = mem.items.find((x) => x.env.id === apr.item_id);
    if (!found) {
      await loadAllVaultsAndItems();
      found = mem.items.find((x) => x.env.id === apr.item_id);
    }
    if (!found) throw new Error('Secret item not found in unlocked Vault.');

    const d = found.data;
    const outMap = {};
    if (d.kind === 'api_key') {
      if (d.env_map && Object.keys(d.env_map).length) {
        Object.assign(outMap, d.env_map);
      } else if (d.secret) {
        const envName = (d.title || 'SECRET').toUpperCase().replace(/[^A-Z0-9]+/g, '_') + '_API_KEY';
        outMap[envName] = d.secret;
      }
    } else if (d.kind === 'login') {
      if (d.username) outMap.USERNAME = d.username;
      if (d.password) outMap.PASSWORD = d.password;
    } else if (d.kind === 'card') {
      outMap.CARD_NUMBER = d.number || '';
      outMap.CARD_EXP = `${d.exp_month || ''}/${d.exp_year || ''}`;
      outMap.CARD_CVV = d.cvv || '';
    } else if (d.kind === 'ssh_key') {
      outMap.SSH_PRIVATE_KEY = d.private_key || '';
    }

    if (apr.fields && apr.fields.length) {
      const filtered = {};
      for (const f of apr.fields) {
        if (outMap[f] !== undefined) filtered[f] = outMap[f];
        else if (d[f] !== undefined) filtered[f] = String(d[f]);
      }
      if (Object.keys(filtered).length) {
        for (const k of Object.keys(outMap)) delete outMap[k];
        Object.assign(outMap, filtered);
      }
    }

    const sealed = await C.ecdhSealToPublicKey(
      apr.ephemeral_pubkey_spki,
      new TextEncoder().encode(JSON.stringify(outMap))
    );
    const res = await apiFetch(`/api/vault/approvals/${encodeURIComponent(approvalId)}/resolve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        approve: true,
        sealed_response: sealed,
        resolved_by: deviceName,
      }),
    });
    if (!res.ok) throw new Error('Approve failed HTTP ' + res.status);
    await fetchPendingApprovals();
    return true;
  }

  async function saveNewItem({ vaultId, existingId = null, kind, payload, agentPolicy = 'never' }) {
    await hydrateFromSession();
    if (!mem.unlocked) throw new Error('Vault is locked');
    const vid = vaultId || (mem.vaults[0] && mem.vaults[0].id);
    if (!vid) throw new Error('No vault available');
    const key = mem.vaultKeys.get(vid);
    if (!key) throw new Error('Vault key not loaded');

    const { deviceName } = await getSettings();
    const id = existingId || ('vi_' + C.b64Enc(crypto.getRandomValues(new Uint8Array(9))).replace(/[+/=]/g, 'x'));
    const fullPayload = { ...payload, kind };
    const enc = await C.aesEncrypt(key, `${vid}:${id}`, new TextEncoder().encode(JSON.stringify(fullPayload)));
    const envKeys = fullPayload.env_map ? Object.keys(fullPayload.env_map) : [];

    const res = await apiFetch(`/api/vault/vaults/${encodeURIComponent(vid)}/items`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        id,
        kind,
        agent_policy: agentPolicy,
        agent_label: agentPolicy !== 'never' ? fullPayload.title : null,
        agent_env_keys: agentPolicy !== 'never' ? envKeys : [],
        ciphertext: enc.ct,
        nonce: enc.nonce,
        expected_rev: null,
        device: deviceName,
      }),
    });
    if (!res.ok) throw new Error(`Save failed HTTP ${res.status}`);
    await loadAllVaultsAndItems();
    return id;
  }

  function matchItemsForUrl(tabUrl) {
    const strictLogins = [];
    const titleLogins = [];
    const passkeys = [];
    const cards = [];
    for (const item of mem.items) {
      if (item.env.kind === 'login') {
        const m = C.matchLoginForUrl(item.data, tabUrl);
        if (m.matched) {
          if (m.via === 'url') strictLogins.push(item);
          else titleLogins.push(item);
        }
      } else if (item.env.kind === 'passkey') {
        if ((item.data.rp_id && C.urlMatchesOrigin(item.data.rp_id, tabUrl)) ||
            (!item.data.rp_id && C.matchLoginForUrl(item.data, tabUrl).matched)) {
          passkeys.push(item);
        }
      } else if (item.env.kind === 'card') {
        cards.push(item);
      }
    }
    return { logins: [...strictLogins, ...titleLogins], strictLogins, passkeys, cards };
  }

  async function fillLoginInTab(tabId, tabUrl, itemId, { allowManual = false } = {}) {
    await hydrateFromSession();
    if (!mem.unlocked) throw new Error('Vault is locked');
    const found = mem.items.find((x) => x.env.id === itemId && x.env.kind === 'login');
    if (!found) throw new Error('Login not found');

    const match = C.matchLoginForUrl(found.data, tabUrl);
    if (!allowManual && !match.matched) {
      throw new Error(`Origin mismatch: item belongs to ${found.data.url || found.data.title}, refusing autofill on this page.`);
    }

    let totpCode = '';
    if (found.data.totp) {
      const t = await C.computeTotp(found.data.totp);
      if (t) totpCode = t.raw;
    }

    try {
      const resp = await api.tabsSendMessage(tabId, {
        type: 'CHUTE_FILL_LOGIN',
        username: found.data.username || '',
        password: found.data.password || '',
        totp: totpCode,
      });
      return resp || { filled: false };
    } catch (err) {
      if (/receiving end does not exist/i.test(String(err && err.message || err))) {
        throw new Error('Reload this tab once so Chute can attach to it.');
      }
      throw err;
    }
  }

  async function fillCardInTab(tabId, itemId) {
    await hydrateFromSession();
    if (!mem.unlocked) throw new Error('Vault is locked');
    const found = mem.items.find((x) => x.env.id === itemId && x.env.kind === 'card');
    if (!found) throw new Error('Card not found');

    const resp = await api.tabsSendMessage(tabId, {
      type: 'CHUTE_FILL_CARD',
      cardholder: found.data.cardholder || '',
      number: (found.data.number || '').replace(/\s+/g, ''),
      exp_month: found.data.exp_month || '',
      exp_year: found.data.exp_year || '',
      cvv: found.data.cvv || '',
    });
    return resp || { filled: false };
  }

  // ---- Drop & Drive API helpers ----
  async function dropList(limit = 30, query = '') {
    const qs = new URLSearchParams({ limit: String(limit) });
    if (query) qs.set('q', query);
    const res = await apiFetch('/api/items?' + qs.toString());
    if (!res.ok) throw new Error(`Drop list failed (HTTP ${res.status})`);
    const data = await res.json();
    return data.items || [];
  }

  async function dropGetText(id) {
    const metaRes = await apiFetch(`/api/items/${encodeURIComponent(id)}`);
    if (!metaRes.ok) throw new Error(`Failed to fetch Drop item (HTTP ${metaRes.status})`);
    const meta = await metaRes.json();
    if (typeof meta.text === 'string' && meta.text.length > 0) {
      return { text: meta.text, meta };
    }
    const contentRes = await apiFetch(`/api/items/${encodeURIComponent(id)}/content`);
    if (!contentRes.ok) throw new Error(`Failed to fetch Drop content (HTTP ${contentRes.status})`);
    const text = await contentRes.text();
    return { text, meta };
  }

  async function dropSendText(text) {
    const { deviceName } = await getSettings();
    const res = await apiFetch('/api/items', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: String(text || ''),
        source_device: deviceName,
      }),
    });
    if (!res.ok) throw new Error(`Drop send failed (HTTP ${res.status})`);
    return res.json();
  }

  async function dropSendBytes(bytes, filename, mime) {
    const { deviceName } = await getSettings();
    const headers = {
      'Content-Type': mime || 'application/octet-stream',
      'X-Chute-Device': deviceName,
    };
    if (filename) headers['X-Chute-Filename'] = filename;
    const res = await apiFetch('/api/items', {
      method: 'POST',
      headers,
      body: bytes,
    });
    if (!res.ok) throw new Error(`Drop upload failed (HTTP ${res.status})`);
    return res.json();
  }

  async function dropDelete(id) {
    const res = await apiFetch(`/api/items/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (!res.ok && res.status !== 204) throw new Error(`Delete failed (HTTP ${res.status})`);
    return true;
  }

  async function driveList(space = 'sync', query = '') {
    const qs = new URLSearchParams({ recursive: 'true' });
    if (query) qs.set('q', query);
    const res = await apiFetch(`/api/drive/${encodeURIComponent(space)}/list?` + qs.toString());
    if (!res.ok) throw new Error(`Drive list failed (HTTP ${res.status})`);
    const data = await res.json();
    const nodes = (data.nodes || []).filter((n) => n.kind === 'file' && !n.deleted_at);
    nodes.sort((a, b) => (b.updated_at || 0) - (a.updated_at || 0));
    return { space: data.space || space, nodes, latest_rev: data.latest_rev || 0 };
  }

  async function driveUploadBytes(space, path, bytes, mime) {
    const { deviceName } = await getSettings();
    const qs = new URLSearchParams({ path, device: deviceName });
    const res = await apiFetch(`/api/drive/${encodeURIComponent(space)}/file?` + qs.toString(), {
      method: 'PUT',
      headers: { 'Content-Type': mime || 'application/octet-stream' },
      body: bytes,
    });
    if (!res.ok) throw new Error(`Drive upload failed (HTTP ${res.status})`);
    return res.json();
  }

  async function driveCreateShare(space, path) {
    const res = await apiFetch('/api/shares', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ space, path }),
    });
    if (!res.ok) throw new Error(`Share creation failed (HTTP ${res.status})`);
    return res.json();
  }

  async function fetchContentB64(apiPath) {
    const res = await apiFetch(apiPath);
    if (!res.ok) throw new Error(`Download failed (HTTP ${res.status})`);
    const mime = res.headers.get('content-type') || 'application/octet-stream';
    const buf = new Uint8Array(await res.arrayBuffer());
    return { b64: C.b64Enc(buf), mime, size: buf.byteLength };
  }

  // ---- Browser Right-Click Context Menus (1Password / KeePass style + Chute Drop) ----
  function setupContextMenus() {
    if (!api.hasContextMenus) return;
    const cm = api.raw.contextMenus;
    const build = () => {
      const add = (opts) => {
        try { cm.create(opts, () => { void (api.raw.runtime && api.raw.runtime.lastError); }); } catch (_) {}
      };
      add({ id: 'chute-root', title: 'Chute', contexts: ['all'] });

      // Editable input actions (Vault + Drop paste)
      add({ id: 'chute-cm-fill-login', parentId: 'chute-root', title: 'Autofill Login', contexts: ['editable'] });
      add({ id: 'chute-cm-fill-card', parentId: 'chute-root', title: 'Autofill Credit Card', contexts: ['editable'] });
      add({ id: 'chute-cm-copy-totp', parentId: 'chute-root', title: 'Copy 2FA Code', contexts: ['editable'] });
      add({ id: 'chute-cm-gen-pw', parentId: 'chute-root', title: 'Generate && Fill Password', contexts: ['editable'] });
      add({ id: 'chute-cm-sep-edit', parentId: 'chute-root', type: 'separator', contexts: ['editable'] });
      add({ id: 'chute-cm-paste-drop', parentId: 'chute-root', title: 'Paste Latest Drop', contexts: ['editable'] });

      // Send-to-Drop actions (selection, link, image, page)
      add({ id: 'chute-cm-drop-selection', parentId: 'chute-root', title: 'Send Selection to Drop', contexts: ['selection'] });
      add({ id: 'chute-cm-drop-link', parentId: 'chute-root', title: 'Send Link to Drop', contexts: ['link'] });
      add({ id: 'chute-cm-drop-image', parentId: 'chute-root', title: 'Send Image to Drop', contexts: ['image'] });
      add({ id: 'chute-cm-drop-page', parentId: 'chute-root', title: 'Send Page URL to Drop', contexts: ['page'] });

      // Global shortcut to Chute Web
      add({ id: 'chute-cm-sep-global', parentId: 'chute-root', type: 'separator', contexts: ['all'] });
      add({ id: 'chute-cm-open-chute', parentId: 'chute-root', title: 'Open Chute', contexts: ['all'] });
    };
    try {
      const ret = cm.removeAll(() => {
        void (api.raw.runtime && api.raw.runtime.lastError);
        build();
      });
      if (ret && typeof ret.then === 'function') {
        ret.then(build, build);
      }
    } catch (_) {
      build();
    }
  }

  async function toastInTab(tabId, text) {
    if (!tabId) return;
    try { await api.tabsSendMessage(tabId, { type: 'CHUTE_TOAST', toast: text }); } catch (_) {}
  }

  if (api.hasContextMenus) {
    setupContextMenus();
    if (api.raw.runtime && api.raw.runtime.onInstalled) {
      api.raw.runtime.onInstalled.addListener(() => setupContextMenus());
    }
    if (api.raw.runtime && api.raw.runtime.onStartup) {
      api.raw.runtime.onStartup.addListener(() => setupContextMenus());
    }
    if (api.raw.contextMenus.onClicked) {
      api.raw.contextMenus.onClicked.addListener(async (info, tab) => {
        const tabId = tab && tab.id;
        const tabUrl = (tab && tab.url) || info.pageUrl || '';
        try {
          switch (info.menuItemId) {
            case 'chute-cm-fill-login': {
              const ok = await hydrateFromSession();
              if (!ok) {
                await toastInTab(tabId, 'Unlock Chute Vault in the toolbar icon first');
                await api.openPopup();
                return;
              }
              await ensureFreshItems(15_000);
              const { logins } = matchItemsForUrl(tabUrl);
              if (!logins.length) {
                await toastInTab(tabId, 'No Chute login saved for this site');
                return;
              }
              if (logins.length === 1) {
                await fillLoginInTab(tabId, tabUrl, logins[0].env.id);
              } else {
                await fillLoginInTab(tabId, tabUrl, logins[0].env.id);
              }
              break;
            }
            case 'chute-cm-fill-card': {
              const ok = await hydrateFromSession();
              if (!ok) {
                await toastInTab(tabId, 'Unlock Chute Vault in the toolbar icon first');
                await api.openPopup();
                return;
              }
              await ensureFreshItems(15_000);
              const { cards } = matchItemsForUrl(tabUrl);
              if (!cards.length) {
                await toastInTab(tabId, 'No credit card saved in Chute Vault');
                return;
              }
              await fillCardInTab(tabId, cards[0].env.id);
              break;
            }
            case 'chute-cm-copy-totp': {
              const ok = await hydrateFromSession();
              if (!ok) {
                await toastInTab(tabId, 'Unlock Chute Vault first');
                await api.openPopup();
                return;
              }
              await ensureFreshItems(15_000);
              const { logins } = matchItemsForUrl(tabUrl);
              const withTotp = logins.find((x) => x.data && x.data.totp);
              if (!withTotp) {
                await toastInTab(tabId, 'No 2FA code saved for this site');
                return;
              }
              const totp = await C.computeTotp(withTotp.data.totp);
              if (!totp) {
                await toastInTab(tabId, 'Invalid TOTP secret');
                return;
              }
              await api.tabsSendMessage(tabId, {
                type: 'CHUTE_COPY_AND_TOAST',
                text: totp.raw,
                toast: `Copied 2FA: ${totp.formatted} (${totp.rem}s)`,
              });
              break;
            }
            case 'chute-cm-gen-pw': {
              const pw = C.generatePassword(24);
              await api.tabsSendMessage(tabId, { type: 'CHUTE_INSERT_GENERATED', password: pw });
              break;
            }
            case 'chute-cm-paste-drop': {
              const items = await dropList(15);
              const textItem = items.find((it) => it.kind === 'text' || it.kind === 'url');
              if (!textItem) {
                await toastInTab(tabId, 'No text/URL item in Chute Drop');
                return;
              }
              const { text } = await dropGetText(textItem.id);
              await api.tabsSendMessage(tabId, {
                type: 'CHUTE_INSERT_TEXT',
                text,
                toast: `Pasted from Drop (${textItem.source_device || 'device'})`,
                fallbackToast: `Copied from Drop (${textItem.source_device || 'device'})`,
              });
              break;
            }
            case 'chute-cm-drop-selection': {
              if (!info.selectionText) return;
              await dropSendText(info.selectionText);
              await toastInTab(tabId, 'Sent selection to Chute Drop');
              break;
            }
            case 'chute-cm-drop-link': {
              if (!info.linkUrl) return;
              await dropSendText(info.linkUrl);
              await toastInTab(tabId, 'Sent link to Chute Drop');
              break;
            }
            case 'chute-cm-drop-image': {
              if (!info.srcUrl) return;
              let uploaded = false;
              if (/^https?:\/\//i.test(info.srcUrl)) {
                try {
                  const imgRes = await fetch(info.srcUrl);
                  if (imgRes.ok) {
                    const ct = imgRes.headers.get('content-type') || 'image/png';
                    const bytes = new Uint8Array(await imgRes.arrayBuffer());
                    if (bytes.byteLength > 0 && bytes.byteLength <= 20 * 1024 * 1024) {
                      const ext = ct.includes('jpeg') ? 'jpg' : ct.includes('webp') ? 'webp' : ct.includes('gif') ? 'gif' : 'png';
                      await dropSendBytes(bytes, `drop-${Date.now()}.${ext}`, ct);
                      uploaded = true;
                    }
                  }
                } catch (_) {}
              }
              if (!uploaded) await dropSendText(info.srcUrl);
              await toastInTab(tabId, uploaded ? 'Sent image to Chute Drop' : 'Sent image URL to Chute Drop');
              break;
            }
            case 'chute-cm-drop-page': {
              if (!tabUrl) return;
              await dropSendText(tabUrl);
              await toastInTab(tabId, 'Sent page URL to Chute Drop');
              break;
            }
            case 'chute-cm-open-chute': {
              const { serverUrl } = await getSettings();
              await api.tabsCreate({ url: serverUrl });
              break;
            }
          }
        } catch (err) {
          await toastInTab(tabId, 'Chute: ' + (err && err.message ? err.message : String(err)));
        }
      });
    }
  }

  // Approval polling: use MV3 alarms when available, else fallback to setInterval (Ladybird/MV2).
  if (api.hasAlarms) {
    if (api.raw.runtime && api.raw.runtime.onInstalled) {
      api.raw.runtime.onInstalled.addListener(() => {
        try { api.raw.alarms.create(APPROVAL_ALARM, { periodInMinutes: 1 }); } catch (_) {}
      });
    }
    if (api.raw.runtime && api.raw.runtime.onStartup) {
      api.raw.runtime.onStartup.addListener(() => {
        try { api.raw.alarms.create(APPROVAL_ALARM, { periodInMinutes: 1 }); } catch (_) {}
      });
    }
    if (api.raw.alarms && api.raw.alarms.onAlarm) {
      api.raw.alarms.onAlarm.addListener((alarm) => {
        if (alarm && alarm.name === APPROVAL_ALARM) fetchPendingApprovals();
      });
    }
  } else {
    setInterval(() => { fetchPendingApprovals(); }, 60_000);
  }

  // Keyboard shortcuts (guarded because Ladybird 2026.51 does not wire commands yet).
  if (api.hasCommands) {
    api.raw.commands.onCommand.addListener(async (command) => {
      const tabs = await api.tabsQuery({ active: true, currentWindow: true });
      const tab = tabs && tabs[0];
      if (!tab || !tab.id || !tab.url) return;

      if (command === 'generate-password') {
        const pw = C.generatePassword(24);
        try {
          await api.tabsSendMessage(tab.id, { type: 'CHUTE_INSERT_GENERATED', password: pw });
        } catch (_) {}
        return;
      }

      if (command === 'autofill-login') {
        const ok = await hydrateFromSession();
        if (!ok) {
          await api.openPopup();
          return;
        }
        await ensureFreshItems(30_000);
        const { logins } = matchItemsForUrl(tab.url);
        if (logins.length === 1) {
          try { await fillLoginInTab(tab.id, tab.url, logins[0].env.id); } catch (_) {}
        } else {
          await api.openPopup();
        }
      }
    });
  }

  async function handleMessage(msg, sender) {
    switch (msg.type) {
      case 'GET_STATE': {
        await hydrateFromSession();
        const settings = await getSettings();
        const status = await fetchMeAndProfile();
        if (status.authenticated) {
          await fetchPendingApprovals();
        }
        const updateAvailable = await checkExtensionUpdate();
        return {
          ok: true,
          unlocked: mem.unlocked,
          authenticated: status.authenticated,
          authError: status.error || null,
          hasProfile: Boolean(status.profile),
          user: mem.user,
          authMethod: mem.authMethod,
          settings,
          updateAvailable,
          pendingApprovals: mem.pendingApprovals,
          vaults: mem.vaults.map((v) => ({ id: v.id, name: v.name, kind: v.kind })),
          itemCount: mem.items.length,
        };
      }

      case 'SAVE_SETTINGS': {
        await api.storageLocalSet({
          serverUrl: (msg.serverUrl || DEFAULT_SERVER).replace(/\/+$/, ''),
          token: (msg.token || '').trim(),
          deviceName: (msg.deviceName || 'browser-ext').trim() || 'browser-ext',
        });
        await lockVault();
        const status = await fetchMeAndProfile();
        return { ok: true, status };
      }

      case 'UNLOCK': {
        await unlockWithPassword(msg.password || '');
        return { ok: true, itemCount: mem.items.length };
      }

      case 'LOCK': {
        await lockVault();
        return { ok: true };
      }

      case 'REFRESH': {
        await hydrateFromSession();
        if (mem.unlocked) await loadAllVaultsAndItems();
        else await fetchPendingApprovals();
        return { ok: true, itemCount: mem.items.length, pendingApprovals: mem.pendingApprovals };
      }

      case 'GET_FOR_TAB': {
        await hydrateFromSession();
        if (mem.unlocked) await ensureFreshItems(15_000);
        const tabUrl = msg.tabUrl || '';
        let tabDomain = '';
        if (tabUrl) {
          try { tabDomain = C.extractRegistrableDomain(new URL(tabUrl).hostname); } catch (_) {}
        }
        const matched = mem.unlocked ? matchItemsForUrl(tabUrl) : { logins: [], passkeys: [], cards: [] };
        return {
          ok: true,
          unlocked: mem.unlocked,
          tabDomain,
          matchedLogins: matched.logins,
          matchedPasskeys: matched.passkeys,
          cards: matched.cards,
          allItems: mem.unlocked ? mem.items : [],
          pendingApprovals: mem.pendingApprovals,
        };
      }

      case 'FILL_LOGIN': {
        const res = await fillLoginInTab(msg.tabId, msg.tabUrl, msg.itemId, {
          allowManual: Boolean(msg.allowManual),
        });
        return { ok: true, ...res };
      }

      case 'FILL_CARD': {
        const res = await fillCardInTab(msg.tabId, msg.itemId);
        return { ok: true, ...res };
      }

      case 'COMPUTE_TOTP': {
        const res = await C.computeTotp(msg.secret);
        return { ok: true, totp: res };
      }

      case 'GENERATE_PASSWORD': {
        return { ok: true, password: C.generatePassword(msg.length || 24) };
      }

      case 'SAVE_LOGIN': {
        let fallbackTitle = 'Login';
        try { fallbackTitle = C.extractRegistrableDomain(new URL(msg.url).hostname) || 'Login'; } catch (_) {}
        const id = await saveNewItem({
          vaultId: msg.vaultId,
          kind: 'login',
          payload: {
            title: msg.title || fallbackTitle,
            username: msg.username || '',
            password: msg.password || '',
            url: msg.url || '',
            totp: msg.totp || '',
            notes: msg.notes || '',
          },
        });
        return { ok: true, id };
      }

      case 'CREATE_PASSKEY': {
        const kp = await C.generatePasskeyKeypair();
        let rpId = msg.rpId || '';
        if (!rpId && msg.url) {
          try { rpId = new URL(msg.url).hostname; } catch (_) {}
        }
        const id = await saveNewItem({
          vaultId: msg.vaultId,
          kind: 'passkey',
          payload: {
            title: msg.title || `Passkey (${rpId})`,
            rp_id: rpId,
            user_name: msg.userName || '',
            credential_id: kp.credential_id,
            private_jwk: kp.private_jwk,
            notes: `Public SPKI: ${kp.public_spki}`,
          },
        });
        return { ok: true, id, credential_id: kp.credential_id, rp_id: rpId };
      }

      case 'RESOLVE_APPROVAL': {
        await resolveApproval(msg.approvalId, Boolean(msg.approve));
        return { ok: true };
      }

      case 'CAPTURE_SUBMIT': {
        if (sender && sender.tab && sender.tab.url && msg.password) {
          await hydrateFromSession();
          const tabUrl = sender.tab.url;
          let domain = '';
          try { domain = C.extractRegistrableDomain(new URL(tabUrl).hostname); } catch (_) {}
          const username = (msg.username || '').trim();
          const password = String(msg.password || '');

          let action = 'create';
          let existingId = null;
          let existingVaultId = null;
          let existingData = null;
          if (mem.unlocked) {
            const { logins } = matchItemsForUrl(tabUrl);
            const exact = logins.find(
              (x) => (x.data.username || '').trim().toLowerCase() === username.toLowerCase() &&
                (x.data.password || '') === password
            );
            if (exact) {
              return { ok: true, shouldPrompt: false, reason: 'already_saved' };
            }
            const sameUser = username
              ? logins.find((x) => (x.data.username || '').trim().toLowerCase() === username.toLowerCase())
              : (logins.length === 1 ? logins[0] : null);
            if (sameUser) {
              action = 'update';
              existingId = sameUser.env.id;
              existingVaultId = sameUser.vault_id;
              existingData = sameUser.data;
            }
          }

          const cap = {
            url: tabUrl,
            domain,
            title: (existingData && existingData.title) || domain || sender.tab.title || 'Login',
            username,
            password,
            action,
            existingId,
            existingVaultId,
            tabId: sender.tab.id,
            ts: Date.now(),
          };
          mem.lastCapturedLogin = cap;
          if (api.hasSessionStorage) {
            try { await api.storageSessionSet({ lastCapturedLogin: cap }); } catch (_) {}
          }
          return {
            ok: true,
            shouldPrompt: mem.unlocked,
            captured: {
              url: cap.url,
              domain: cap.domain,
              title: cap.title,
              username: cap.username,
              action: cap.action,
            },
          };
        }
        return { ok: true, shouldPrompt: false };
      }

      case 'GET_PENDING_SAVE': {
        await hydrateFromSession();
        let c = mem.lastCapturedLogin;
        if (!c && api.hasSessionStorage) {
          const s = await api.storageSessionGet('lastCapturedLogin');
          c = s.lastCapturedLogin || null;
        }
        if (!c || !mem.unlocked || Date.now() - c.ts > 2 * 60 * 1000) {
          return { ok: true, pending: null };
        }
        const tabUrl = (sender && sender.tab && sender.tab.url) || '';
        const sameDomain = tabUrl && c.url && C.urlMatchesOrigin(c.url, tabUrl);
        if (!sameDomain) return { ok: true, pending: null };
        return {
          ok: true,
          pending: {
            url: c.url,
            domain: c.domain,
            title: c.title,
            username: c.username,
            action: c.action || 'create',
          },
        };
      }

      case 'SAVE_PENDING_LOGIN': {
        await hydrateFromSession();
        if (!mem.unlocked) throw new Error('Vault is locked');
        let c = mem.lastCapturedLogin;
        if (!c && api.hasSessionStorage) {
          const s = await api.storageSessionGet('lastCapturedLogin');
          c = s.lastCapturedLogin || null;
        }
        if (!c) throw new Error('No pending login to save');
        let baseData = {
          title: c.title || c.domain || 'Login',
          username: c.username || '',
          password: c.password || '',
          url: c.url || '',
          totp: '',
          notes: '',
        };
        if (c.action === 'update' && c.existingId) {
          const ex = mem.items.find((x) => x.env.id === c.existingId);
          if (ex && ex.data) {
            baseData = {
              ...ex.data,
              username: c.username || ex.data.username || '',
              password: c.password,
              url: ex.data.url || c.url || '',
            };
          }
        }
        const id = await saveNewItem({
          vaultId: c.existingVaultId || null,
          existingId: c.action === 'update' ? c.existingId : null,
          kind: 'login',
          payload: baseData,
        });
        mem.lastCapturedLogin = null;
        if (api.hasSessionStorage) await api.storageSessionRemove('lastCapturedLogin');
        return { ok: true, id, action: c.action || 'create' };
      }

      case 'GET_PAGE_MATCHES': {
        await hydrateFromSession();
        const tabUrl = (sender && sender.tab && sender.tab.url) || msg.url || '';
        if (!tabUrl || !/^https?:\/\//i.test(tabUrl)) {
          return { ok: true, unlocked: mem.unlocked, logins: [], passkeys: [] };
        }
        if (mem.unlocked) await ensureFreshItems(15_000);
        if (!mem.unlocked) {
          return { ok: true, unlocked: false, logins: [], passkeys: [] };
        }
        const matched = matchItemsForUrl(tabUrl);
        const logins = [];
        for (const item of matched.logins.slice(0, 8)) {
          let totp = null;
          if (item.data.totp) {
            try { totp = await C.computeTotp(item.data.totp); } catch (_) {}
          }
          logins.push({
            id: item.env.id,
            title: item.data.title || '(untitled)',
            username: item.data.username || '',
            hasPassword: Boolean(item.data.password),
            hasTotp: Boolean(item.data.totp),
            totpFormatted: totp ? totp.formatted : '',
            totpRem: totp ? totp.rem : 0,
          });
        }
        const passkeys = matched.passkeys.slice(0, 6).map((item) => ({
          id: item.env.id,
          title: item.data.title || 'Passkey',
          rp_id: item.data.rp_id || '',
          user_name: item.data.user_name || '',
          credential_id: item.data.credential_id || '',
        }));
        return { ok: true, unlocked: true, logins, passkeys };
      }

      case 'FILL_PAGE_LOGIN': {
        await hydrateFromSession();
        if (!mem.unlocked) throw new Error('Vault is locked');
        const tabUrl = (sender && sender.tab && sender.tab.url) || '';
        const found = mem.items.find((x) => x.env.id === msg.itemId && x.env.kind === 'login');
        if (!found) throw new Error('Login not found');
        if (!C.matchLoginForUrl(found.data, tabUrl).matched) {
          throw new Error('Origin mismatch');
        }
        let totpCode = '';
        if (found.data.totp) {
          const t = await C.computeTotp(found.data.totp);
          if (t) totpCode = t.raw;
        }
        return {
          ok: true,
          username: found.data.username || '',
          password: found.data.password || '',
          totp: totpCode,
        };
      }

      case 'PASSKEY_CHECK_CREATE': {
        await hydrateFromSession();
        const origin = msg.origin || (sender && sender.tab && sender.tab.url ? new URL(sender.tab.url).origin : '');
        const rpId = (msg.rpId || '').toLowerCase();
        if (!mem.unlocked) {
          return { ok: true, unlocked: false, excluded: false };
        }
        await ensureFreshItems(15_000);
        if (!C.rpIdMatchesOrigin(rpId, origin)) {
          return { ok: false, errorName: 'SecurityError', error: 'RP ID does not match origin' };
        }
        const excl = new Set(msg.excludeCredentialIds || []);
        const duplicate = mem.items.find(
          (x) => x.env.kind === 'passkey' &&
            (x.data.rp_id || '').toLowerCase() === rpId &&
            x.data.credential_id &&
            excl.has(x.data.credential_id)
        );
        return { ok: true, unlocked: true, excluded: Boolean(duplicate) };
      }

      case 'PASSKEY_CREATE': {
        await hydrateFromSession();
        if (!mem.unlocked) throw new Error('Vault is locked');
        const tabOrigin = sender && sender.tab && sender.tab.url ? new URL(sender.tab.url).origin : msg.origin;
        const result = await C.makePasskeyCredential({
          origin: tabOrigin,
          rpId: msg.rpId,
          challengeB64Url: msg.challengeB64Url,
          userName: msg.userName || '',
          userDisplayName: msg.userDisplayName || '',
          userIdB64Url: msg.userIdB64Url || '',
          crossOrigin: Boolean(msg.crossOrigin),
        });
        await saveNewItem({
          kind: 'passkey',
          payload: result.vaultPayload,
        });
        return { ok: true, credential: result.credential };
      }

      case 'PASSKEY_GET_MATCHES': {
        await hydrateFromSession();
        if (!mem.unlocked) return { ok: true, unlocked: false, passkeys: [] };
        await ensureFreshItems(15_000);
        const tabOrigin = sender && sender.tab && sender.tab.url ? new URL(sender.tab.url).origin : msg.origin;
        const rpId = (msg.rpId || (tabOrigin ? new URL(tabOrigin).hostname : '')).toLowerCase();
        if (!C.rpIdMatchesOrigin(rpId, tabOrigin)) {
          return { ok: false, errorName: 'SecurityError', error: 'RP ID does not match origin' };
        }
        const allow = Array.isArray(msg.allowCredentialIds) && msg.allowCredentialIds.length
          ? new Set(msg.allowCredentialIds)
          : null;
        const matches = mem.items
          .filter((x) => {
            if (x.env.kind !== 'passkey' || !x.data.private_jwk) return false;
            const itemRp = (x.data.rp_id || '').toLowerCase();
            if (itemRp !== rpId && !C.rpIdMatchesOrigin(itemRp, tabOrigin)) return false;
            if (allow && x.data.credential_id && !allow.has(x.data.credential_id)) return false;
            return true;
          })
          .map((x) => ({
            id: x.env.id,
            title: x.data.title || `Passkey (${x.data.rp_id})`,
            rp_id: x.data.rp_id || rpId,
            user_name: x.data.user_name || x.data.user_display_name || '',
            credential_id: x.data.credential_id || '',
          }));
        return { ok: true, unlocked: true, passkeys: matches };
      }

      case 'PASSKEY_SIGN': {
        await hydrateFromSession();
        if (!mem.unlocked) throw new Error('Vault is locked');
        const tabOrigin = sender && sender.tab && sender.tab.url ? new URL(sender.tab.url).origin : msg.origin;
        const found = mem.items.find((x) => x.env.id === msg.itemId && x.env.kind === 'passkey');
        if (!found || !found.data.private_jwk) throw new Error('Passkey not found');
        const rpId = (msg.rpId || found.data.rp_id || new URL(tabOrigin).hostname).toLowerCase();
        const credential = await C.signPasskeyAssertion({
          origin: tabOrigin,
          rpId,
          challengeB64Url: msg.challengeB64Url,
          credentialIdB64Url: found.data.credential_id || '',
          privateJwkStr: found.data.private_jwk,
          userHandleB64Url: found.data.user_handle || '',
          crossOrigin: Boolean(msg.crossOrigin),
        });
        return { ok: true, credential };
      }

      case 'GET_CAPTURED_LOGIN': {
        let c = mem.lastCapturedLogin;
        if (!c && api.hasSessionStorage) {
          const s = await api.storageSessionGet('lastCapturedLogin');
          c = s.lastCapturedLogin || null;
        }
        if (c && Date.now() - c.ts > 5 * 60 * 1000) {
          mem.lastCapturedLogin = null;
          if (api.hasSessionStorage) await api.storageSessionRemove('lastCapturedLogin');
          return { ok: true, captured: null };
        }
        return { ok: true, captured: c };
      }

      case 'CLEAR_CAPTURED_LOGIN': {
        mem.lastCapturedLogin = null;
        if (api.hasSessionStorage) await api.storageSessionRemove('lastCapturedLogin');
        return { ok: true };
      }

      case 'DROP_LIST': {
        const items = await dropList(msg.limit || 30, msg.query || '');
        return { ok: true, items };
      }

      case 'DROP_GET_TEXT': {
        const out = await dropGetText(msg.id);
        return { ok: true, ...out };
      }

      case 'DROP_GET_BLOB_B64': {
        const out = await fetchContentB64(`/api/items/${encodeURIComponent(msg.id)}/content`);
        return { ok: true, ...out };
      }

      case 'DROP_SEND_TEXT': {
        const item = await dropSendText(msg.text || '');
        return { ok: true, item };
      }

      case 'DROP_SEND_FILE': {
        const bytes = C.b64Dec(msg.b64 || '');
        const item = await dropSendBytes(bytes, msg.filename || 'file.bin', msg.mime || 'application/octet-stream');
        return { ok: true, item };
      }

      case 'DROP_DELETE': {
        await dropDelete(msg.id);
        return { ok: true };
      }

      case 'DRIVE_LIST': {
        const data = await driveList(msg.space || 'sync', msg.query || '');
        return { ok: true, ...data };
      }

      case 'DRIVE_GET_BLOB_B64': {
        const qs = new URLSearchParams({ path: msg.path || '' });
        const out = await fetchContentB64(`/api/drive/${encodeURIComponent(msg.space || 'sync')}/content?` + qs.toString());
        return { ok: true, ...out };
      }

      case 'DRIVE_UPLOAD_FILE': {
        const bytes = C.b64Dec(msg.b64 || '');
        const out = await driveUploadBytes(msg.space || 'sync', msg.path || 'upload.bin', bytes, msg.mime || 'application/octet-stream');
        return { ok: true, ...out };
      }

      case 'DRIVE_CREATE_SHARE': {
        const out = await driveCreateShare(msg.space || 'sync', msg.path || '');
        return { ok: true, ...out };
      }

      case 'PASTE_INTO_TAB': {
        const resp = await api.tabsSendMessage(msg.tabId, {
          type: 'CHUTE_INSERT_TEXT',
          text: msg.text || '',
          toast: msg.toast || 'Pasted from Chute Drop',
          fallbackToast: 'Copied from Chute Drop',
        });
        return { ok: true, ...(resp || {}) };
      }

      default:
        return { ok: false, error: 'Unknown message type' };
    }
  }

  // Support both Firefox/Ladybird Promise-returning listeners (browser.*) and
  // Chromium callback listeners (chrome.*).
  const isPromiseRuntime = typeof globalThis.browser !== 'undefined' && globalThis.browser === api.raw;
  api.raw.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    const p = handleMessage(msg, sender).catch((err) => ({
      ok: false,
      error: err && err.message ? err.message : String(err),
    }));
    if (isPromiseRuntime) return p;
    p.then(sendResponse);
    return true;
  });
})();
