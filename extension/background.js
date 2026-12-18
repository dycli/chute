// Chute Vault MV3 Service Worker
// - Session keys live strictly in RAM (chrome.storage.session) — wiped on browser exit or Lock.
// - Connects to https://chute.su.is via zero-password Tailscale SSO (or optional Bearer token).
// - Enforces strict eTLD+1 origin isolation before autofilling any login or passkey.

import {
  PBKDF2_ITERS,
  b64Enc,
  b64Dec,
  deriveMasterKey,
  exportRawKeyB64,
  importAesKeyB64,
  aesEncrypt,
  aesDecrypt,
  ecdhSealToPublicKey,
  ecdhOpenWithPrivateKey,
  urlMatchesOrigin,
  extractRegistrableDomain,
  computeTotp,
  generatePassword,
  generatePasskeyKeypair,
} from './crypto.js';

const DEFAULT_SERVER = 'https://chute.su.is';
const APPROVAL_ALARM = 'chute-check-approvals';

// In-memory warm cache (rehydrated from chrome.storage.session when SW wakes).
let mem = {
  unlocked: false,
  masterKey: null,
  privPkcs8: null,
  profile: null,
  vaults: [],
  vaultKeys: new Map(), // vault_id -> CryptoKey
  items: [],            // [{ vault_id, vault_name, env, data }]
  pendingApprovals: [],
  user: null,
  authMethod: null,
};

async function getSettings() {
  const res = await chrome.storage.local.get({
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
  const res = await fetch(serverUrl + path, {
    ...opts,
    headers,
    credentials: 'omit',
  });
  return res;
}

async function hydrateFromSession() {
  if (mem.unlocked && mem.masterKey && mem.vaultKeys.size > 0) return true;
  const s = await chrome.storage.session.get([
    'unlocked',
    'masterKeyB64',
    'privPkcs8B64',
    'profile',
    'vaults',
    'vaultKeysB64',
    'items',
    'user',
    'authMethod',
  ]);
  if (!s.unlocked || !s.masterKeyB64 || !s.privPkcs8B64) {
    mem.unlocked = false;
    return false;
  }
  mem.unlocked = true;
  mem.masterKey = await importAesKeyB64(s.masterKeyB64);
  mem.privPkcs8 = b64Dec(s.privPkcs8B64);
  mem.profile = s.profile || null;
  mem.vaults = s.vaults || [];
  mem.vaultKeys = new Map();
  if (s.vaultKeysB64) {
    for (const [vid, rawB64] of Object.entries(s.vaultKeysB64)) {
      mem.vaultKeys.set(vid, await importAesKeyB64(rawB64));
    }
  }
  mem.items = s.items || [];
  mem.user = s.user || null;
  mem.authMethod = s.authMethod || null;
  return true;
}

async function persistToSession() {
  if (!mem.unlocked || !mem.masterKey || !mem.privPkcs8) {
    await chrome.storage.session.clear();
    return;
  }
  const vaultKeysB64 = {};
  for (const [vid, key] of mem.vaultKeys.entries()) {
    vaultKeysB64[vid] = await exportRawKeyB64(key);
  }
  await chrome.storage.session.set({
    unlocked: true,
    masterKeyB64: await exportRawKeyB64(mem.masterKey),
    privPkcs8B64: b64Enc(mem.privPkcs8),
    profile: mem.profile,
    vaults: mem.vaults,
    vaultKeysB64,
    items: mem.items,
    user: mem.user,
    authMethod: mem.authMethod,
  });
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
    pendingApprovals: [],
    user: mem.user,
    authMethod: mem.authMethod,
  };
  await chrome.storage.session.clear();
  await updateBadge();
}

async function fetchMeAndProfile() {
  const meRes = await apiFetch('/api/me');
  if (meRes.status === 401) {
    return { authenticated: false, error: 'Unauthorized — connect Tailscale or paste a Chute token in Settings.' };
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
        const raw = await ecdhOpenWithPrivateKey(mem.privPkcs8, env);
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
        const plain = await aesDecrypt(key, env.nonce, `${v.id}:${env.id}`, env.ciphertext);
        const data = JSON.parse(new TextDecoder().decode(plain));
        allItems.push({ vault_id: v.id, vault_name: v.name, env, data });
      } catch (_) {}
    }
  }
  mem.items = allItems;
  await persistToSession();
  await fetchPendingApprovals();
}

async function unlockWithPassword(password) {
  const status = await fetchMeAndProfile();
  if (!status.authenticated) throw new Error(status.error || 'Not authenticated');
  if (!status.profile) throw new Error('No Vault profile found yet. Create one in Chute first.');

  const p = status.profile;
  const mk = await deriveMasterKey(password, p.salt_b64, p.kdf_iters || PBKDF2_ITERS);
  let checkStr = '';
  try {
    const checkBytes = await aesDecrypt(mk, p.key_check_nonce, 'chute-vault-check', p.key_check_ct);
    checkStr = new TextDecoder().decode(checkBytes);
  } catch (_) {
    throw new Error('Wrong master password.');
  }
  if (checkStr !== 'chute-ok-v1') throw new Error('Wrong master password.');

  const privBytes = await aesDecrypt(mk, p.enc_private_nonce, 'chute-vault-privkey', p.enc_private_key);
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

async function updateBadge() {
  try {
    const count = mem.pendingApprovals.length;
    if (count > 0) {
      await chrome.action.setBadgeText({ text: String(count) });
      await chrome.action.setBadgeBackgroundColor({ color: '#d97706' });
    } else {
      await chrome.action.setBadgeText({ text: '' });
    }
  } catch (_) {}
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

  const sealed = await ecdhSealToPublicKey(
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

async function saveNewItem({ vaultId, kind, payload, agentPolicy = 'never' }) {
  await hydrateFromSession();
  if (!mem.unlocked) throw new Error('Vault is locked');
  const vid = vaultId || (mem.vaults[0] && mem.vaults[0].id);
  if (!vid) throw new Error('No vault available');
  const key = mem.vaultKeys.get(vid);
  if (!key) throw new Error('Vault key not loaded');

  const { deviceName } = await getSettings();
  const id = 'vi_' + b64Enc(crypto.getRandomValues(new Uint8Array(9))).replace(/[+/=]/g, 'x');
  const fullPayload = { ...payload, kind };
  const enc = await aesEncrypt(key, `${vid}:${id}`, new TextEncoder().encode(JSON.stringify(fullPayload)));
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
  const logins = [];
  const passkeys = [];
  const cards = [];
  for (const item of mem.items) {
    if (item.env.kind === 'login' && item.data.url && urlMatchesOrigin(item.data.url, tabUrl)) {
      logins.push(item);
    } else if (item.env.kind === 'passkey' && item.data.rp_id && urlMatchesOrigin(item.data.rp_id, tabUrl)) {
      passkeys.push(item);
    } else if (item.env.kind === 'card') {
      cards.push(item);
    }
  }
  return { logins, passkeys, cards };
}

async function fillLoginInTab(tabId, tabUrl, itemId) {
  await hydrateFromSession();
  if (!mem.unlocked) throw new Error('Vault is locked');
  const found = mem.items.find((x) => x.env.id === itemId && x.env.kind === 'login');
  if (!found) throw new Error('Login not found');

  // Strict origin enforcement if item has a URL configured (allows manual fill for items without URL).
  if (found.data.url && !urlMatchesOrigin(found.data.url, tabUrl)) {
    throw new Error(`Origin mismatch: item belongs to ${found.data.url}, refusing autofill on this page.`);
  }

  let totpCode = '';
  if (found.data.totp) {
    const t = await computeTotp(found.data.totp);
    if (t) totpCode = t.raw;
  }

  const resp = await chrome.tabs.sendMessage(tabId, {
    type: 'CHUTE_FILL_LOGIN',
    username: found.data.username || '',
    password: found.data.password || '',
    totp: totpCode,
  });
  return resp || { filled: false };
}

async function fillCardInTab(tabId, itemId) {
  await hydrateFromSession();
  if (!mem.unlocked) throw new Error('Vault is locked');
  const found = mem.items.find((x) => x.env.id === itemId && x.env.kind === 'card');
  if (!found) throw new Error('Card not found');

  const resp = await chrome.tabs.sendMessage(tabId, {
    type: 'CHUTE_FILL_CARD',
    cardholder: found.data.cardholder || '',
    number: (found.data.number || '').replace(/\s+/g, ''),
    exp_month: found.data.exp_month || '',
    exp_year: found.data.exp_year || '',
    cvv: found.data.cvv || '',
  });
  return resp || { filled: false };
}

// Schedule low-power approval polling (once per minute while Chrome is running).
chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(APPROVAL_ALARM, { periodInMinutes: 1 });
});
chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(APPROVAL_ALARM, { periodInMinutes: 1 });
});
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name === APPROVAL_ALARM) {
    await fetchPendingApprovals();
  }
});

// Keyboard shortcuts: Alt+Shift+L (autofill) and Alt+Shift+G (generate password)
chrome.commands.onCommand.addListener(async (command) => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || !tab.id || !tab.url) return;

  if (command === 'generate-password') {
    const pw = generatePassword(24);
    try {
      await chrome.tabs.sendMessage(tab.id, { type: 'CHUTE_INSERT_GENERATED', password: pw });
    } catch (_) {}
    return;
  }

  if (command === 'autofill-login') {
    const ok = await hydrateFromSession();
    if (!ok) {
      try {
        await chrome.action.openPopup();
      } catch (_) {}
      return;
    }
    const { logins } = matchItemsForUrl(tab.url);
    if (logins.length === 1) {
      try {
        await fillLoginInTab(tab.id, tab.url, logins[0].env.id);
      } catch (_) {}
    } else {
      try {
        await chrome.action.openPopup();
      } catch (_) {}
    }
  }
});

// Message bus for popup.js & content.js
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      switch (msg.type) {
        case 'GET_STATE': {
          await hydrateFromSession();
          const settings = await getSettings();
          const status = await fetchMeAndProfile();
          if (status.authenticated) {
            await fetchPendingApprovals();
          }
          sendResponse({
            ok: true,
            unlocked: mem.unlocked,
            authenticated: status.authenticated,
            authError: status.error || null,
            hasProfile: Boolean(status.profile),
            user: mem.user,
            authMethod: mem.authMethod,
            settings,
            pendingApprovals: mem.pendingApprovals,
            vaults: mem.vaults.map((v) => ({ id: v.id, name: v.name, kind: v.kind })),
            itemCount: mem.items.length,
          });
          return;
        }

        case 'SAVE_SETTINGS': {
          await chrome.storage.local.set({
            serverUrl: (msg.serverUrl || DEFAULT_SERVER).replace(/\/+$/, ''),
            token: (msg.token || '').trim(),
            deviceName: (msg.deviceName || 'browser-ext').trim() || 'browser-ext',
          });
          await lockVault();
          const status = await fetchMeAndProfile();
          sendResponse({ ok: true, status });
          return;
        }

        case 'UNLOCK': {
          await unlockWithPassword(msg.password || '');
          sendResponse({ ok: true, itemCount: mem.items.length });
          return;
        }

        case 'LOCK': {
          await lockVault();
          sendResponse({ ok: true });
          return;
        }

        case 'REFRESH': {
          await hydrateFromSession();
          if (mem.unlocked) await loadAllVaultsAndItems();
          else await fetchPendingApprovals();
          sendResponse({ ok: true, itemCount: mem.items.length, pendingApprovals: mem.pendingApprovals });
          return;
        }

        case 'GET_FOR_TAB': {
          await hydrateFromSession();
          const tabUrl = msg.tabUrl || '';
          const matched = mem.unlocked ? matchItemsForUrl(tabUrl) : { logins: [], passkeys: [], cards: [] };
          sendResponse({
            ok: true,
            unlocked: mem.unlocked,
            tabDomain: tabUrl ? extractRegistrableDomain(new URL(tabUrl).hostname) : '',
            matchedLogins: matched.logins,
            matchedPasskeys: matched.passkeys,
            cards: matched.cards,
            allItems: mem.unlocked ? mem.items : [],
            pendingApprovals: mem.pendingApprovals,
          });
          return;
        }

        case 'FILL_LOGIN': {
          const res = await fillLoginInTab(msg.tabId, msg.tabUrl, msg.itemId);
          sendResponse({ ok: true, ...res });
          return;
        }

        case 'FILL_CARD': {
          const res = await fillCardInTab(msg.tabId, msg.itemId);
          sendResponse({ ok: true, ...res });
          return;
        }

        case 'COMPUTE_TOTP': {
          const res = await computeTotp(msg.secret);
          sendResponse({ ok: true, totp: res });
          return;
        }

        case 'GENERATE_PASSWORD': {
          sendResponse({ ok: true, password: generatePassword(msg.length || 24) });
          return;
        }

        case 'SAVE_LOGIN': {
          const id = await saveNewItem({
            vaultId: msg.vaultId,
            kind: 'login',
            payload: {
              title: msg.title || extractRegistrableDomain(new URL(msg.url).hostname) || 'Login',
              username: msg.username || '',
              password: msg.password || '',
              url: msg.url || '',
              totp: msg.totp || '',
              notes: msg.notes || '',
            },
          });
          sendResponse({ ok: true, id });
          return;
        }

        case 'CREATE_PASSKEY': {
          const kp = await generatePasskeyKeypair();
          const rpId = msg.rpId || (msg.url ? new URL(msg.url).hostname : '');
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
          sendResponse({ ok: true, id, credential_id: kp.credential_id, rp_id: rpId });
          return;
        }

        case 'RESOLVE_APPROVAL': {
          await resolveApproval(msg.approvalId, Boolean(msg.approve));
          sendResponse({ ok: true });
          return;
        }

        case 'CAPTURE_SUBMIT': {
          // Remember last submitted credentials temporarily in session storage so user can 1-click save in popup.
          if (sender.tab && sender.tab.url && msg.password) {
            await chrome.storage.session.set({
              lastCapturedLogin: {
                url: sender.tab.url,
                title: sender.tab.title || '',
                username: msg.username || '',
                password: msg.password || '',
                ts: Date.now(),
              },
            });
          }
          sendResponse({ ok: true });
          return;
        }

        case 'GET_CAPTURED_LOGIN': {
          const s = await chrome.storage.session.get('lastCapturedLogin');
          const c = s.lastCapturedLogin || null;
          // Expire pending capture after 5 minutes
          if (c && Date.now() - c.ts > 5 * 60 * 1000) {
            await chrome.storage.session.remove('lastCapturedLogin');
            sendResponse({ ok: true, captured: null });
            return;
          }
          sendResponse({ ok: true, captured: c });
          return;
        }

        case 'CLEAR_CAPTURED_LOGIN': {
          await chrome.storage.session.remove('lastCapturedLogin');
          sendResponse({ ok: true });
          return;
        }

        default:
          sendResponse({ ok: false, error: 'Unknown message type' });
      }
    } catch (err) {
      sendResponse({ ok: false, error: err && err.message ? err.message : String(err) });
    }
  })();
  return true; // keep channel open for async response
});
