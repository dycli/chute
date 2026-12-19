// Chute Vault MV3 Popup Controller

const $ = (id) => document.getElementById(id);

let state = {
  unlocked: false,
  serverUrl: 'https://chute.su.is',
  tabId: null,
  tabUrl: '',
  tabTitle: '',
  tabDomain: '',
  matchedLogins: [],
  matchedPasskeys: [],
  cards: [],
  allItems: [],
  pendingApprovals: [],
  showAll: false,
  captured: null,
};

async function send(msg) {
  const resp = await globalThis.ChuteCompat.runtimeSendMessage(msg);
  if (!resp || !resp.ok) {
    throw new Error((resp && resp.error) || 'Request failed');
  }
  return resp;
}

let toastTimer = null;
function toast(text) {
  const el = $('toast');
  el.textContent = text;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 2200);
}

async function copySecret(val, label) {
  await navigator.clipboard.writeText(val);
  toast(`Copied ${label}`);
}

function escapeHtml(s) {
  return String(s || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderApprovals() {
  const box = $('approvalsBox');
  box.innerHTML = '';
  if (!state.pendingApprovals.length) {
    box.classList.add('hidden');
    return;
  }
  box.classList.remove('hidden');
  for (const a of state.pendingApprovals) {
    const card = document.createElement('div');
    card.className = 'card approval';
    card.innerHTML = `
      <div class="card-top">
        <div class="item-title">Agent Request: ${escapeHtml(a.item_label)}</div>
        <span class="badge">${escapeHtml(a.mode)}</span>
      </div>
      <div class="item-sub">${escapeHtml(a.requester_agent)} (${escapeHtml(a.requester_device)}) · "${escapeHtml(a.reason)}"</div>
    `;
    const row = document.createElement('div');
    row.className = 'row';
    const app = document.createElement('button');
    app.className = 'primary sm';
    app.textContent = state.unlocked ? 'Approve (60s)' : 'Unlock to Approve';
    app.onclick = async () => {
      if (!state.unlocked) {
        $('masterPw').focus();
        toast('Unlock Vault first to seal approval E2EE');
        return;
      }
      try {
        app.disabled = true;
        await send({ type: 'RESOLVE_APPROVAL', approvalId: a.id, approve: true });
        toast('Approved & sealed end-to-end');
        await bootstrap();
      } catch (e) {
        toast('Approve failed: ' + e.message);
      } finally {
        app.disabled = false;
      }
    };
    const den = document.createElement('button');
    den.className = 'danger sm';
    den.textContent = 'Deny';
    den.onclick = async () => {
      try {
        await send({ type: 'RESOLVE_APPROVAL', approvalId: a.id, approve: false });
        toast('Denied');
        await bootstrap();
      } catch (e) {
        toast('Deny failed: ' + e.message);
      }
    };
    row.appendChild(app);
    row.appendChild(den);
    card.appendChild(row);
    box.appendChild(card);
  }
}

function makeItemCard(entry, { isSiteMatch = false } = {}) {
  const { env, data, vault_name } = entry;
  const card = document.createElement('div');
  card.className = 'card';

  const top = document.createElement('div');
  top.className = 'card-top';
  const titleWrap = document.createElement('div');
  titleWrap.style.minWidth = '0';
  titleWrap.innerHTML = `<div class="item-title">${escapeHtml(data.title || '(untitled)')}</div>`;
  const sub = document.createElement('div');
  sub.className = 'item-sub';

  if (env.kind === 'login') {
    sub.textContent = data.username || data.url || vault_name || '';
  } else if (env.kind === 'card') {
    const digits = (data.number || '').replace(/\D/g, '');
    const last4 = digits.slice(-4) || '????';
    sub.textContent = `${(data.brand || 'card').toUpperCase()} •••• ${last4} · ${data.exp_month || '--'}/${data.exp_year || '----'}`;
  } else if (env.kind === 'api_key') {
    sub.textContent = [data.provider, data.endpoint].filter(Boolean).join(' · ') || 'API Key';
  } else if (env.kind === 'passkey') {
    sub.textContent = `${data.rp_id || ''} · ${data.user_name || ''}`;
  } else if (env.kind === 'ssh_key') {
    sub.textContent = (data.public_key || '').slice(0, 42);
  } else {
    sub.textContent = (data.notes || '').slice(0, 60);
  }
  titleWrap.appendChild(sub);

  const badge = document.createElement('span');
  badge.className = 'badge';
  badge.textContent = env.kind === 'api_key' ? 'api' : env.kind;
  top.appendChild(titleWrap);
  top.appendChild(badge);
  card.appendChild(top);

  const row = document.createElement('div');
  row.className = 'row';
  const addBtn = (text, fn, cls = 'sm') => {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = cls;
    b.textContent = text;
    b.onclick = fn;
    row.appendChild(b);
    return b;
  };

  if (env.kind === 'login') {
    if (state.tabId && state.tabUrl.startsWith('http')) {
      addBtn(
        'Fill',
        async () => {
          try {
            const res = await send({
              type: 'FILL_LOGIN',
              tabId: state.tabId,
              tabUrl: state.tabUrl,
              itemId: env.id,
              allowManual: !isSiteMatch,
            });
            if (res.filled) window.close();
            else toast('No visible login fields on this page');
          } catch (e) {
            toast(e.message);
          }
        },
        isSiteMatch ? 'primary sm' : 'sm'
      );
    }
    if (data.username) addBtn('User', () => copySecret(data.username, 'Username'));
    if (data.password) addBtn('Pass', () => copySecret(data.password, 'Password'));
    if (data.totp) {
      const tb = addBtn('2FA …', async () => {
        const res = await send({ type: 'COMPUTE_TOTP', secret: data.totp });
        if (res.totp) copySecret(res.totp.raw, '2FA code');
      }, 'sm totp-btn');
      tb.dataset.totp = data.totp;
    }
  } else if (env.kind === 'card') {
    if (state.tabId) {
      addBtn(
        'Fill Card',
        async () => {
          try {
            const res = await send({ type: 'FILL_CARD', tabId: state.tabId, itemId: env.id });
            if (res.filled) window.close();
            else toast('No card fields detected on this page');
          } catch (e) {
            toast(e.message);
          }
        },
        'primary sm'
      );
    }
    if (data.number) addBtn('Copy #', () => copySecret(data.number.replace(/\s+/g, ''), 'Card #'));
    if (data.cvv) addBtn('CVV', () => copySecret(data.cvv, 'CVV'));
  } else if (env.kind === 'api_key') {
    if (data.secret) addBtn('Copy Secret', () => copySecret(data.secret, 'API secret'));
    addBtn('Copy Ref', () => copySecret(`chute://${vault_name || 'Personal'}/${data.title}`, 'Secret ref'));
  } else if (env.kind === 'passkey') {
    if (data.credential_id) addBtn('Copy Cred ID', () => copySecret(data.credential_id, 'Credential ID'));
  } else if (env.kind === 'ssh_key') {
    if (data.public_key) addBtn('Copy Pub', () => copySecret(data.public_key, 'Public key'));
    if (data.private_key) addBtn('Copy Priv', () => copySecret(data.private_key, 'Private key'));
  } else if (data.notes) {
    addBtn('Copy Note', () => copySecret(data.notes, 'Note'));
  }

  card.appendChild(row);
  return card;
}

async function tickTotpButtons() {
  const btns = document.querySelectorAll('.totp-btn[data-totp]');
  for (const b of btns) {
    try {
      const res = await send({ type: 'COMPUTE_TOTP', secret: b.dataset.totp });
      if (res.totp) b.textContent = `${res.totp.formatted} (${res.totp.rem}s)`;
    } catch (_) {}
  }
}

function renderUnlocked() {
  const q = $('searchInput').value.trim().toLowerCase();

  // Captured login prompt
  if (state.captured) {
    $('capturedBox').classList.remove('hidden');
    $('capturedMeta').textContent = `${state.captured.username || '(no username)'} · ${state.captured.url}`;
  } else {
    $('capturedBox').classList.add('hidden');
  }

  // Site section
  const siteList = $('siteList');
  siteList.innerHTML = '';
  $('siteLabel').textContent = state.tabDomain ? `This Site (${state.tabDomain})` : 'This Site';
  const siteMatches = [...state.matchedLogins, ...state.matchedPasskeys];
  if (!q) {
    $('siteSection').classList.remove('hidden');
    if (!siteMatches.length) {
      siteList.innerHTML = '<div class="empty">No matching logins for this site.</div>';
    } else {
      for (const item of siteMatches) {
        siteList.appendChild(makeItemCard(item, { isSiteMatch: true }));
      }
    }
  } else {
    $('siteSection').classList.add('hidden');
  }

  // Cards section
  const cardsList = $('cardsList');
  cardsList.innerHTML = '';
  if (!q && state.cards.length) {
    $('cardsSection').classList.remove('hidden');
    for (const c of state.cards.slice(0, 4)) {
      cardsList.appendChild(makeItemCard(c));
    }
  } else {
    $('cardsSection').classList.add('hidden');
  }

  // All / search results section
  const allList = $('allList');
  allList.innerHTML = '';
  if (q || state.showAll) {
    $('allSection').classList.remove('hidden');
    const filtered = state.allItems.filter((item) => {
      if (!q) return true;
      return JSON.stringify(item.data).toLowerCase().includes(q) || item.env.kind.includes(q);
    });
    $('allLabel').textContent = q ? `Search Results (${filtered.length})` : `All Vault Items (${filtered.length})`;
    if (!filtered.length) {
      allList.innerHTML = '<div class="empty">No matching items.</div>';
    } else {
      for (const item of filtered.slice(0, 40)) {
        const isMatch = state.matchedLogins.some((m) => m.env.id === item.env.id);
        allList.appendChild(makeItemCard(item, { isSiteMatch: isMatch }));
      }
    }
  } else {
    $('allSection').classList.add('hidden');
  }

  $('toggleAllBtn').textContent = state.showAll ? 'Site Only' : `All (${state.allItems.length})`;
  tickTotpButtons();
}

async function bootstrap() {
  const tabs = await globalThis.ChuteCompat.tabsQuery({ active: true, currentWindow: true });
  const tab = tabs && tabs[0];
  if (tab) {
    state.tabId = tab.id;
    state.tabUrl = tab.url || '';
    state.tabTitle = tab.title || '';
  }

  const st = await send({ type: 'GET_STATE' });
  state.unlocked = st.unlocked;
  state.serverUrl = st.settings.serverUrl;
  state.pendingApprovals = st.pendingApprovals || [];

  $('setServer').value = st.settings.serverUrl;
  $('setToken').value = st.settings.token;
  $('setDevice').value = st.settings.deviceName;

  const dot = $('statusDot');
  dot.className = 'dot ' + (st.authenticated ? (st.unlocked ? 'ok' : 'warn') : '');
  if (st.user) {
    $('userPill').textContent = '@' + st.user.handle;
    $('userPill').classList.remove('hidden');
  } else {
    $('userPill').classList.add('hidden');
  }

  $('lockBtn').classList.toggle('hidden', !st.unlocked);
  $('refreshBtn').classList.toggle('hidden', !st.authenticated);
  if (st.updateAvailable && st.updateAvailable.version) {
    $('updateBtn').textContent = `v${st.updateAvailable.version}`;
    $('updateBtn').title = `Update available: v${st.updateAvailable.version} — open extension updates`;
    $('updateBtn').onclick = () => globalThis.ChuteCompat.tabsCreate({ url: st.updateAvailable.url });
    $('updateBtn').classList.remove('hidden');
  } else {
    $('updateBtn').classList.add('hidden');
  }
  $('settingsView').classList.add('hidden');
  renderApprovals();

  if (!st.authenticated) {
    $('authErrView').classList.remove('hidden');
    $('lockedView').classList.add('hidden');
    $('unlockedView').classList.add('hidden');
    $('authErrText').textContent = st.authError || 'Could not reach Chute server.';
    return;
  }

  $('authErrView').classList.add('hidden');

  if (!st.unlocked) {
    $('lockedView').classList.remove('hidden');
    $('unlockedView').classList.add('hidden');
    $('noProfileBox').classList.toggle('hidden', st.hasProfile);
    $('unlockInputWrap').classList.toggle('hidden', !st.hasProfile);
    if (st.hasProfile) $('masterPw').focus();
    return;
  }

  $('lockedView').classList.add('hidden');
  $('unlockedView').classList.remove('hidden');

  const tabData = await send({ type: 'GET_FOR_TAB', tabUrl: state.tabUrl });
  state.tabDomain = tabData.tabDomain || '';
  state.matchedLogins = tabData.matchedLogins || [];
  state.matchedPasskeys = tabData.matchedPasskeys || [];
  state.cards = tabData.cards || [];
  state.allItems = tabData.allItems || [];
  state.pendingApprovals = tabData.pendingApprovals || [];

  const cap = await send({ type: 'GET_CAPTURED_LOGIN' });
  state.captured = cap.captured;

  renderApprovals();
  renderUnlocked();
}

// Event bindings
$('lockedView').onsubmit = async (e) => {
  e.preventDefault();
  const pw = $('masterPw').value;
  if (!pw) return;
  $('unlockErr').textContent = '';
  $('unlockBtn').disabled = true;
  $('unlockBtn').textContent = 'Deriving key…';
  try {
    await send({ type: 'UNLOCK', password: pw });
    $('masterPw').value = '';
    await bootstrap();
  } catch (err) {
    $('unlockErr').textContent = err.message;
  } finally {
    $('unlockBtn').disabled = false;
    $('unlockBtn').textContent = 'Unlock';
  }
};

$('lockBtn').onclick = async () => {
  await send({ type: 'LOCK' });
  await bootstrap();
  toast('Vault locked');
};

$('refreshBtn').onclick = async () => {
  await send({ type: 'REFRESH' });
  await bootstrap();
  toast('Synced');
};

$('settingsBtn').onclick = () => {
  $('settingsView').classList.toggle('hidden');
};
$('cancelSettingsBtn').onclick = () => $('settingsView').classList.add('hidden');
$('openSetupFromErr').onclick = () => $('settingsView').classList.remove('hidden');
$('retryConnBtn').onclick = () => bootstrap();

$('settingsView').onsubmit = async (e) => {
  e.preventDefault();
  $('settingsErr').textContent = '';
  try {
    await send({
      type: 'SAVE_SETTINGS',
      serverUrl: $('setServer').value,
      token: $('setToken').value,
      deviceName: $('setDevice').value,
    });
    $('settingsView').classList.add('hidden');
    await bootstrap();
    toast('Settings saved');
  } catch (err) {
    $('settingsErr').textContent = err.message;
  }
};

$('searchInput').oninput = () => renderUnlocked();
$('toggleAllBtn').onclick = () => {
  state.showAll = !state.showAll;
  renderUnlocked();
};

$('genPwBtn').onclick = async () => {
  const res = await send({ type: 'GENERATE_PASSWORD', length: 24 });
  await copySecret(res.password, '24-char password');
};

$('openWebBtn').onclick = () => globalThis.ChuteCompat.tabsCreate({ url: state.serverUrl });
$('openWebCreateBtn').onclick = () => globalThis.ChuteCompat.tabsCreate({ url: state.serverUrl });

$('addLoginBtn').onclick = () => {
  $('qsTitle').value = state.tabDomain || '';
  $('qsUrl').value = state.tabUrl.startsWith('http') ? state.tabUrl : '';
  $('qsUser').value = '';
  $('qsPass').value = '';
  $('qsTotp').value = '';
  $('quickSaveForm').classList.remove('hidden');
  $('qsUser').focus();
};
$('qsCancelBtn').onclick = () => $('quickSaveForm').classList.add('hidden');
$('qsGenBtn').onclick = async () => {
  const res = await send({ type: 'GENERATE_PASSWORD', length: 24 });
  $('qsPass').value = res.password;
};
$('quickSaveForm').onsubmit = async (e) => {
  e.preventDefault();
  try {
    await send({
      type: 'SAVE_LOGIN',
      title: $('qsTitle').value.trim(),
      url: $('qsUrl').value.trim(),
      username: $('qsUser').value.trim(),
      password: $('qsPass').value,
      totp: $('qsTotp').value.trim(),
    });
    $('quickSaveForm').classList.add('hidden');
    toast('Saved E2EE login');
    await bootstrap();
  } catch (err) {
    toast('Save failed: ' + err.message);
  }
};

$('addPasskeyBtn').onclick = async () => {
  if (!state.tabUrl.startsWith('http')) {
    toast('Open a website first to create a site passkey');
    return;
  }
  try {
    const res = await send({
      type: 'CREATE_PASSKEY',
      url: state.tabUrl,
      title: `Passkey (${state.tabDomain})`,
    });
    toast(`Created P-256 passkey for ${res.rp_id}`);
    await bootstrap();
  } catch (err) {
    toast('Passkey error: ' + err.message);
  }
};

$('saveCapturedBtn').onclick = async () => {
  if (!state.captured) return;
  try {
    await send({
      type: 'SAVE_LOGIN',
      title: state.captured.title || state.tabDomain || 'Saved Login',
      url: state.captured.url,
      username: state.captured.username,
      password: state.captured.password,
    });
    await send({ type: 'CLEAR_CAPTURED_LOGIN' });
    state.captured = null;
    toast('Saved login to Chute Vault');
    await bootstrap();
  } catch (err) {
    toast('Save failed: ' + err.message);
  }
};
$('dismissCapturedBtn').onclick = async () => {
  await send({ type: 'CLEAR_CAPTURED_LOGIN' });
  state.captured = null;
  renderUnlocked();
};

setInterval(() => {
  if (state.unlocked) tickTotpButtons();
}, 1000);

bootstrap().catch((err) => {
  $('authErrView').classList.remove('hidden');
  $('authErrText').textContent = err.message;
});
