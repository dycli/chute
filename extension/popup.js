// Chute Vault MV3 Popup Controller

const $ = (id) => document.getElementById(id);

let state = {
  authenticated: false,
  unlocked: false,
  hasProfile: false,
  activeTab: 'vault', // 'vault' | 'drop' | 'drive'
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
  dropItems: [],
  dropLoaded: false,
  driveSpace: 'sync',
  driveNodes: [],
  driveLoadedSpace: null,
};

const thumbUrls = new Map();

function b64ToBlob(b64, mime) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Blob([bytes], { type: mime || 'application/octet-stream' });
}

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result || '');
      const idx = res.indexOf(',');
      resolve(idx >= 0 ? res.slice(idx + 1) : res);
    };
    reader.onerror = () => reject(reader.error || new Error('File read failed'));
    reader.readAsDataURL(file);
  });
}

function formatBytes(n) {
  const v = Number(n || 0);
  if (v < 1024) return `${v} B`;
  if (v < 1024 * 1024) return `${(v / 1024).toFixed(1)} KB`;
  if (v < 1024 * 1024 * 1024) return `${(v / (1024 * 1024)).toFixed(1)} MB`;
  return `${(v / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatAgo(tsSec) {
  if (!tsSec) return '';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - tsSec);
  if (diff < 60) return 'just now';
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  return `${Math.floor(diff / 86400)}d ago`;
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename || 'download';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function isImagePath(path, mime) {
  if (mime && mime.toLowerCase().startsWith('image/')) return true;
  return /\.(png|jpe?g|gif|webp|bmp|avif)$/i.test(path || '');
}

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

function updateTabVisibility() {
  document.querySelectorAll('#tabBar .tab-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.tab === state.activeTab);
  });

  if (!state.authenticated) {
    $('tabBar').classList.add('hidden');
    $('lockedView').classList.add('hidden');
    $('unlockedView').classList.add('hidden');
    $('dropView').classList.add('hidden');
    $('driveView').classList.add('hidden');
    return;
  }

  $('tabBar').classList.remove('hidden');
  const onVault = state.activeTab === 'vault';
  const onDrop = state.activeTab === 'drop';
  const onDrive = state.activeTab === 'drive';

  $('lockedView').classList.toggle('hidden', !onVault || state.unlocked);
  $('unlockedView').classList.toggle('hidden', !onVault || !state.unlocked);
  $('dropView').classList.toggle('hidden', !onDrop);
  $('driveView').classList.toggle('hidden', !onDrive);
}

async function setActiveTab(tab) {
  state.activeTab = tab;
  updateTabVisibility();
  try {
    await globalThis.ChuteCompat.storageLocalSet({ lastPopupTab: tab });
  } catch (_) {}
  if (tab === 'drop' && state.authenticated) {
    await loadDropItems();
  } else if (tab === 'drive' && state.authenticated) {
    await loadDriveNodes();
  } else if (tab === 'vault' && state.authenticated && !state.unlocked && state.hasProfile) {
    $('masterPw').focus();
  }
}

async function loadDropItems() {
  const list = $('dropList');
  if (!state.dropLoaded) {
    list.innerHTML = '<div class="empty">Loading drops…</div>';
  }
  try {
    const res = await send({ type: 'DROP_LIST', limit: 30 });
    state.dropItems = res.items || [];
    state.dropLoaded = true;
    const badge = $('dropCount');
    if (state.dropItems.length > 0) {
      badge.textContent = String(state.dropItems.length);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
    renderDropList();
  } catch (err) {
    list.innerHTML = `<div class="empty err">${escapeHtml(err.message)}</div>`;
  }
}

function renderDropList() {
  const list = $('dropList');
  list.innerHTML = '';
  if (!state.dropItems.length) {
    list.innerHTML = '<div class="empty">No items in Drop yet. Drop text or a file above, or from your phone.</div>';
    return;
  }
  for (const item of state.dropItems) {
    const card = document.createElement('div');
    card.className = 'card';

    const top = document.createElement('div');
    top.className = 'card-top';
    const meta = document.createElement('div');
    meta.style.minWidth = '0';
    const title = item.filename || (item.kind === 'url' ? 'Link' : item.kind === 'image' ? 'Image' : 'Text');
    meta.innerHTML = `
      <div class="item-title">${escapeHtml(title)}</div>
      <div class="item-sub">${escapeHtml(item.source_device || 'device')} · ${formatBytes(item.size)} · ${formatAgo(item.created_at)}</div>
    `;
    const badge = document.createElement('span');
    badge.className = 'badge';
    badge.textContent = item.kind;
    top.appendChild(meta);
    top.appendChild(badge);
    card.appendChild(top);

    if (item.kind === 'image' || (item.mime && item.mime.startsWith('image/'))) {
      const img = document.createElement('img');
      img.className = 'thumb-img';
      img.alt = item.filename || 'Dropped image';
      img.title = 'Click to open full size';
      const cacheKey = `drop:${item.id}`;
      if (thumbUrls.has(cacheKey)) {
        img.src = thumbUrls.get(cacheKey);
      } else {
        send({ type: 'DROP_GET_BLOB_B64', id: item.id })
          .then((res) => {
            const blob = b64ToBlob(res.b64, res.mime || item.mime || 'image/png');
            const url = URL.createObjectURL(blob);
            thumbUrls.set(cacheKey, url);
            img.src = url;
          })
          .catch(() => {});
      }
      img.onclick = () => {
        if (img.src) globalThis.ChuteCompat.tabsCreate({ url: img.src });
      };
      card.appendChild(img);
    } else if (item.preview) {
      const prev = document.createElement('div');
      prev.className = 'drop-preview';
      prev.textContent = item.preview;
      card.appendChild(prev);
    }

    const row = document.createElement('div');
    row.className = 'row';
    const addBtn = (label, fn, cls = 'sm') => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = cls;
      b.textContent = label;
      b.onclick = fn;
      row.appendChild(b);
      return b;
    };

    if (item.kind === 'text' || item.kind === 'url') {
      addBtn('Copy', async () => {
        try {
          const { text } = await send({ type: 'DROP_GET_TEXT', id: item.id });
          await copySecret(text, item.kind === 'url' ? 'URL' : 'Drop text');
        } catch (e) { toast(e.message); }
      }, 'primary sm');
      if (state.tabId && state.tabUrl.startsWith('http')) {
        addBtn('Paste', async () => {
          try {
            const { text } = await send({ type: 'DROP_GET_TEXT', id: item.id });
            await send({ type: 'PASTE_INTO_TAB', tabId: state.tabId, text });
            window.close();
          } catch (e) { toast(e.message); }
        });
      }
      if (item.kind === 'url') {
        addBtn('Open', async () => {
          try {
            const { text } = await send({ type: 'DROP_GET_TEXT', id: item.id });
            const url = text.trim();
            if (/^https?:\/\//i.test(url)) globalThis.ChuteCompat.tabsCreate({ url });
          } catch (e) { toast(e.message); }
        });
      }
    } else if (item.kind === 'image' || (item.mime && item.mime.startsWith('image/'))) {
      addBtn('Copy Image', async () => {
        try {
          const res = await send({ type: 'DROP_GET_BLOB_B64', id: item.id });
          const blob = b64ToBlob(res.b64, res.mime || item.mime || 'image/png');
          // ClipboardItem reliably accepts image/png across Chromium & Firefox; convert if needed.
          let pngBlob = blob;
          if (blob.type !== 'image/png') {
            const bmp = await createImageBitmap(blob);
            const canvas = document.createElement('canvas');
            canvas.width = bmp.width;
            canvas.height = bmp.height;
            canvas.getContext('2d').drawImage(bmp, 0, 0);
            pngBlob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
          }
          await navigator.clipboard.write([new ClipboardItem({ 'image/png': pngBlob })]);
          toast('Copied image to clipboard');
        } catch (e) { toast('Copy image failed: ' + e.message); }
      }, 'primary sm');
      addBtn('Download', async () => {
        try {
          const res = await send({ type: 'DROP_GET_BLOB_B64', id: item.id });
          triggerDownload(b64ToBlob(res.b64, res.mime || item.mime), item.filename || `drop-${item.id}.png`);
          toast('Downloaded image');
        } catch (e) { toast(e.message); }
      });
    } else {
      addBtn('Download', async () => {
        try {
          const res = await send({ type: 'DROP_GET_BLOB_B64', id: item.id });
          triggerDownload(b64ToBlob(res.b64, res.mime || item.mime), item.filename || `drop-${item.id}.bin`);
          toast('Downloaded file');
        } catch (e) { toast(e.message); }
      }, 'primary sm');
    }

    addBtn('Del', async () => {
      try {
        await send({ type: 'DROP_DELETE', id: item.id });
        state.dropItems = state.dropItems.filter((x) => x.id !== item.id);
        renderDropList();
        toast('Deleted drop');
      } catch (e) { toast(e.message); }
    }, 'danger sm');

    card.appendChild(row);
    list.appendChild(card);
  }
}

async function loadDriveNodes() {
  const list = $('driveList');
  const q = $('driveSearch').value.trim();
  if (state.driveLoadedSpace !== state.driveSpace && !q) {
    list.innerHTML = '<div class="empty">Loading files…</div>';
  }
  try {
    const res = await send({ type: 'DRIVE_LIST', space: state.driveSpace, query: q });
    state.driveNodes = res.nodes || [];
    state.driveLoadedSpace = state.driveSpace;
    $('driveSummary').textContent = `${state.driveNodes.length} file${state.driveNodes.length === 1 ? '' : 's'} in ${state.driveSpace}`;
    renderDriveList();
  } catch (err) {
    list.innerHTML = `<div class="empty err">${escapeHtml(err.message)}</div>`;
  }
}

function renderDriveList() {
  const list = $('driveList');
  list.innerHTML = '';
  if (!state.driveNodes.length) {
    list.innerHTML = `<div class="empty">No files found in ${escapeHtml(state.driveSpace)}.</div>`;
    return;
  }
  for (const node of state.driveNodes.slice(0, 40)) {
    const card = document.createElement('div');
    card.className = 'card';
    const fname = (node.path || '').split('/').pop() || node.path;

    const top = document.createElement('div');
    top.className = 'card-top';
    const meta = document.createElement('div');
    meta.style.minWidth = '0';
    meta.innerHTML = `
      <div class="item-title" title="${escapeHtml(node.path)}">${escapeHtml(fname)}</div>
      <div class="item-sub">${escapeHtml(node.path)} · ${formatBytes(node.size)} · ${formatAgo(node.updated_at)}</div>
    `;
    top.appendChild(meta);
    card.appendChild(top);

    const row = document.createElement('div');
    row.className = 'row';
    const addBtn = (label, fn, cls = 'sm') => {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = cls;
      b.textContent = label;
      b.onclick = fn;
      row.appendChild(b);
      return b;
    };

    addBtn('Download', async () => {
      try {
        const res = await send({ type: 'DRIVE_GET_BLOB_B64', space: state.driveSpace, path: node.path });
        triggerDownload(b64ToBlob(res.b64, res.mime || node.mime), fname);
        toast(`Downloaded ${fname}`);
      } catch (e) { toast(e.message); }
    }, 'primary sm');

    if (isImagePath(node.path, node.mime)) {
      addBtn('Preview', async () => {
        try {
          const existing = card.querySelector('.thumb-img');
          if (existing) { existing.remove(); return; }
          const cacheKey = `drive:${state.driveSpace}:${node.path}:${node.rev}`;
          let url = thumbUrls.get(cacheKey);
          if (!url) {
            const res = await send({ type: 'DRIVE_GET_BLOB_B64', space: state.driveSpace, path: node.path });
            url = URL.createObjectURL(b64ToBlob(res.b64, res.mime || node.mime));
            thumbUrls.set(cacheKey, url);
          }
          const img = document.createElement('img');
          img.className = 'thumb-img';
          img.src = url;
          img.alt = fname;
          img.onclick = () => globalThis.ChuteCompat.tabsCreate({ url });
          card.insertBefore(img, row);
        } catch (e) { toast(e.message); }
      });
    }

    addBtn('Share Link', async () => {
      try {
        const res = await send({ type: 'DRIVE_CREATE_SHARE', space: state.driveSpace, path: node.path });
        const link = res.url || (res.share && `${state.serverUrl}/s/${res.share.token}`);
        if (link) await copySecret(link, 'Share link');
      } catch (e) { toast(e.message); }
    });

    card.appendChild(row);
    list.appendChild(card);
  }
}

async function bootstrap() {
  const tabs = await globalThis.ChuteCompat.tabsQuery({ active: true, currentWindow: true });
  const tab = tabs && tabs[0];
  if (tab) {
    state.tabId = tab.id;
    state.tabUrl = tab.url || '';
    state.tabTitle = tab.title || '';
  }

  const savedPrefs = await globalThis.ChuteCompat.storageLocalGet({ lastPopupTab: 'vault' });
  const st = await send({ type: 'GET_STATE' });
  state.authenticated = Boolean(st.authenticated);
  state.unlocked = Boolean(st.unlocked);
  state.hasProfile = Boolean(st.hasProfile);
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
    $('authErrText').textContent = st.authError || 'Could not reach Chute server.';
    updateTabVisibility();
    return;
  }

  $('authErrView').classList.add('hidden');
  $('noProfileBox').classList.toggle('hidden', st.hasProfile);
  $('unlockInputWrap').classList.toggle('hidden', !st.hasProfile);

  // Pre-fetch Vault tab data if unlocked so switching tabs is instant.
  if (st.unlocked) {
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

  // Prefer Vault when the active page has matching logins or a captured save; else restore last tab.
  if (st.unlocked && (state.captured || state.matchedLogins.length > 0)) {
    state.activeTab = 'vault';
  } else if (['vault', 'drop', 'drive'].includes(savedPrefs.lastPopupTab)) {
    state.activeTab = savedPrefs.lastPopupTab;
  }
  updateTabVisibility();

  // Always warm Drop count badge in background, and populate active tab.
  if (state.activeTab === 'drop') {
    await loadDropItems();
  } else {
    loadDropItems();
  }
  if (state.activeTab === 'drive') {
    await loadDriveNodes();
  } else if (state.activeTab === 'vault' && !st.unlocked && st.hasProfile) {
    $('masterPw').focus();
  }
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
$('dropOpenWebBtn').onclick = () => globalThis.ChuteCompat.tabsCreate({ url: state.serverUrl });
$('driveOpenWebBtn').onclick = () => globalThis.ChuteCompat.tabsCreate({ url: state.serverUrl });

document.querySelectorAll('#tabBar .tab-btn').forEach((btn) => {
  btn.onclick = () => setActiveTab(btn.dataset.tab);
});

$('dropComposer').onsubmit = async (e) => {
  e.preventDefault();
  const text = $('dropInput').value.trim();
  if (!text) return;
  $('dropSendBtn').disabled = true;
  try {
    await send({ type: 'DROP_SEND_TEXT', text });
    $('dropInput').value = '';
    toast('Dropped to all devices');
    await loadDropItems();
  } catch (err) {
    toast('Drop failed: ' + err.message);
  } finally {
    $('dropSendBtn').disabled = false;
  }
};

$('dropFileBtn').onclick = () => $('dropFileInput').click();
$('dropFileInput').onchange = async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  try {
    toast(`Dropping ${file.name}…`);
    const b64 = await fileToBase64(file);
    await send({
      type: 'DROP_SEND_FILE',
      b64,
      filename: file.name,
      mime: file.type || 'application/octet-stream',
    });
    toast(`Dropped ${file.name}`);
    await loadDropItems();
  } catch (err) {
    toast('Upload failed: ' + err.message);
  } finally {
    e.target.value = '';
  }
};

$('dropRefreshBtn').onclick = () => loadDropItems().then(() => toast('Drop refreshed'));
$('dropCurUrlBtn').onclick = async () => {
  if (!state.tabUrl || !/^https?:\/\//i.test(state.tabUrl)) {
    toast('No web URL on current tab');
    return;
  }
  try {
    await send({ type: 'DROP_SEND_TEXT', text: state.tabUrl });
    toast('Dropped current tab URL');
    await loadDropItems();
  } catch (err) {
    toast(err.message);
  }
};

document.querySelectorAll('.space-pill').forEach((btn) => {
  btn.onclick = () => {
    state.driveSpace = btn.dataset.space;
    document.querySelectorAll('.space-pill').forEach((b) =>
      b.classList.toggle('active', b.dataset.space === state.driveSpace)
    );
    loadDriveNodes();
  };
});

let driveSearchTimer = null;
$('driveSearch').oninput = () => {
  clearTimeout(driveSearchTimer);
  driveSearchTimer = setTimeout(() => loadDriveNodes(), 180);
};

$('driveUploadBtn').onclick = () => $('driveFileInput').click();
$('driveFileInput').onchange = async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  try {
    toast(`Uploading ${file.name} to ${state.driveSpace}…`);
    const b64 = await fileToBase64(file);
    await send({
      type: 'DRIVE_UPLOAD_FILE',
      space: state.driveSpace,
      path: file.name,
      mime: file.type || 'application/octet-stream',
      b64,
    });
    toast(`Uploaded ${file.name} to ${state.driveSpace}`);
    await loadDriveNodes();
  } catch (err) {
    toast('Upload failed: ' + err.message);
  } finally {
    e.target.value = '';
  }
};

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
