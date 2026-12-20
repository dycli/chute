// Chute Vault Content Script
// Lean, Shadow-DOM-isolated form detector, inline autofill (logins + live TOTP + conditional passkeys),
// seamless auto-save/update bar, and WebAuthn passkey relay.
// Zero network calls; never transmits page DOM.

(() => {
  if (window.__chuteVaultInjected) return;
  window.__chuteVaultInjected = true;

  const api = globalThis.ChuteCompat;
  const extRaw = typeof globalThis.browser !== 'undefined' ? globalThis.browser : globalThis.chrome;
  const isPromiseRuntime = typeof globalThis.browser !== 'undefined' && globalThis.browser === extRaw;

  function sendBg(msg) {
    if (api && typeof api.runtimeSendMessage === 'function') {
      return api.runtimeSendMessage(msg);
    }
    return new Promise((resolve) => {
      try {
        const ret = extRaw.runtime.sendMessage(msg, (res) => resolve(res));
        if (ret && typeof ret.then === 'function') ret.then(resolve, () => resolve(null));
      } catch (_) {
        resolve(null);
      }
    });
  }

  const nativeInputSetter = Object.getOwnPropertyDescriptor(
    window.HTMLInputElement.prototype,
    'value'
  )?.set;
  const nativeSelectSetter = Object.getOwnPropertyDescriptor(
    window.HTMLSelectElement.prototype,
    'value'
  )?.set;

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    if (style.display === 'none' || style.visibility === 'hidden' || style.opacity === '0') {
      return false;
    }
    const rect = el.getBoundingClientRect();
    return rect.width > 4 && rect.height > 4;
  }

  function setReactSafeValue(el, value) {
    if (!el || value === undefined || value === null) return false;
    const str = String(value);
    el.focus({ preventScroll: true });
    if (el.tagName === 'SELECT') {
      const opts = Array.from(el.options);
      const match = opts.find(
        (o) =>
          o.value === str ||
          o.value === String(parseInt(str, 10)) ||
          o.value === str.slice(-2) ||
          o.text.trim().toLowerCase() === str.toLowerCase()
      );
      if (match) {
        if (nativeSelectSetter) nativeSelectSetter.call(el, match.value);
        else el.value = match.value;
      } else {
        return false;
      }
    } else if (nativeInputSetter) {
      nativeInputSetter.call(el, str);
    } else {
      el.value = str;
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    el.dispatchEvent(new Event('blur', { bubbles: true }));
    return true;
  }

  function fieldHints(el) {
    return [
      el.autocomplete || '',
      el.name || '',
      el.id || '',
      el.placeholder || '',
      el.getAttribute('aria-label') || '',
      el.type || '',
    ]
      .join(' ')
      .toLowerCase();
  }

  function queryAllDeep(root, selector, out = []) {
    if (!root) return out;
    for (const el of root.querySelectorAll(selector)) out.push(el);
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot && el.id !== '__chute_ui_host') {
        queryAllDeep(el.shadowRoot, selector, out);
      }
    }
    return out;
  }

  function isOtpInput(el) {
    if (!el || el.tagName !== 'INPUT') return false;
    const h = fieldHints(el);
    const acTokens = (el.autocomplete || '').toLowerCase().split(/\s+/);
    return (
      acTokens.includes('one-time-code') ||
      /(?:^|[^a-z0-9])(otp|totp|2fa|mfa|app_otp|verification.?code|auth.?code|passcode)(?:$|[^a-z0-9])/.test(h)
    );
  }

  function isUsernameInput(el) {
    if (!el || el.tagName !== 'INPUT' || isOtpInput(el)) return false;
    if (!['text', 'email', 'tel', ''].includes(el.type)) return false;
    const h = fieldHints(el);
    if (/(?:^|[^a-z0-9])(search|query|filter|comment|message|subject|title)(?:$|[^a-z0-9])/.test(h)) {
      return false;
    }
    return (
      el.type === 'email' ||
      /(?:^|[^a-z0-9])(username|email|e-mail|login|userid|user_id|account|identifier)(?:$|[^a-z0-9])/.test(h)
    );
  }

  function findLoginFields(anchorEl = null) {
    const inputs = queryAllDeep(document, 'input').filter(isVisible);
    const formScope = anchorEl && anchorEl.form
      ? queryAllDeep(anchorEl.form, 'input').filter(isVisible)
      : null;
    const scoped = formScope && formScope.length ? formScope : inputs;

    const password = scoped.find((i) => i.type === 'password') || inputs.find((i) => i.type === 'password') || null;
    const otp = scoped.find(isOtpInput) || inputs.find(isOtpInput) || null;

    let username = null;
    const candidates = (password && password.form
      ? queryAllDeep(password.form, 'input').filter(isVisible)
      : scoped
    ).filter((i) => i !== otp && ['text', 'email', 'tel', ''].includes(i.type));

    if (anchorEl && isUsernameInput(anchorEl)) {
      username = anchorEl;
    } else {
      username =
        candidates.find(isUsernameInput) ||
        (password
          ? candidates
              .filter((i) => (i.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0)
              .pop()
          : null) ||
        null;
    }

    return { username, password, otp };
  }

  function findCardFields() {
    const els = queryAllDeep(document, 'input, select').filter(isVisible);
    const result = { name: null, number: null, exp: null, expMonth: null, expYear: null, cvv: null };
    for (const el of els) {
      const ac = (el.autocomplete || '').toLowerCase();
      const h = fieldHints(el);
      if (!result.number && (ac === 'cc-number' || /(?:^|[^a-z0-9])(card.?num|cc.?num|cardnumber|pan)(?:$|[^a-z0-9])/.test(h))) {
        result.number = el;
      } else if (!result.cvv && (ac === 'cc-csc' || /(?:^|[^a-z0-9])(cvv|cvc|csc|security.?code|card.?code)(?:$|[^a-z0-9])/.test(h))) {
        result.cvv = el;
      } else if (!result.expMonth && (ac === 'cc-exp-month' || /(?:^|[^a-z0-9])(exp.?month|cc.?month|month)(?:$|[^a-z0-9])/.test(h))) {
        result.expMonth = el;
      } else if (!result.expYear && (ac === 'cc-exp-year' || /(?:^|[^a-z0-9])(exp.?year|cc.?year|year)(?:$|[^a-z0-9])/.test(h))) {
        result.expYear = el;
      } else if (!result.exp && (ac === 'cc-exp' || /(?:^|[^a-z0-9])(expir|mm\s*\/\s*yy|cc.?exp)(?:$|[^a-z0-9])/.test(h))) {
        result.exp = el;
      } else if (!result.name && (ac === 'cc-name' || /(?:^|[^a-z0-9])(cardholder|name.?on.?card|cc.?name)(?:$|[^a-z0-9])/.test(h))) {
        result.name = el;
      }
    }
    return result;
  }

  // ---- Isolated Shadow DOM UI host (toast, inline dropdown, save/passkey floating bars) ----
  let uiShadow = null;
  function ensureUiShadow() {
    if (uiShadow && document.getElementById('__chute_ui_host')) return uiShadow;
    const host = document.createElement('div');
    host.id = '__chute_ui_host';
    host.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
    uiShadow = host.attachShadow({ mode: 'open' });
    uiShadow.innerHTML = `<style>
      :host { all: initial; font-family: -apple-system, BlinkMacSystemFont, "Inter", "SF Pro Text", "Segoe UI", Roboto, sans-serif; -webkit-font-smoothing: antialiased; }
      * { box-sizing: border-box; }
      .toast {
        position: fixed; right: 16px; bottom: 16px; pointer-events: none;
        background: rgba(19, 21, 24, 0.94); color: #f3f4f6; border: 1px solid rgba(255,255,255,0.12);
        backdrop-filter: blur(16px); -webkit-backdrop-filter: blur(16px);
        border-radius: 999px; padding: 8px 15px; font-size: 12.5px; font-weight: 550;
        box-shadow: 0 12px 32px rgba(0,0,0,0.45);
      }
      .dropdown {
        position: fixed; pointer-events: auto; min-width: 248px; max-width: 348px;
        background: rgba(19, 21, 24, 0.96); color: #f3f4f6; border: 1px solid rgba(255,255,255,0.11);
        backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px);
        border-radius: 11px; padding: 5px; box-shadow: 0 16px 40px rgba(0,0,0,0.52);
        font-size: 13px;
      }
      .dd-head {
        display: flex; align-items: center; justify-content: space-between;
        padding: 5px 9px 6px; font-size: 10.5px; color: #8c93a0; font-weight: 650;
        letter-spacing: 0.05em; text-transform: uppercase;
      }
      .dd-row {
        display: flex; align-items: center; justify-content: space-between; gap: 8px;
        width: 100%; text-align: left; background: transparent; border: none;
        color: #f3f4f6; padding: 7.5px 9px; border-radius: 8px; cursor: pointer;
        font: inherit; transition: background 0.1s ease;
      }
      .dd-row:hover { background: rgba(255,255,255,0.07); }
      .dd-main { min-width: 0; flex: 1; }
      .dd-title { font-weight: 600; font-size: 12.5px; letter-spacing: -0.01em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .dd-sub { font-size: 11.5px; color: #959ba8; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
      .pill {
        font-size: 10px; font-weight: 650; padding: 2px 7px; border-radius: 999px;
        background: rgba(214, 130, 75, 0.14); color: #e2925c; border: 1px solid rgba(214, 130, 75, 0.28); white-space: nowrap;
      }
      .pill.otp { color: #34d399; border-color: rgba(52, 211, 153, 0.28); background: rgba(52, 211, 153, 0.12); font-family: "JetBrains Mono", ui-monospace, monospace; font-variant-numeric: tabular-nums; }
      .bar {
        position: fixed; top: 14px; right: 14px; pointer-events: auto;
        width: 348px; max-width: calc(100vw - 28px);
        background: rgba(19, 21, 24, 0.96); color: #f3f4f6; border: 1px solid rgba(255,255,255,0.12);
        backdrop-filter: blur(18px); -webkit-backdrop-filter: blur(18px);
        border-radius: 12px; padding: 13px 15px; box-shadow: 0 18px 44px rgba(0,0,0,0.55);
        font-size: 13px; display: flex; flex-direction: column; gap: 9px;
      }
      .bar-title { font-weight: 650; font-size: 13.5px; letter-spacing: -0.01em; color: #f3f4f6; }
      .bar-sub { font-size: 12px; color: #9fa5b2; word-break: break-word; }
      .bar-actions { display: flex; gap: 7px; justify-content: flex-end; flex-wrap: wrap; }
      .btn {
        border: 1px solid rgba(255,255,255,0.13); background: rgba(255,255,255,0.05); color: #f3f4f6;
        border-radius: 8px; padding: 6px 11px; font-size: 12px; font-weight: 550;
        cursor: pointer; font-family: inherit; transition: background 0.12s ease;
      }
      .btn:hover { background: rgba(255,255,255,0.10); }
      .btn.primary { background: #d6824b; border-color: transparent; color: #0b0c0e; font-weight: 650; }
      .btn.primary:hover { background: #e2925c; }
    </style><div id="root"></div>`;
    (document.body || document.documentElement).appendChild(host);
    return uiShadow;
  }

  let toastTimer = null;
  function showMiniToast(text) {
    const sh = ensureUiShadow();
    const root = sh.getElementById('root');
    const old = sh.getElementById('chute-toast');
    if (old) old.remove();
    const div = document.createElement('div');
    div.id = 'chute-toast';
    div.className = 'toast';
    div.textContent = text;
    root.appendChild(div);
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => div.remove(), 2600);
  }

  // ---- Conditional WebAuthn state (for inline passkey dropdown on username focus) ----
  let conditionalPasskeyReq = null; // { reqId, payload, passkeys }

  // ---- Inline autofill dropdown ----
  let activeDropdownInput = null;
  let dropdownEl = null;

  function hideDropdown() {
    if (dropdownEl) {
      dropdownEl.remove();
      dropdownEl = null;
    }
    activeDropdownInput = null;
  }

  function applyLoginValues(anchorEl, { username, password, totp }) {
    const fields = findLoginFields(anchorEl);
    let count = 0;
    const onlyOtp = anchorEl && isOtpInput(anchorEl) && !fields.password;
    if (!onlyOtp) {
      if (fields.username && username && setReactSafeValue(fields.username, username)) count++;
      if (fields.password && password && setReactSafeValue(fields.password, password)) count++;
    }
    let filledOtp = false;
    if (fields.otp && totp && setReactSafeValue(fields.otp, totp)) {
      count++;
      filledOtp = true;
    }
    if (totp && !filledOtp && count > 0) {
      navigator.clipboard?.writeText(totp).catch(() => {});
      showMiniToast(`Chute filled login · 2FA (${totp}) copied`);
    } else if (count > 0) {
      showMiniToast(filledOtp && onlyOtp ? `Chute filled 2FA (${totp})` : `Chute filled ${count} field${count > 1 ? 's' : ''}`);
    }
    return { filled: count > 0, count };
  }

  async function showInlineDropdownForInput(el) {
    if (!el || !isVisible(el)) return;
    const isPw = el.type === 'password';
    const isOtp = isOtpInput(el);
    const isUser = isUsernameInput(el);
    if (!isPw && !isOtp && !isUser) return;

    const resp = await sendBg({ type: 'GET_PAGE_MATCHES', url: location.href }).catch(() => null);
    if (!resp || !resp.ok || !resp.unlocked) return;

    const logins = (resp.logins || []).filter((l) => (isOtp ? l.hasTotp : true));
    const condPasskeys =
      !isOtp && conditionalPasskeyReq && Array.isArray(conditionalPasskeyReq.passkeys)
        ? conditionalPasskeyReq.passkeys
        : [];
    if (!logins.length && !condPasskeys.length) return;

    hideDropdown();
    activeDropdownInput = el;
    const rect = el.getBoundingClientRect();
    const sh = ensureUiShadow();
    const root = sh.getElementById('root');
    const box = document.createElement('div');
    box.className = 'dropdown';
    const top = Math.min(window.innerHeight - 16, rect.bottom + 4);
    const left = Math.max(8, Math.min(window.innerWidth - 260, rect.left));
    box.style.top = `${top}px`;
    box.style.left = `${left}px`;
    box.style.width = `${Math.max(240, Math.min(340, rect.width))}px`;

    const head = document.createElement('div');
    head.className = 'dd-head';
    head.textContent = isOtp ? 'Chute 2FA' : 'Chute Vault';
    box.appendChild(head);

    for (const pk of condPasskeys) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'dd-row';
      btn.innerHTML = `<div class="dd-main"><div class="dd-title"></div><div class="dd-sub"></div></div><span class="pill">Passkey</span>`;
      btn.querySelector('.dd-title').textContent = pk.user_name || pk.title || pk.rp_id;
      btn.querySelector('.dd-sub').textContent = `Sign in with passkey · ${pk.rp_id}`;
      btn.addEventListener('mousedown', (e) => e.preventDefault());
      btn.onclick = async () => {
        const req = conditionalPasskeyReq;
        conditionalPasskeyReq = null;
        hideDropdown();
        if (!req) return;
        const signed = await sendBg({
          type: 'PASSKEY_SIGN',
          itemId: pk.id,
          rpId: req.payload.rpId,
          origin: req.payload.origin,
          challengeB64Url: req.payload.challengeB64Url,
          crossOrigin: req.payload.crossOrigin,
        }).catch(() => null);
        if (signed && signed.ok && signed.credential) {
          showMiniToast(`Signed in with Chute passkey (${pk.user_name || pk.rp_id})`);
          window.postMessage({ __chutePasskeyResp: true, reqId: req.reqId, credential: signed.credential }, '*');
        } else {
          window.postMessage({ __chutePasskeyResp: true, reqId: req.reqId, fallback: true }, '*');
        }
      };
      box.appendChild(btn);
    }

    for (const item of logins) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'dd-row';
      btn.innerHTML = `<div class="dd-main"><div class="dd-title"></div><div class="dd-sub"></div></div>`;
      btn.querySelector('.dd-title').textContent = item.title;
      btn.querySelector('.dd-sub').textContent = item.username || '(no username)';
      if (item.hasTotp && item.totpFormatted) {
        const pill = document.createElement('span');
        pill.className = 'pill otp';
        pill.textContent = `${item.totpFormatted}`;
        btn.appendChild(pill);
      }
      btn.addEventListener('mousedown', (e) => e.preventDefault());
      btn.onclick = async () => {
        hideDropdown();
        const creds = await sendBg({ type: 'FILL_PAGE_LOGIN', itemId: item.id }).catch(() => null);
        if (creds && creds.ok) {
          applyLoginValues(el, creds);
        }
      };
      box.appendChild(btn);
    }

    root.appendChild(box);
    dropdownEl = box;
  }

  document.addEventListener(
    'focusin',
    (ev) => {
      const target = ev.composedPath ? ev.composedPath()[0] : ev.target;
      if (target && target.tagName === 'INPUT') {
        showInlineDropdownForInput(target);
      }
    },
    true
  );

  document.addEventListener(
    'click',
    (ev) => {
      const target = ev.composedPath ? ev.composedPath()[0] : ev.target;
      if (target && target.tagName === 'INPUT' && target !== activeDropdownInput) {
        showInlineDropdownForInput(target);
      }
    },
    true
  );

  // If the page already autofocused a login/OTP input (e.g. GitHub's #login_field),
  // surface matching Chute credentials immediately without requiring a blur/refocus.
  if (document.activeElement && document.activeElement.tagName === 'INPUT') {
    showInlineDropdownForInput(document.activeElement);
  }

  document.addEventListener(
    'mousedown',
    (ev) => {
      if (!dropdownEl) return;
      const path = ev.composedPath ? ev.composedPath() : [ev.target];
      if (!path.includes(dropdownEl) && !path.includes(activeDropdownInput)) {
        hideDropdown();
      }
    },
    true
  );

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape') hideDropdown();
  });

  // ---- Floating top-right Save/Update & Passkey prompt bar ----
  let activeBarEl = null;
  function clearBar() {
    if (activeBarEl) {
      activeBarEl.remove();
      activeBarEl = null;
    }
  }

  function showSavePromptBar(info) {
    clearBar();
    const sh = ensureUiShadow();
    const root = sh.getElementById('root');
    const bar = document.createElement('div');
    bar.className = 'bar';
    bar.setAttribute('data-chute-bar', 'save-login');
    const isUpdate = info.action === 'update';

    const title = document.createElement('div');
    title.className = 'bar-title';
    title.textContent = isUpdate
      ? `Update password for ${info.domain || info.title}?`
      : `Save login for ${info.domain || info.title}?`;

    const sub = document.createElement('div');
    sub.className = 'bar-sub';
    sub.textContent = info.username ? `Account: ${info.username}` : info.url;

    const actions = document.createElement('div');
    actions.className = 'bar-actions';

    const dismissBtn = document.createElement('button');
    dismissBtn.type = 'button';
    dismissBtn.className = 'btn';
    dismissBtn.textContent = 'Not now';
    dismissBtn.onclick = async () => {
      clearBar();
      await sendBg({ type: 'CLEAR_CAPTURED_LOGIN' }).catch(() => {});
    };

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'btn primary';
    saveBtn.textContent = isUpdate ? 'Update in Chute' : 'Save to Chute';
    saveBtn.onclick = async () => {
      saveBtn.disabled = true;
      const res = await sendBg({ type: 'SAVE_PENDING_LOGIN' }).catch(() => null);
      clearBar();
      if (res && res.ok) {
        showMiniToast(isUpdate ? 'Updated password in Chute Vault' : 'Saved login to Chute Vault');
      } else {
        showMiniToast('Save failed: ' + ((res && res.error) || 'Vault locked'));
      }
    };

    actions.appendChild(dismissBtn);
    actions.appendChild(saveBtn);
    bar.appendChild(title);
    bar.appendChild(sub);
    bar.appendChild(actions);
    root.appendChild(bar);
    activeBarEl = bar;
  }

  function showPasskeyCreateBar(reqId, payload) {
    clearBar();
    const sh = ensureUiShadow();
    const root = sh.getElementById('root');
    const bar = document.createElement('div');
    bar.className = 'bar';
    bar.setAttribute('data-chute-bar', 'passkey-create');

    const title = document.createElement('div');
    title.className = 'bar-title';
    title.textContent = `Save passkey for ${payload.rpId}?`;

    const sub = document.createElement('div');
    sub.className = 'bar-sub';
    sub.textContent = payload.userName
      ? `${payload.userName} · Zero-knowledge synced passkey`
      : 'Zero-knowledge synced passkey in Chute Vault';

    const actions = document.createElement('div');
    actions.className = 'bar-actions';

    const osBtn = document.createElement('button');
    osBtn.type = 'button';
    osBtn.className = 'btn';
    osBtn.textContent = 'Use Browser/OS';
    osBtn.onclick = () => {
      clearBar();
      window.postMessage({ __chutePasskeyResp: true, reqId, fallback: true }, '*');
    };

    const saveBtn = document.createElement('button');
    saveBtn.type = 'button';
    saveBtn.className = 'btn primary';
    saveBtn.textContent = 'Save Passkey';
    saveBtn.onclick = async () => {
      saveBtn.disabled = true;
      const res = await sendBg({ type: 'PASSKEY_CREATE', ...payload }).catch(() => null);
      clearBar();
      if (res && res.ok && res.credential) {
        showMiniToast(`Saved passkey for ${payload.rpId}`);
        window.postMessage({ __chutePasskeyResp: true, reqId, credential: res.credential }, '*');
      } else {
        showMiniToast('Passkey error: ' + ((res && res.error) || 'failed'));
        window.postMessage({ __chutePasskeyResp: true, reqId, fallback: true }, '*');
      }
    };

    actions.appendChild(osBtn);
    actions.appendChild(saveBtn);
    bar.appendChild(title);
    bar.appendChild(sub);
    bar.appendChild(actions);
    root.appendChild(bar);
    activeBarEl = bar;
  }

  function showPasskeyGetBar(reqId, payload, passkeys) {
    clearBar();
    const sh = ensureUiShadow();
    const root = sh.getElementById('root');
    const bar = document.createElement('div');
    bar.className = 'bar';
    bar.setAttribute('data-chute-bar', 'passkey-get');

    const title = document.createElement('div');
    title.className = 'bar-title';
    title.textContent = `Sign in to ${payload.rpId} with Chute`;

    bar.appendChild(title);
    for (const pk of passkeys.slice(0, 4)) {
      const row = document.createElement('button');
      row.type = 'button';
      row.className = 'dd-row';
      row.style.background = '#1c1c24';
      row.style.border = '1px solid #2e2e3a';
      row.innerHTML = `<div class="dd-main"><div class="dd-title"></div><div class="dd-sub"></div></div><span class="pill">Sign In</span>`;
      row.querySelector('.dd-title').textContent = pk.user_name || pk.title || pk.rp_id;
      row.querySelector('.dd-sub').textContent = pk.rp_id;
      row.onclick = async () => {
        row.disabled = true;
        const res = await sendBg({
          type: 'PASSKEY_SIGN',
          itemId: pk.id,
          rpId: payload.rpId,
          origin: payload.origin,
          challengeB64Url: payload.challengeB64Url,
          crossOrigin: payload.crossOrigin,
        }).catch(() => null);
        clearBar();
        if (res && res.ok && res.credential) {
          showMiniToast(`Signed in with Chute passkey`);
          window.postMessage({ __chutePasskeyResp: true, reqId, credential: res.credential }, '*');
        } else {
          showMiniToast('Passkey sign failed');
          window.postMessage({ __chutePasskeyResp: true, reqId, fallback: true }, '*');
        }
      };
      bar.appendChild(row);
    }

    const actions = document.createElement('div');
    actions.className = 'bar-actions';
    const osBtn = document.createElement('button');
    osBtn.type = 'button';
    osBtn.className = 'btn';
    osBtn.textContent = 'Use Browser/OS';
    osBtn.onclick = () => {
      clearBar();
      window.postMessage({ __chutePasskeyResp: true, reqId, fallback: true }, '*');
    };
    actions.appendChild(osBtn);
    bar.appendChild(actions);
    root.appendChild(bar);
    activeBarEl = bar;
  }

  // ---- WebAuthn bridge relay (between MAIN-world passkey-bridge.js and background.js) ----
  window.addEventListener('message', async (ev) => {
    if (ev.source !== window || !ev.data || ev.data.__chutePasskeyReq !== true) return;
    const { reqId, action, payload } = ev.data;
    if (action === 'cancel') {
      if (conditionalPasskeyReq && conditionalPasskeyReq.reqId === reqId) {
        conditionalPasskeyReq = null;
      }
      clearBar();
      return;
    }

    if (action === 'create') {
      const check = await sendBg({
        type: 'PASSKEY_CHECK_CREATE',
        origin: payload.origin,
        rpId: payload.rpId,
        excludeCredentialIds: payload.excludeCredentialIds || [],
      }).catch(() => null);
      if (!check || !check.ok) {
        if (check && check.errorName) {
          window.postMessage({ __chutePasskeyResp: true, reqId, errorName: check.errorName, error: check.error }, '*');
        } else {
          window.postMessage({ __chutePasskeyResp: true, reqId, fallback: true }, '*');
        }
        return;
      }
      if (!check.unlocked) {
        window.postMessage({ __chutePasskeyResp: true, reqId, fallback: true }, '*');
        return;
      }
      if (check.excluded) {
        window.postMessage({
          __chutePasskeyResp: true,
          reqId,
          errorName: 'InvalidStateError',
          error: 'A passkey for this account already exists in Chute Vault.',
        }, '*');
        return;
      }
      showPasskeyCreateBar(reqId, payload);
      return;
    }

    if (action === 'get') {
      const res = await sendBg({
        type: 'PASSKEY_GET_MATCHES',
        origin: payload.origin,
        rpId: payload.rpId,
        allowCredentialIds: payload.allowCredentialIds || [],
      }).catch(() => null);
      if (!res || !res.ok || !res.unlocked || !(res.passkeys && res.passkeys.length)) {
        if (payload.mediation === 'conditional') {
          // Leave conditional mediation silent; let native browser handle if needed.
          window.postMessage({ __chutePasskeyResp: true, reqId, fallback: true }, '*');
        } else {
          window.postMessage({ __chutePasskeyResp: true, reqId, fallback: true }, '*');
        }
        return;
      }
      if (payload.mediation === 'conditional') {
        conditionalPasskeyReq = { reqId, payload, passkeys: res.passkeys };
        if (activeDropdownInput && isVisible(activeDropdownInput)) {
          showInlineDropdownForInput(activeDropdownInput);
        }
        return;
      }
      showPasskeyGetBar(reqId, payload, res.passkeys);
    }
  });

  // ---- Seamless login capture (native submit + SPA button click + Enter in password input) ----
  let lastCaptureSig = '';
  let lastCaptureTs = 0;

  async function captureCredentialsFromScope(scopeEl) {
    const inputs = scopeEl ? queryAllDeep(scopeEl, 'input') : queryAllDeep(document, 'input');
    const pw = inputs.find((i) => i.type === 'password' && i.value);
    if (!pw || !pw.value) return;
    const allForUser = pw.form ? queryAllDeep(pw.form, 'input') : inputs;
    const userEl =
      allForUser.find((i) => i.type === 'email' && i.value) ||
      allForUser.find((i) => (i.autocomplete || '').toLowerCase().split(/\s+/).includes('username') && i.value) ||
      allForUser.find((i) => isUsernameInput(i) && i.value) ||
      allForUser.find((i) => i.type === 'text' && !isOtpInput(i) && i.value);
    const username = userEl ? userEl.value.trim() : '';
    const password = pw.value;
    const sig = `${username}\0${password}`;
    if (sig === lastCaptureSig && Date.now() - lastCaptureTs < 2500) return;
    lastCaptureSig = sig;
    lastCaptureTs = Date.now();

    const resp = await sendBg({ type: 'CAPTURE_SUBMIT', username, password }).catch(() => null);
    if (resp && resp.ok && resp.shouldPrompt && resp.captured) {
      showSavePromptBar(resp.captured);
    }
  }

  document.addEventListener(
    'submit',
    (ev) => {
      if (ev.target && ev.target.tagName === 'FORM') {
        captureCredentialsFromScope(ev.target);
      }
    },
    true
  );

  document.addEventListener(
    'click',
    (ev) => {
      const btn = ev.target && ev.target.closest && ev.target.closest('button, input[type="submit"]');
      if (!btn) return;
      const scope = btn.form || document;
      captureCredentialsFromScope(scope);
    },
    true
  );

  document.addEventListener(
    'keydown',
    (ev) => {
      if (ev.key === 'Enter' && ev.target && ev.target.tagName === 'INPUT' && ev.target.type === 'password') {
        captureCredentialsFromScope(ev.target.form || document);
      }
    },
    true
  );

  // Fallback for sites that call form.submit() programmatically (which bypasses the DOM submit event).
  window.addEventListener('pagehide', () => {
    captureCredentialsFromScope(document);
  });

  // If the previous page redirected right after login submit, still offer to save/update!
  sendBg({ type: 'GET_PENDING_SAVE' })
    .then((res) => {
      if (res && res.ok && res.pending) showSavePromptBar(res.pending);
    })
    .catch(() => {});

  // ---- Background -> Content messages ----
  extRaw.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    let reply = null;
    if (msg.type === 'CHUTE_FILL_LOGIN') {
      hideDropdown();
      reply = applyLoginValues(document.activeElement, {
        username: msg.username || '',
        password: msg.password || '',
        totp: msg.totp || '',
      });
    } else if (msg.type === 'CHUTE_FILL_CARD') {
      const f = findCardFields();
      let count = 0;
      if (f.name && msg.cardholder && setReactSafeValue(f.name, msg.cardholder)) count++;
      if (f.number && msg.number && setReactSafeValue(f.number, msg.number)) count++;
      if (f.expMonth && msg.exp_month && setReactSafeValue(f.expMonth, msg.exp_month)) count++;
      if (f.expYear && msg.exp_year && setReactSafeValue(f.expYear, msg.exp_year)) count++;
      if (f.exp && msg.exp_month && msg.exp_year) {
        const yy = String(msg.exp_year).slice(-2);
        const mm = String(msg.exp_month).padStart(2, '0');
        if (setReactSafeValue(f.exp, `${mm}/${yy}`)) count++;
      }
      if (f.cvv && msg.cvv && setReactSafeValue(f.cvv, msg.cvv)) count++;
      if (count > 0) showMiniToast(`Chute filled card (${count} fields)`);
      reply = { filled: count > 0, count };
    } else if (msg.type === 'CHUTE_INSERT_GENERATED') {
      const active = document.activeElement;
      if (active && active.tagName === 'INPUT' && isVisible(active)) {
        setReactSafeValue(active, msg.password);
        showMiniToast('Inserted generated password');
      } else {
        navigator.clipboard?.writeText(msg.password).catch(() => {});
        showMiniToast('Copied generated password');
      }
      reply = { ok: true };
    } else if (msg.type === 'CHUTE_INSERT_TEXT') {
      const text = String(msg.text || '');
      const active = document.activeElement;
      let inserted = false;
      if (active && (active.tagName === 'INPUT' || active.tagName === 'TEXTAREA') && isVisible(active) && !active.readOnly && !active.disabled) {
        const start = typeof active.selectionStart === 'number' ? active.selectionStart : active.value.length;
        const end = typeof active.selectionEnd === 'number' ? active.selectionEnd : active.value.length;
        const nextVal = active.value.slice(0, start) + text + active.value.slice(end);
        inserted = setReactSafeValue(active, nextVal);
        try { active.setSelectionRange(start + text.length, start + text.length); } catch (_) {}
      } else if (active && active.isContentEditable) {
        try {
          inserted = document.execCommand('insertText', false, text);
        } catch (_) {}
      }
      if (inserted) {
        showMiniToast(msg.toast || 'Pasted from Chute Drop');
      } else {
        navigator.clipboard?.writeText(text).catch(() => {});
        showMiniToast(msg.fallbackToast || 'Copied from Chute Drop');
      }
      reply = { ok: true, inserted };
    } else if (msg.type === 'CHUTE_COPY_AND_TOAST') {
      const text = String(msg.text || '');
      navigator.clipboard?.writeText(text).catch(() => {});
      if (msg.toast) showMiniToast(msg.toast);
      reply = { ok: true };
    } else if (msg.type === 'CHUTE_TOAST') {
      if (msg.toast) showMiniToast(msg.toast);
      reply = { ok: true };
    } else if (msg.type === 'CHUTE_PROBE_PAGE') {
      const login = findLoginFields();
      const card = findCardFields();
      reply = {
        hasLogin: Boolean(login.password || login.username || login.otp),
        hasCard: Boolean(card.number || card.cvv),
      };
    }
    if (reply === null) return;
    if (isPromiseRuntime) return Promise.resolve(reply);
    sendResponse(reply);
    return true;
  });
})();
