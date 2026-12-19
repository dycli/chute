// Chute Vault Content Script
// Lean, zero-overhead form detector & SPA-compatible autofiller for Logins, 2FA/OTP, and Credit Cards.
// Never reads or transmits page DOM unless user explicitly triggers fill or submits a login form.

(() => {
  if (window.__chuteVaultInjected) return;
  window.__chuteVaultInjected = true;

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
      // Match by value, padded value, or option text (e.g. "04" vs "4" or "2028" vs "28").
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

  function findLoginFields() {
    const inputs = Array.from(document.querySelectorAll('input')).filter(isVisible);
    const password = inputs.find((i) => i.type === 'password');
    const otp = inputs.find((i) => {
      const h = fieldHints(i);
      return (
        i.autocomplete === 'one-time-code' ||
        /\b(otp|totp|2fa|mfa|verification.?code|auth.?code|passcode)\b/.test(h)
      );
    });

    // Search for username/email field near the password field (same form first, then document order before password).
    let username = null;
    const candidates = (password && password.form
      ? Array.from(password.form.querySelectorAll('input')).filter(isVisible)
      : inputs
    ).filter((i) => ['text', 'email', 'tel', ''].includes(i.type));

    username =
      candidates.find((i) => {
        const h = fieldHints(i);
        return /\b(username|email|e-mail|login|userid|user_id|account|identifier)\b/.test(h);
      }) ||
      (password
        ? candidates.filter((i) => (i.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0).pop()
        : candidates[0]) ||
      null;

    return { username, password, otp };
  }

  function findCardFields() {
    const els = Array.from(document.querySelectorAll('input, select')).filter(isVisible);
    const result = {
      name: null,
      number: null,
      exp: null,
      expMonth: null,
      expYear: null,
      cvv: null,
    };
    for (const el of els) {
      const ac = (el.autocomplete || '').toLowerCase();
      const h = fieldHints(el);
      if (!result.number && (ac === 'cc-number' || /\b(card.?num|cc.?num|cardnumber|pan)\b/.test(h))) {
        result.number = el;
      } else if (!result.cvv && (ac === 'cc-csc' || /\b(cvv|cvc|csc|security.?code|card.?code)\b/.test(h))) {
        result.cvv = el;
      } else if (!result.expMonth && (ac === 'cc-exp-month' || /\b(exp.?month|cc.?month|month)\b/.test(h))) {
        result.expMonth = el;
      } else if (!result.expYear && (ac === 'cc-exp-year' || /\b(exp.?year|cc.?year|year)\b/.test(h))) {
        result.expYear = el;
      } else if (!result.exp && (ac === 'cc-exp' || /\b(expir|mm\s*\/\s*yy|cc.?exp)\b/.test(h))) {
        result.exp = el;
      } else if (!result.name && (ac === 'cc-name' || /\b(cardholder|name.?on.?card|cc.?name)\b/.test(h))) {
        result.name = el;
      }
    }
    return result;
  }

  function showMiniToast(text) {
    const existing = document.getElementById('__chute_vault_toast');
    if (existing) existing.remove();
    const div = document.createElement('div');
    div.id = '__chute_vault_toast';
    div.textContent = text;
    Object.assign(div.style, {
      position: 'fixed',
      right: '16px',
      bottom: '16px',
      zIndex: '2147483647',
      background: '#171717',
      color: '#f5f5f5',
      border: '1px solid #333',
      borderRadius: '999px',
      padding: '7px 13px',
      font: '500 12px/1.2 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
      boxShadow: '0 8px 24px rgba(0,0,0,0.35)',
      pointerEvents: 'none',
    });
    document.body.appendChild(div);
    setTimeout(() => div.remove(), 2200);
  }

  // Listen for form submission to remember login credentials locally in session RAM for 1-click Save in popup.
  document.addEventListener(
    'submit',
    (ev) => {
      const form = ev.target;
      if (!form || form.tagName !== 'FORM') return;
      const pw = form.querySelector('input[type="password"]');
      if (!pw || !pw.value) return;
      const userEl =
        form.querySelector('input[type="email"]') ||
        form.querySelector('input[autocomplete="username"]') ||
        form.querySelector('input[type="text"]');
      try {
        const runtime = (globalThis.browser || globalThis.chrome)?.runtime;
        runtime?.sendMessage({
          type: 'CAPTURE_SUBMIT',
          username: userEl ? userEl.value.trim() : '',
          password: pw.value,
        });
      } catch (_) {}
    },
    true
  );

  const extRaw = typeof globalThis.browser !== 'undefined' ? globalThis.browser : globalThis.chrome;
  const isPromiseRuntime = typeof globalThis.browser !== 'undefined' && globalThis.browser === extRaw;
  extRaw.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    let reply = null;
    if (msg.type === 'CHUTE_FILL_LOGIN') {
      const { username, password, otp } = findLoginFields();
      let count = 0;
      if (username && msg.username) {
        if (setReactSafeValue(username, msg.username)) count++;
      }
      if (password && msg.password) {
        if (setReactSafeValue(password, msg.password)) count++;
      }
      if (otp && msg.totp) {
        if (setReactSafeValue(otp, msg.totp)) count++;
      }
      if (count > 0) showMiniToast(`Chute filled ${count} field${count > 1 ? 's' : ''}`);
      reply = { filled: count > 0, count };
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
