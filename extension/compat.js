// Cross-browser WebExtension compatibility shim for:
// - Brave / Chrome (Manifest V3, chrome.*)
// - Firefox / LibreWolf / Zen (Manifest V2, browser.*)
// - Ladybird 2026.51+ (Manifest V2 background.scripts, partial WebExtension API surface)

(() => {
  const raw = typeof globalThis.browser !== 'undefined' ? globalThis.browser : globalThis.chrome;
  if (!raw) return;

  function call(obj, method, ...args) {
    if (!obj || typeof obj[method] !== 'function') {
      return Promise.resolve(undefined);
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (val, err) => {
        if (settled) return;
        settled = true;
        if (err) reject(err);
        else resolve(val);
      };
      try {
        // Firefox/Ladybird browser.* returns a Promise when called without a callback;
        // Chrome MV3 also returns a Promise for most APIs, and supports callbacks everywhere.
        const ret = obj[method](...args, (res) => {
          const le = raw.runtime && raw.runtime.lastError;
          if (le) done(null, new Error(le.message || String(le)));
          else done(res, null);
        });
        if (ret && typeof ret.then === 'function') {
          ret.then((v) => done(v, null), (e) => done(null, e));
        }
      } catch (err) {
        // Some strict browser.* implementations throw if an extra callback arg is passed.
        try {
          const ret2 = obj[method](...args);
          if (ret2 && typeof ret2.then === 'function') {
            ret2.then((v) => done(v, null), (e) => done(null, e));
          } else {
            done(ret2, null);
          }
        } catch (err2) {
          done(null, err2);
        }
      }
    });
  }

  const hasSessionStorage = Boolean(raw.storage && raw.storage.session && typeof raw.storage.session.get === 'function');
  const hasLocalStorage = Boolean(raw.storage && raw.storage.local && typeof raw.storage.local.get === 'function');
  const actionApi = raw.action || raw.browserAction || null;

  globalThis.ChuteCompat = {
    raw,
    hasSessionStorage,
    hasLocalStorage,
    hasAlarms: Boolean(raw.alarms && typeof raw.alarms.create === 'function'),
    hasCommands: Boolean(raw.commands && raw.commands.onCommand && typeof raw.commands.onCommand.addListener === 'function'),
    hasContextMenus: Boolean(raw.contextMenus && typeof raw.contextMenus.create === 'function'),
    action: actionApi,

    storageLocalGet(defaults) {
      if (!hasLocalStorage) return Promise.resolve({ ...defaults });
      return call(raw.storage.local, 'get', defaults).then((r) => ({ ...defaults, ...(r || {}) }));
    },
    storageLocalSet(items) {
      if (!hasLocalStorage) return Promise.resolve();
      return call(raw.storage.local, 'set', items);
    },

    storageSessionGet(keys) {
      if (!hasSessionStorage) return Promise.resolve({});
      return call(raw.storage.session, 'get', keys).then((r) => r || {});
    },
    storageSessionSet(items) {
      if (!hasSessionStorage) return Promise.resolve();
      return call(raw.storage.session, 'set', items);
    },
    storageSessionRemove(keys) {
      if (!hasSessionStorage) return Promise.resolve();
      return call(raw.storage.session, 'remove', keys);
    },
    storageSessionClear() {
      if (!hasSessionStorage) return Promise.resolve();
      return call(raw.storage.session, 'clear');
    },

    tabsQuery(queryInfo) {
      return call(raw.tabs, 'query', queryInfo).then((r) => r || []);
    },
    tabsSendMessage(tabId, msg) {
      return call(raw.tabs, 'sendMessage', tabId, msg);
    },
    tabsCreate(opts) {
      return call(raw.tabs, 'create', opts);
    },

    runtimeSendMessage(msg) {
      return call(raw.runtime, 'sendMessage', msg);
    },

    setBadge(text, color) {
      if (!actionApi) return Promise.resolve();
      const tasks = [];
      if (typeof actionApi.setBadgeText === 'function') {
        tasks.push(call(actionApi, 'setBadgeText', { text }).catch(() => {}));
      }
      if (color && typeof actionApi.setBadgeBackgroundColor === 'function') {
        tasks.push(call(actionApi, 'setBadgeBackgroundColor', { color }).catch(() => {}));
      }
      return Promise.all(tasks);
    },

    openPopup() {
      if (!actionApi || typeof actionApi.openPopup !== 'function') return Promise.resolve();
      return call(actionApi, 'openPopup').catch(() => {});
    },
  };
})();
