// MV2 (Firefox / Ladybird) document_start injector for MAIN-world passkey-bridge.js.
(() => {
  try {
    const ext = typeof globalThis.browser !== 'undefined' ? globalThis.browser : globalThis.chrome;
    if (!ext || !ext.runtime || !ext.runtime.getURL) return;
    const s = document.createElement('script');
    s.src = ext.runtime.getURL('passkey-bridge.js');
    s.async = false;
    (document.head || document.documentElement).appendChild(s);
    s.onload = () => s.remove();
  } catch (_) {}
})();
