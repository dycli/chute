// Manifest V3 Service Worker entrypoint (Chromium / Brave).
// Uses classic importScripts so compat.js, crypto.js, and background.js run
// identically here and in Manifest V2 background.scripts (Ladybird & Firefox).
importScripts('compat.js', 'crypto.js', 'background.js');
