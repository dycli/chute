#!/usr/bin/env node
// Pure-Node zero-dependency CRX3 signer + self-hosted update manifest generator
// for Chute Vault (Chromium/Brave update.xml + Firefox/Ladybird updates.json + version.json).
//
// Usage: node pack_crx3.mjs <zipPath> <xpiPath> <version> <outDir> [keyPemPath] [baseUrl]

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const [zipPath, xpiPath, version, outDir, keyPemArg, baseUrlArg] = process.argv.slice(2);
if (!zipPath || !xpiPath || !version || !outDir) {
  console.error('Usage: pack_crx3.mjs <zipPath> <xpiPath> <version> <outDir> [keyPemPath] [baseUrl]');
  process.exit(1);
}

const baseUrl = (baseUrlArg || 'https://chute.su.is/extension').replace(/\/+$/, '');
const defaultKeyDir = process.env.CHUTE_EXT_KEYS || path.join(process.env.XDG_DATA_HOME || path.join(process.env.HOME || '.', '.local/share'), 'chute-extension');
const keyPath = keyPemArg || path.join(defaultKeyDir, 'chute-vault.pem');

// Load or generate persistent RSA-2048 signing key (determines permanent Chromium Extension ID).
let privateKey;
if (fs.existsSync(keyPath)) {
  privateKey = crypto.createPrivateKey(fs.readFileSync(keyPath, 'utf8'));
} else {
  fs.mkdirSync(path.dirname(keyPath), { recursive: true, mode: 0o700 });
  const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  fs.writeFileSync(keyPath, pem, { mode: 0o600 });
  privateKey = kp.privateKey;
  console.error(`generated new persistent CRX3 signing key at ${keyPath}`);
}

const publicKeyDer = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
const crxIdBytes = crypto.createHash('sha256').update(publicKeyDer).digest().subarray(0, 16);

// Chromium Extension ID: 16 bytes -> 32 lowercase letters 'a'..'p'
let extId = '';
for (const b of crxIdBytes) {
  extId += String.fromCharCode(97 + ((b >> 4) & 0x0f));
  extId += String.fromCharCode(97 + (b & 0x0f));
}

// Minimal Protobuf encoder for CRX3 CrxFileHeader / AsymmetricKeyProof / SignedData
function encodeVarint(n) {
  const bytes = [];
  let v = BigInt(n);
  while (v >= 0x80n) {
    bytes.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  bytes.push(Number(v));
  return Buffer.from(bytes);
}

function encodeBytesField(fieldNum, buf) {
  const tag = encodeVarint((fieldNum << 3) | 2);
  const len = encodeVarint(buf.length);
  return Buffer.concat([tag, len, buf]);
}

const zipBytes = fs.readFileSync(zipPath);

// SignedData { bytes crx_id = 1; }
const signedHeaderData = encodeBytesField(1, crxIdBytes);

// CRX3 signature input: "CRX3 SignedData\x00" + uint32le(len) + signedHeaderData + zipBytes
const prefix = Buffer.from('CRX3 SignedData\0', 'ascii');
const lenBuf = Buffer.alloc(4);
lenBuf.writeUInt32LE(signedHeaderData.length, 0);

const signer = crypto.createSign('RSA-SHA256');
signer.update(prefix);
signer.update(lenBuf);
signer.update(signedHeaderData);
signer.update(zipBytes);
const signature = signer.sign(privateKey);

// Verify our own signature before writing
const verifier = crypto.createVerify('RSA-SHA256');
verifier.update(prefix);
verifier.update(lenBuf);
verifier.update(signedHeaderData);
verifier.update(zipBytes);
if (!verifier.verify(crypto.createPublicKey(privateKey), signature)) {
  throw new Error('CRX3 self-verification failed');
}

// AsymmetricKeyProof { bytes public_key = 1; bytes signature = 2; }
const keyProof = Buffer.concat([
  encodeBytesField(1, publicKeyDer),
  encodeBytesField(2, signature),
]);

// CrxFileHeader { repeated AsymmetricKeyProof sha256_with_rsa = 2; bytes signed_header_data = 10000; }
const headerProto = Buffer.concat([
  encodeBytesField(2, keyProof),
  encodeBytesField(10000, signedHeaderData),
]);

const crxPreamble = Buffer.alloc(12);
crxPreamble.write('Cr24', 0, 'ascii');
crxPreamble.writeUInt32LE(3, 4);
crxPreamble.writeUInt32LE(headerProto.length, 8);

const crxBytes = Buffer.concat([crxPreamble, headerProto, zipBytes]);

fs.mkdirSync(outDir, { recursive: true });
const crxVersioned = `chute-vault-${version}.crx`;
const xpiVersioned = `chute-vault-${version}.xpi`;
const crxOut = path.join(outDir, 'chute-vault.crx');
const crxVerOut = path.join(outDir, crxVersioned);
const xpiVerOut = path.join(outDir, xpiVersioned);
fs.writeFileSync(crxOut, crxBytes);
fs.writeFileSync(crxVerOut, crxBytes);
fs.copyFileSync(xpiPath, xpiVerOut);

// Chromium/Brave Omaha update manifest (update.xml)
const updateXml = `<?xml version='1.0' encoding='UTF-8'?>
<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>
  <app appid='${extId}'>
    <updatecheck codebase='${baseUrl}/${crxVersioned}' version='${version}' />
  </app>
</gupdate>
`;
fs.writeFileSync(path.join(outDir, 'update.xml'), updateXml);

// Firefox / Zen / LibreWolf / Ladybird self-hosted update manifest (updates.json)
const updatesJson = {
  addons: {
    'chute-vault@su.is': {
      updates: [
        {
          version,
          update_link: `${baseUrl}/${xpiVersioned}`,
        },
      ],
    },
  },
};
fs.writeFileSync(path.join(outDir, 'updates.json'), JSON.stringify(updatesJson, null, 2) + '\n');

// Lightweight version.json for in-popup update badge
const versionJson = {
  version,
  extension_id: extId,
  crx_url: `${baseUrl}/${crxVersioned}`,
  xpi_url: `${baseUrl}/${xpiVersioned}`,
  zip_url: `${baseUrl}/chute-vault-chromium.zip`,
  update_xml_url: `${baseUrl}/update.xml`,
  updated_at: Math.floor(Date.now() / 1000),
};
fs.writeFileSync(path.join(outDir, 'version.json'), JSON.stringify(versionJson, null, 2) + '\n');
fs.writeFileSync(path.join(outDir, 'extension-id.txt'), extId + '\n');

console.log(JSON.stringify({
  extension_id: extId,
  version,
  crx_bytes: crxBytes.length,
  update_xml: `${baseUrl}/update.xml`,
  updates_json: `${baseUrl}/updates.json`,
}));
