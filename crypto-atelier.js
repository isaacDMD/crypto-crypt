const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const AES_ITERATIONS = 210_000;
const MAX_MESSAGE_CHARS = 500_000;
const MAX_CIPHER_BYTES = 2_000_000;
const MAX_ITERATIONS = 1_000_000;

export class CryptoError extends Error {
  constructor(code) {
    super(code);
    this.name = 'CryptoError';
    this.code = code;
  }
}

function assertWebCrypto() {
  if (!globalThis.crypto?.subtle || !globalThis.crypto?.getRandomValues) {
    throw new CryptoError('webcrypto');
  }
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function bytesToBase64(bytes) {
  let binary = '';
  const chunkSize = 0x1000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export function base64ToBytes(value) {
  const cleaned = String(value).replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!cleaned || /[^A-Za-z0-9+/=]/.test(cleaned)) throw new CryptoError('base64');
  const padLen = (4 - (cleaned.length % 4)) % 4;
  if (padLen === 3) throw new CryptoError('base64');
  let binary;
  try {
    binary = atob(cleaned + '='.repeat(padLen));
  } catch {
    throw new CryptoError('base64');
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function formatPem(bytes, label) {
  const body = bytesToBase64(bytes).match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----`;
}

function parsePem(pem) {
  const match = String(pem).match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/);
  if (!match) throw new CryptoError('bad-pem');
  return { label: match[1], bytes: base64ToBytes(match[2]) };
}

function assertMessage(message) {
  if (typeof message !== 'string' || message.length === 0) throw new CryptoError('empty-message');
  if (message.length > MAX_MESSAGE_CHARS) throw new CryptoError('too-large');
}

async function importAesKey(secret, usages) {
  let raw;
  try {
    raw = base64ToBytes(String(secret).trim());
  } catch {
    throw new CryptoError('aes-length');
  }
  if (raw.length !== 32) throw new CryptoError('aes-length');
  try {
    return await crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, usages);
  } catch {
    throw new CryptoError('aes-length');
  }
}

async function deriveAesKey(password, salt, iterations, usages) {
  const material = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(password),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

function readEnvelope(envelopeText, type) {
  if (typeof envelopeText !== 'string' || !envelopeText.trim()) throw new CryptoError('bad-envelope');
  let envelope;
  try {
    envelope = JSON.parse(envelopeText);
  } catch {
    throw new CryptoError('bad-envelope');
  }
  if (!envelope || envelope.v !== 1 || envelope.type !== type) throw new CryptoError('bad-envelope');
  return envelope;
}

function readGcmParts(envelope) {
  let iv;
  let ciphertext;
  try {
    iv = base64ToBytes(envelope.iv);
    ciphertext = base64ToBytes(envelope.ciphertext);
  } catch {
    throw new CryptoError('bad-envelope');
  }
  if (iv.length !== 12 || ciphertext.length < 16 || ciphertext.length > MAX_CIPHER_BYTES) {
    throw new CryptoError('bad-envelope');
  }
  return { iv, ciphertext };
}

export async function generateAesKey() {
  assertWebCrypto();
  const key = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  );
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
  return bytesToBase64(raw);
}

export async function encryptSymmetric({ message, mode, secret }) {
  assertWebCrypto();
  assertMessage(message);
  const iv = randomBytes(12);
  let key;
  const envelope = { v: 1, type: 'symmetric', alg: 'AES-256-GCM' };

  if (mode === 'raw') {
    if (!String(secret ?? '').trim()) throw new CryptoError('empty-key');
    key = await importAesKey(secret, ['encrypt']);
    envelope.kdf = 'none';
  } else if (mode === 'password') {
    if (!secret) throw new CryptoError('empty-password');
    if (secret.length > 2000) throw new CryptoError('secret-long');
    const salt = randomBytes(16);
    key = await deriveAesKey(secret, salt, AES_ITERATIONS, ['encrypt']);
    envelope.kdf = 'PBKDF2-SHA-256';
    envelope.iterations = AES_ITERATIONS;
    envelope.salt = bytesToBase64(salt);
  } else {
    throw new CryptoError('bad-mode');
  }

  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      key,
      textEncoder.encode(message),
    ),
  );
  envelope.iv = bytesToBase64(iv);
  envelope.ciphertext = bytesToBase64(ciphertext);

  const via = mode === 'raw'
    ? 'clé AES-256'
    : `phrase secrète · PBKDF2-SHA-256 · ${new Intl.NumberFormat('fr-FR').format(AES_ITERATIONS)} tours`;
  return {
    text: JSON.stringify(envelope, null, 2),
    meta: `AES-256-GCM · ${via}`,
  };
}

export async function decryptSymmetric({ envelopeText, secret }) {
  assertWebCrypto();
  const envelope = readEnvelope(envelopeText, 'symmetric');
  if (envelope.alg !== 'AES-256-GCM') throw new CryptoError('bad-envelope');
  const { iv, ciphertext } = readGcmParts(envelope);
  let key;

  if (envelope.kdf === 'none') {
    if (!String(secret ?? '').trim()) throw new CryptoError('needs-raw-key');
    key = await importAesKey(secret, ['decrypt']);
  } else if (envelope.kdf === 'PBKDF2-SHA-256') {
    if (!secret) throw new CryptoError('needs-password');
    if (secret.length > 2000) throw new CryptoError('secret-long');
    const iterations = envelope.iterations;
    if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > MAX_ITERATIONS) {
      throw new CryptoError('bad-envelope');
    }
    let salt;
    try {
      salt = base64ToBytes(envelope.salt);
    } catch {
      throw new CryptoError('bad-envelope');
    }
    if (salt.length < 16 || salt.length > 64) throw new CryptoError('bad-envelope');
    key = await deriveAesKey(secret, salt, iterations, ['decrypt']);
  } else {
    throw new CryptoError('bad-envelope');
  }

  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      key,
      ciphertext,
    );
    return { text: textDecoder.decode(plain), meta: 'Message en clair · AES-256-GCM' };
  } catch {
    throw new CryptoError('auth-failed');
  }
}

export async function generateRsaPair(modulusLength = 2048) {
  assertWebCrypto();
  if (![2048, 3072, 4096].includes(modulusLength)) throw new CryptoError('bad-rsa-size');
  let pair;
  try {
    pair = await crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['encrypt', 'decrypt'],
    );
  } catch {
    throw new CryptoError('rsa-failed');
  }
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey));
  return {
    publicKeyPem: formatPem(spki, 'PUBLIC KEY'),
    privateKeyPem: formatPem(pkcs8, 'PRIVATE KEY'),
    modulusLength,
  };
}

async function importRsaPublic(pem) {
  let parsed;
  try {
    parsed = parsePem(pem);
  } catch (error) {
    if (error instanceof CryptoError && error.code === 'base64') throw new CryptoError('bad-public');
    if (error instanceof CryptoError && error.code === 'bad-pem') throw new CryptoError('bad-public');
    throw error;
  }
  if (parsed.label !== 'PUBLIC KEY') throw new CryptoError('bad-public');
  try {
    return await crypto.subtle.importKey(
      'spki',
      parsed.bytes,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['encrypt'],
    );
  } catch {
    throw new CryptoError('bad-public');
  }
}

async function importRsaPrivate(pem) {
  let parsed;
  try {
    parsed = parsePem(pem);
  } catch (error) {
    if (error instanceof CryptoError && (error.code === 'base64' || error.code === 'bad-pem')) {
      throw new CryptoError('bad-private');
    }
    throw error;
  }
  if (parsed.label !== 'PRIVATE KEY') throw new CryptoError('bad-private');
  try {
    return await crypto.subtle.importKey(
      'pkcs8',
      parsed.bytes,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['decrypt'],
    );
  } catch {
    throw new CryptoError('bad-private');
  }
}

export async function encryptAsymmetric({ message, publicKeyPem }) {
  assertWebCrypto();
  assertMessage(message);
  if (!String(publicKeyPem ?? '').trim()) throw new CryptoError('needs-public');
  const publicKey = await importRsaPublic(publicKeyPem);
  const aes = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt'],
  );
  const rawAes = new Uint8Array(await crypto.subtle.exportKey('raw', aes));
  const iv = randomBytes(12);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      aes,
      textEncoder.encode(message),
    ),
  );
  let wrapped;
  try {
    wrapped = new Uint8Array(
      await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, rawAes),
    );
  } catch {
    throw new CryptoError('bad-public');
  }
  const envelope = {
    v: 1,
    type: 'asymmetric',
    alg: 'RSA-OAEP-256+AES-256-GCM',
    wrappedKey: bytesToBase64(wrapped),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(ciphertext),
  };
  return {
    text: JSON.stringify(envelope, null, 2),
    meta: 'RSA-OAEP-256 · le message est en AES-256-GCM, la clé AES est sous la clé publique',
  };
}

export async function decryptAsymmetric({ envelopeText, privateKeyPem }) {
  assertWebCrypto();
  const envelope = readEnvelope(envelopeText, 'asymmetric');
  if (envelope.alg !== 'RSA-OAEP-256+AES-256-GCM') throw new CryptoError('bad-envelope');
  if (!String(privateKeyPem ?? '').trim()) throw new CryptoError('needs-private');
  const { iv, ciphertext } = readGcmParts(envelope);
  let wrapped;
  try {
    wrapped = base64ToBytes(envelope.wrappedKey);
  } catch {
    throw new CryptoError('bad-envelope');
  }
  const privateKey = await importRsaPrivate(privateKeyPem);
  let rawAes;
  try {
    rawAes = new Uint8Array(
      await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, privateKey, wrapped),
    );
  } catch {
    throw new CryptoError('auth-failed');
  }
  if (rawAes.length !== 32) throw new CryptoError('auth-failed');
  let aes;
  try {
    aes = await crypto.subtle.importKey('raw', rawAes, { name: 'AES-GCM' }, false, ['decrypt']);
  } catch {
    throw new CryptoError('auth-failed');
  }
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      aes,
      ciphertext,
    );
    return { text: textDecoder.decode(plain), meta: 'Message en clair · clé privée RSA-OAEP' };
  } catch {
    throw new CryptoError('auth-failed');
  }
}

const HASHES = new Set(['SHA-256', 'SHA-384', 'SHA-512']);

export async function hashMessage(message, algorithm) {
  assertWebCrypto();
  assertMessage(message);
  if (!HASHES.has(algorithm)) throw new CryptoError('bad-hash');
  const digest = new Uint8Array(
    await crypto.subtle.digest(algorithm, textEncoder.encode(message)),
  );
  const hex = [...digest].map((byte) => byte.toString(16).padStart(2, '0')).join('');
  return { hex, base64: bytesToBase64(digest), algorithm };
}

export function matchHash(expected, digest) {
  const raw = String(expected ?? '').trim();
  if (!raw) return null;
  if (raw.length > 20_000) return false;
  const folded = raw.toLowerCase().replace(/[:\s]/g, '');
  if (folded.includes(digest.hex)) return true;
  const compact = raw.replace(/\s+/g, '');
  return compact.includes(digest.base64);
}
