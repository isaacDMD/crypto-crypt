import assert from 'node:assert/strict';
import {
  base64ToBytes,
  bytesToBase64,
  decryptAsymmetric,
  decryptSymmetric,
  encryptAsymmetric,
  encryptSymmetric,
  generateAesKey,
  generateRsaPair,
  hashMessage,
  matchHash,
} from './crypto-atelier.js';

const message = 'Bonjour — clé, été, 日本語, emoji 🔐';

const password = await encryptSymmetric({
  message,
  mode: 'password',
  secret: 'phrase correcte cheval batterie',
});
assert.equal(
  (await decryptSymmetric({
    envelopeText: password.text,
    secret: 'phrase correcte cheval batterie',
  })).text,
  message,
);

const unicodeSecret = await encryptSymmetric({
  message,
  mode: 'password',
  secret: 'été 🔑',
});
assert.equal(
  (await decryptSymmetric({ envelopeText: unicodeSecret.text, secret: 'été 🔑' })).text,
  message,
);

await assert.rejects(
  () => decryptSymmetric({ envelopeText: password.text, secret: 'mauvaise' }),
  (error) => error.code === 'auth-failed',
);

await assert.rejects(
  () => decryptSymmetric({ envelopeText: password.text, secret: '' }),
  (error) => error.code === 'needs-password',
);

const key = await generateAesKey();
const raw = await encryptSymmetric({ message, mode: 'raw', secret: key });
assert.equal((await decryptSymmetric({ envelopeText: raw.text, secret: key })).text, message);
assert.equal(JSON.parse(raw.text).kdf, 'none');
assert.equal(JSON.parse(password.text).kdf, 'PBKDF2-SHA-256');

const tampered = JSON.parse(raw.text);
const cipherBytes = base64ToBytes(tampered.ciphertext);
cipherBytes[8] ^= 0xff;
tampered.ciphertext = bytesToBase64(cipherBytes);
await assert.rejects(
  () => decryptSymmetric({ envelopeText: JSON.stringify(tampered), secret: key }),
  (error) => error.code === 'auth-failed',
);

const longMessage = 'é'.repeat(20_000);
const longCipher = await encryptSymmetric({
  message: longMessage,
  mode: 'password',
  secret: 'assez longue phrase',
});
assert.equal(
  (await decryptSymmetric({ envelopeText: longCipher.text, secret: 'assez longue phrase' })).text,
  longMessage,
);

const pair = await generateRsaPair(2048);
const sealed = await encryptAsymmetric({ message, publicKeyPem: pair.publicKeyPem });
assert.equal(
  (await decryptAsymmetric({
    envelopeText: sealed.text,
    privateKeyPem: pair.privateKeyPem,
  })).text,
  message,
);

const other = await generateRsaPair(2048);
await assert.rejects(
  () => decryptAsymmetric({ envelopeText: sealed.text, privateKeyPem: other.privateKeyPem }),
  (error) => error.code === 'auth-failed',
);

await assert.rejects(
  () => decryptSymmetric({ envelopeText: sealed.text, secret: key }),
  (error) => error.code === 'bad-envelope',
);

await assert.rejects(
  () => encryptSymmetric({ message: '', mode: 'password', secret: 'x' }),
  (error) => error.code === 'empty-message',
);

const digest = await hashMessage('abc', 'SHA-256');
assert.equal(digest.hex, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
assert.equal(
  matchHash('BA78:16BF:8F01:CFEA:4141:40DE:5DAE:2223:B003:61A3:9617:7A9C:B410:FF61:F200:15AD', digest),
  true,
);
assert.equal(matchHash(digest.base64, digest), true);
assert.equal(matchHash(`SHA-256\n\n${digest.hex}\n\nBase64\n${digest.base64}`, digest), true);
assert.equal(matchHash('00', digest), false);
assert.equal(matchHash('   ', digest), null);

console.log('ok');
