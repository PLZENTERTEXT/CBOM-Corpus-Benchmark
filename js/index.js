'use strict';

const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

function aesCbc(data) {
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-256-cbc', key, iv); // GT-N1
  return Buffer.concat([c.update(data), c.final()]);
}

function md5(data) {
  return crypto.createHash('md5').update(data).digest('hex'); // GT-N2
}

function rsaPair() {
  return crypto.generateKeyPairSync('rsa', { // GT-N3
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
}

async function webAesGcm(data) {
  const key = await globalThis.crypto.subtle.generateKey( // GT-N4
    { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  return globalThis.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, data);
}

function tokens() {
  const { privateKey } = rsaPair();
  const rs = jwt.sign({ sub: 'demo' }, privateKey, { algorithm: 'RS256' }); // GT-N5
  const hs = jwt.sign({ sub: 'demo' }, 'not-a-real-secret', { algorithm: 'HS256' }); // GT-N6
  return [rs, hs];
}

async function main() {
  aesCbc(Buffer.from('hello'));
  md5('hello');
  await webAesGcm(new TextEncoder().encode('hello'));
  tokens();
  console.log('ok');
}

main();
