// Fixture for the CBR-CRYPTO-JS-* crypto-BOM pack — classical key material.
const crypto = require('crypto');
crypto.generateKeyPair('rsa', { modulusLength: 2048 }, () => {});
crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
crypto.generateKeyPair('dsa', {}, () => {});
crypto.generateKeyPairSync('ed25519');
crypto.generateKeyPair('dh', {}, () => {});
